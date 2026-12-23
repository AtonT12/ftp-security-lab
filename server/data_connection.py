"""Data-connection helpers: raw-socket PASV/PORT + data-channel TLS.

Why raw sockets: a StreamReader created at accept/connect time eagerly
reads raw TCP bytes into its buffer. Bytes already consumed there
(e.g. a TLS ClientHello sent by curl/lftp/custom clients immediately
after connecting, before the transfer command) are invisible to a
later start_tls() upgrade, so the handshake hangs/fails.

Instead the accepted/outbound socket stays raw (kernel buffer) in a
PendingDataConnection. StreamReader/Writer are only created when the
transfer is finalized -- after the control-channel 150 -- via
loop.connect_accepted_socket(..., ssl=ctx), which always negotiates
server-side and reads any ClientHello already in the kernel buffer.

Clients fall into two orders, both supported:
  * early handshake (curl/lftp/custom): when PROT P is already on at
    PASV-accept time, the server starts the handshake task immediately
    in the background (session callback); it completes as soon as the
    ClientHello arrives, whenever that is.
  * late handshake (stdlib ftplib): it wraps the data socket only
    after reading 150. The handshake task is started (still in the
    background) before 150 is sent, then awaited after 150 -- sending
    150 never blocks on handshake completion.
"""
import asyncio
import socket


def parse_port_args(args: str):
    """Parse PORT h1,h2,h3,h4,p1,p2 -> (ip, port); each field 0-255 (FR-7)."""
    parts = str(args).strip().split(",")
    if len(parts) != 6:
        raise ValueError("PORT requires 6 comma-separated fields")
    try:
        octets = [int(x) for x in parts]
    except ValueError:
        raise ValueError("PORT fields must be integers") from None
    if any(o < 0 or o > 255 for o in octets):
        raise ValueError("PORT fields must each be in 0-255")
    h1, h2, h3, h4, p1, p2 = octets
    return f"{h1}.{h2}.{h3}.{h4}", p1 * 256 + p2


def format_pasv_reply(host: str, port: int) -> str:
    h1, h2, h3, h4 = host.split(".")
    return f"({h1},{h2},{h3},{h4},{port // 256},{port % 256})"


def _swallow_exception(task):
    # Mark retrieved so an un-awaited failed handshake doesn't warn;
    # awaiting the task later still re-raises its exception.
    if not task.cancelled():
        task.exception()


async def _streams_from_socket(sock, ssl_context, timeout):
    """Create (reader, writer) streams on a raw socket, TLS server-side if asked."""
    loop = asyncio.get_running_loop()
    sock.setblocking(False)
    reader = asyncio.StreamReader(limit=65536)
    protocol = asyncio.StreamReaderProtocol(reader)
    transport, proto = await loop.connect_accepted_socket(
        lambda: protocol, sock, ssl=ssl_context,
        ssl_handshake_timeout=timeout if ssl_context is not None else None)
    writer = asyncio.StreamWriter(transport, proto, reader, loop)
    return reader, writer


class PendingDataConnection:
    """A connected raw data socket not yet turned into streams."""

    def __init__(self, sock, peer_ip, peer_port, is_passive):
        self.sock = sock
        self.peer_ip = peer_ip
        self.peer_port = peer_port
        self.is_passive = is_passive
        self.handshake_task = None
        self._closed = False
        self._consumed = False
        self._transport_owned = False

    def start_tls_handshake(self, ssl_context, timeout):
        """Start the server-side TLS handshake in the background; returns task."""
        if ssl_context is None:
            raise OSError("PROT P requested but no TLS context")
        if self.handshake_task is None:
            self._transport_owned = True
            task = asyncio.get_running_loop().create_task(
                _streams_from_socket(self.sock, ssl_context, timeout))
            task.add_done_callback(_swallow_exception)
            self.handshake_task = task
        return self.handshake_task

    async def finalize(self, ssl_context, use_tls, timeout):
        """Turn the raw socket into (reader, writer), TLS if requested/started."""
        try:
            if self.handshake_task is not None:
                reader, writer = await asyncio.wait_for(
                    asyncio.shield(self.handshake_task), timeout=timeout)
            elif use_tls:
                self.start_tls_handshake(ssl_context, timeout)
                reader, writer = await asyncio.wait_for(
                    asyncio.shield(self.handshake_task), timeout=timeout)
            else:
                self._transport_owned = True
                reader, writer = await _streams_from_socket(self.sock, None, None)
        except BaseException:
            self.close()
            raise
        self._consumed = True
        return reader, writer

    def close(self):
        if self._closed or self._consumed:
            return
        self._closed = True
        task = self.handshake_task
        if task is not None:
            if not task.done():
                task.cancel()
            elif not task.cancelled() and task.exception() is None:
                try:
                    task.result()[1].close()
                except Exception:
                    pass
            # A running/done handshake task owns the socket via its transport.
            return
        if not self._transport_owned:
            try:
                self.sock.close()
            except Exception:
                pass


async def finalize_pending(pending: PendingDataConnection, ssl_context, use_tls, timeout):
    return await pending.finalize(ssl_context, use_tls, timeout)


class PassiveListener:
    """One-shot raw PASV listener: sock_accept task -> PendingDataConnection."""

    def __init__(self, bind_host, policy=None, control_peer_ip=None, on_pending=None):
        self._policy = policy
        self._control_peer_ip = control_peer_ip
        self._on_pending = on_pending
        self.listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listen_sock.bind((bind_host, 0))
        self.listen_sock.listen(5)
        self.listen_sock.setblocking(False)
        self.port = self.listen_sock.getsockname()[1]
        self.future = asyncio.get_running_loop().create_future()
        self.pending = None
        self._closed = False
        self.accept_task = asyncio.get_running_loop().create_task(self._accept_loop())

    async def _accept_loop(self):
        loop = asyncio.get_running_loop()
        while not self.future.done():
            try:
                sock, addr = await loop.sock_accept(self.listen_sock)
            except asyncio.CancelledError:
                raise
            except OSError:
                return  # listen socket closed by close()
            peer_ip = addr[0] if addr else None
            if self._policy is not None and self._control_peer_ip is not None:
                try:
                    ok = self._policy.validate_pasv_peer(self._control_peer_ip, peer_ip)
                except Exception:
                    ok = True
                if not ok:
                    sock.close()
                    continue  # keep waiting for a valid peer until timeout/reset
            pending = PendingDataConnection(
                sock, peer_ip, addr[1] if len(addr) > 1 else 0, is_passive=True)
            self.pending = pending
            try:
                self.listen_sock.close()  # one-shot listener
            except Exception:
                pass
            if self._on_pending is not None:
                try:
                    self._on_pending(pending)
                except Exception:
                    pass
            if not self.future.done():
                self.future.set_result(pending)
            return

    def close(self):
        if self._closed:
            return
        self._closed = True
        if not self.accept_task.done():
            self.accept_task.cancel()
        try:
            self.listen_sock.close()
        except Exception:
            pass
        if self.pending is not None:
            self.pending.close()


def open_passive_listener(bind_host: str, policy=None, control_peer_ip=None,
                          on_pending=None):
    """Create a one-shot raw PASV listener synchronously.

    Returns (listener, port, future); awaiting the future yields a
    PendingDataConnection once a valid peer connects. on_pending, if
    given, is called synchronously at accept time (the session uses it
    to start an early background TLS handshake when PROT P is on) --
    before the transfer command is even read.
    """
    listener = PassiveListener(bind_host, policy=policy,
                               control_peer_ip=control_peer_ip, on_pending=on_pending)
    return listener, listener.port, listener.future


async def open_active_raw(ip: str, port: int, timeout: float = 10.0):
    """Connect out to a client-specified address on a raw socket (PORT mode)."""
    loop = asyncio.get_running_loop()
    if ":" in ip:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        addr = (ip, port, 0, 0)
    else:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        addr = (ip, port)
    sock.setblocking(False)
    try:
        await asyncio.wait_for(loop.sock_connect(sock, addr), timeout=timeout)
    except BaseException:
        sock.close()
        raise
    return PendingDataConnection(sock, ip, port, is_passive=False)
