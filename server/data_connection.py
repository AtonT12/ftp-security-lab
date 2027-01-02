"""Raw-socket PASV/PORT data-channel helpers (baseline: plaintext)."""

import asyncio
import socket


def parse_port_args(args: str):
    """Parse PORT h1,h2,h3,h4,p1,p2 -> (ip, port); each field 0-255 (FR-7)."""
    parts = str(args).strip().split(",")
    if len(parts) != 6:
        raise ValueError("PORT requires 6 comma-separated fields")
    # int() alone also accepts "+1", " 1", "1_0" and Unicode digits; RFC 959
    # only defines decimal octets, so require plain ASCII digits first.
    if not all(part.isascii() and part.isdigit() for part in parts):
        raise ValueError("PORT fields must be integers")
    octets = [int(x) for x in parts]
    if any(o < 0 or o > 255 for o in octets):
        raise ValueError("PORT fields must each be in 0-255")
    h1, h2, h3, h4, p1, p2 = octets
    return f"{h1}.{h2}.{h3}.{h4}", p1 * 256 + p2


def format_pasv_reply(host: str, port: int) -> str:
    """Format the (h1,h2,h3,h4,p1,p2) tuple for a 227 reply (RFC 959 4.1.2)."""
    h1, h2, h3, h4 = host.split(".")
    return f"({h1},{h2},{h3},{h4},{port // 256},{port % 256})"


async def _streams_from_raw(sock, ssl_context=None, handshake_timeout=None):
    """Wrap an already-connected raw socket into (reader, writer).

    Day 14 hook: passing ssl_context here negotiates TLS *server-side*
    (RFC 4217 §7: the FTP server is always the TLS server on data
    connections), reading any ClientHello still in the kernel buffer.
    """
    loop = asyncio.get_running_loop()
    sock.setblocking(False)
    reader = asyncio.StreamReader(limit=65536)
    protocol = asyncio.StreamReaderProtocol(reader)
    kwargs = {}
    if ssl_context is not None:
        kwargs["ssl"] = ssl_context
        kwargs["ssl_handshake_timeout"] = handshake_timeout
    transport, proto = await loop.connect_accepted_socket(
        lambda: protocol, sock, **kwargs)
    writer = asyncio.StreamWriter(transport, proto, reader, loop)
    return reader, writer


class PendingDataConnection:
    """A connected raw data socket not yet turned into streams."""

    def __init__(self, sock, peer_ip, peer_port, is_passive):
        self.sock = sock
        self.peer_ip = peer_ip
        self.peer_port = peer_port
        self.is_passive = is_passive
        self.handshake_task = None  # Day 14: background TLS handshake task
        self._closed = False
        self._consumed = False

    async def finalize(self, timeout=10.0):
        """Turn the raw socket into (reader, writer); asyncio owns it after."""
        if self._closed or self._consumed:
            raise OSError("data connection is no longer usable")
        try:
            reader, writer = await asyncio.wait_for(
                _streams_from_raw(self.sock, None, None), timeout=timeout)
        except BaseException:
            self.close()
            raise
        self._consumed = True
        return reader, writer

    def close(self):
        """Close the raw socket if asyncio has not taken ownership yet."""
        if self._closed or self._consumed:
            return
        self._closed = True
        try:
            self.sock.close()
        except OSError:
            pass


class PassiveListener:
    """One-shot raw PASV listener: accepts one peer -> PendingDataConnection."""

    def __init__(self, bind_host, policy=None, control_peer_ip=None):
        self._policy = policy
        self._control_peer_ip = control_peer_ip
        self.listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Port 0 = let the OS pick a free ephemeral port.
        self.listen_sock.bind((bind_host, 0))
        self.listen_sock.listen(5)
        self.listen_sock.setblocking(False)
        self.port = self.listen_sock.getsockname()[1]
        self.future = asyncio.get_running_loop().create_future()
        self.pending = None
        self._closed = False
        self.accept_task = asyncio.get_running_loop().create_task(
            self._accept_loop())

    async def _accept_loop(self):
        loop = asyncio.get_running_loop()
        while not self.future.done():
            try:
                sock, addr = await loop.sock_accept(self.listen_sock)
            except asyncio.CancelledError:
                raise
            except OSError:
                return  # listener was closed by close()
            peer_ip = addr[0] if addr else None
            # I1 hook (Day 12): baseline policy always returns True, so any
            # peer connecting first wins the data connection (E4 window).
            # V2Policy rejects foreign peers and keeps waiting.
            if self._policy is not None and self._control_peer_ip is not None:
                try:
                    allowed = self._policy.validate_pasv_peer(
                        self._control_peer_ip, peer_ip)
                except Exception:
                    allowed = True
                if not allowed:
                    sock.close()
                    continue
            self.pending = PendingDataConnection(
                sock, peer_ip, addr[1] if len(addr) > 1 else 0,
                is_passive=True)
            try:
                self.listen_sock.close()  # one-shot listener
            except OSError:
                pass
            if not self.future.done():
                self.future.set_result(self.pending)
            return

    def close(self):
        if self._closed:
            return
        self._closed = True
        self.accept_task.cancel()
        try:
            self.listen_sock.close()
        except OSError:
            pass
        if self.pending is not None:
            self.pending.close()


def open_passive_listener(bind_host: str, policy=None, control_peer_ip=None):
    """Create a one-shot raw PASV listener.

    Returns (listener, port, future); awaiting the future yields a
    PendingDataConnection once a (policy-permitted) peer connects.
    """
    listener = PassiveListener(bind_host, policy=policy,
                               control_peer_ip=control_peer_ip)
    return listener, listener.port, listener.future


async def open_active_raw(ip: str, port: int, timeout: float = 10.0):
    """Connect out to the client-specified address (PORT mode) on a raw
    socket, so the server-side socket stays byte-untouched until transfer."""
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setblocking(False)
    try:
        await asyncio.wait_for(loop.sock_connect(sock, (ip, port)),
                               timeout=timeout)
    except BaseException:
        sock.close()
        raise
    return PendingDataConnection(sock, ip, port, is_passive=False)
