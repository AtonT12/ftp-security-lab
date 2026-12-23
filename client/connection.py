"""Low-level synchronous FTP control/data connection (spec sections 5.3, 9).

Reusable by attack scripts (E2/E3). Single-line and multi-line replies,
explicit TLS via AUTH TLS (RFC 4217), PASV/PORT data channels.
"""

from __future__ import annotations

import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass


@dataclass
class FTPReply:
    code: int
    message: str
    raw: str

    @property
    def is_positive(self) -> bool:
        return 100 <= self.code < 400

    @property
    def is_error(self) -> bool:
        return self.code >= 400

    def __str__(self) -> str:
        return self.raw or f"{self.code} {self.message}"


class FTPError(Exception):
    def __init__(self, message: str = "", reply: FTPReply | None = None, code: int | None = None):
        self.reply = reply
        if code is not None:
            self.code = code
        elif reply is not None:
            self.code = reply.code
        else:
            self.code = None
        if not message and reply is not None:
            message = reply.raw
        super().__init__(message)
        self.message = message


def _tls_context(verify: bool = False) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if verify:
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


class _ProtectionReplies(tuple):
    """Tuple of (PBSZ reply, PROT reply) that also looks like the PROT reply."""

    @property
    def code(self) -> int:
        return self[-1].code if self else 0

    @property
    def message(self) -> str:
        return self[-1].message if self else ""

    @property
    def raw(self) -> str:
        return self[-1].raw if self else ""


class DataChannel:
    """A prepared PASV or PORT data channel.

    PASV: TCP already connected in prepare_data(); if tls, the TLS
    handshake runs in a background thread started at prepare time, so
    callers can send the transfer command (and read 150) while the
    handshake progresses -- servers may wrap TLS before or after 150.
    PORT: listening socket prepared, nothing accepted yet; establish()
    accepts one connection and wraps it as TLS client if requested.
    """

    def __init__(self, sock=None, listener=None, host="", tls=False, verify=False, timeout=10.0):
        self.sock = sock
        self.listener = listener
        self.host = host
        self.tls = tls
        self.verify = verify
        self.timeout = timeout
        self._wrapped = False
        self._wrap_thread: threading.Thread | None = None
        self._wrap_error: Exception | None = None
        self._closed = False

    def _start_wrap_thread(self):
        def _run():
            try:
                ctx = _tls_context(self.verify)
                wrapped = ctx.wrap_socket(self.sock, server_hostname=self.host)
                self.sock = wrapped
                self._wrapped = True
            except Exception as e:  # surfaced by establish()
                self._wrap_error = e

        t = threading.Thread(target=_run, daemon=True, name="ftp-data-tls")
        self._wrap_thread = t
        t.start()

    def establish(self, timeout: float | None = None) -> socket.socket:
        eff_timeout = self.timeout if timeout is None else timeout
        if self.listener is not None:
            listener = self.listener
            listener.settimeout(eff_timeout)
            try:
                conn, _addr = listener.accept()
            except (socket.timeout, TimeoutError) as e:
                raise FTPError(f"timed out waiting for data connection: {e}") from e
            except OSError as e:
                raise FTPError(f"failed to accept data connection: {e}") from e
            try:
                conn.settimeout(eff_timeout)
                if self.tls:
                    ctx = _tls_context(self.verify)
                    conn = ctx.wrap_socket(conn, server_hostname=self.host)
                    self._wrapped = True
            except (ssl.SSLError, OSError) as e:
                try:
                    conn.close()
                except OSError:
                    pass
                raise FTPError(f"data TLS handshake failed: {e}") from e
            self.sock = conn
            return conn
        if self.sock is None:
            raise FTPError("data channel is closed / not prepared")
        if self.tls and not self._wrapped:
            if self._wrap_thread is not None:
                self._wrap_thread.join(eff_timeout)
                if self._wrap_thread.is_alive():
                    raise FTPError("timed out waiting for data TLS handshake")
            if self._wrap_error is not None:
                raise FTPError(f"data TLS handshake failed: {self._wrap_error}") from self._wrap_error
            if not self._wrapped:
                # No background thread ran; wrap synchronously.
                try:
                    ctx = _tls_context(self.verify)
                    self.sock.settimeout(eff_timeout)
                    self.sock = ctx.wrap_socket(self.sock, server_hostname=self.host)
                    self._wrapped = True
                except (ssl.SSLError, OSError) as e:
                    raise FTPError(f"data TLS handshake failed: {e}") from e
        return self.sock

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for s in (self.sock, self.listener):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        self.sock = None
        self.listener = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


_PASV_RE = re.compile(r"\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)")


class FTPConnection:
    def __init__(self, host: str, port: int = 2121, timeout: float = 10.0):
        self.host = host
        self.port = int(port)
        self.timeout = timeout
        self.sock: socket.socket | None = None
        self._buf = bytearray()
        self._tls = False

    # -- lifecycle -----------------------------------------------------
    def connect(self) -> FTPReply:
        self.close()
        try:
            self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        except OSError as e:
            raise FTPError(f"cannot connect to {self.host}:{self.port}: {e}") from e
        self._buf = bytearray()
        self._tls = False
        reply = self.read_reply()
        if reply.code != 220:
            raise FTPError(f"expected 220 greeting, got: {reply.raw}", reply=reply)
        return reply

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        self._buf = bytearray()
        self._tls = False

    @property
    def connected(self) -> bool:
        return self.sock is not None

    # -- reply / command plumbing --------------------------------------
    def _readline(self) -> str:
        while True:
            idx = self._buf.find(b"\n")
            if idx >= 0:
                line = bytes(self._buf[: idx + 1])
                del self._buf[: idx + 1]
                return line.rstrip(b"\r\n").decode("utf-8", errors="replace")
            chunk = self.sock.recv(4096)
            if not chunk:
                raise FTPError("connection closed by server while reading reply")
            self._buf.extend(chunk)

    def read_reply(self, timeout: float | None = None) -> FTPReply:
        if self.sock is None:
            raise FTPError("not connected")
        old_timeout = self.sock.gettimeout()
        started = time.monotonic()
        lines: list[str] = []
        first_code: int | None = None
        try:
            while True:
                if timeout is not None:
                    remaining = timeout - (time.monotonic() - started)
                    if remaining <= 0:
                        raise FTPError(f"timed out after {timeout}s waiting for reply")
                    self.sock.settimeout(remaining)
                text = self._readline()
                lines.append(text)
                if first_code is None:
                    m = re.match(r"^(\d{3})([ -])(.*)$", text)
                    if m:
                        first_code = int(m.group(1))
                        if m.group(2) != "-":
                            break
                    elif re.match(r"^\d{3}$", text):
                        first_code = int(text)
                        break
                    else:
                        first_code = 0
                        break
                else:
                    if re.match(rf"^{first_code:03d}(?:\s.*)?$", text) and not re.match(
                        rf"^{first_code:03d}-", text
                    ):
                        break
            code = first_code or 0
            parts = []
            for ln in lines:
                parts.append(re.sub(r"^\d{3}[ -]?", "", ln) if code else ln)
            message = "\n".join(parts).strip()
            return FTPReply(code=code, message=message, raw="\n".join(lines))
        except FTPError:
            raise
        except (socket.timeout, TimeoutError) as e:
            raise FTPError(f"timed out waiting for reply from {self.host}: {e}") from e
        except OSError as e:
            raise FTPError(f"failed reading reply from {self.host}: {e}") from e
        finally:
            if self.sock is not None and old_timeout is not None:
                try:
                    self.sock.settimeout(old_timeout)
                except OSError:
                    pass

    def send_command(self, cmd: str, *args) -> FTPReply:
        """Send a command and read its reply. Codes >=400 are returned,
        not raised, so callers can inspect them; use expect() to raise."""
        if self.sock is None:
            raise FTPError("not connected")
        line = str(cmd) if not args else f"{cmd} {' '.join(str(a) for a in args)}"
        try:
            self.sock.sendall((line + "\r\n").encode("utf-8"))
        except OSError as e:
            raise FTPError(f"failed sending command {line!r}: {e}") from e
        return self.read_reply()

    def send_raw(self, text: str) -> None:
        """Write text verbatim; append CRLF only if not already terminated."""
        if self.sock is None:
            raise FTPError("not connected")
        data = text if text.endswith("\n") else text + "\r\n"
        try:
            self.sock.sendall(data.encode("utf-8"))
        except OSError as e:
            raise FTPError(f"failed sending raw data: {e}") from e

    def expect(self, reply: FTPReply, *codes: int) -> FTPReply:
        if codes:
            if reply.code not in codes:
                raise FTPError(f"expected reply code {codes}, got: {reply.raw}", reply=reply)
        elif not reply.is_positive:
            raise FTPError(f"expected positive reply, got: {reply.raw}", reply=reply)
        return reply

    # -- TLS (RFC 4217) --------------------------------------------------
    def start_tls(self, verify: bool = False) -> FTPReply:
        reply = self.send_command("AUTH TLS")
        if reply.code != 234:
            raise FTPError(f"AUTH TLS refused: {reply.raw}", reply=reply)
        if self._buf:
            raise FTPError("unexpected buffered plaintext before TLS handshake")
        try:
            ctx = _tls_context(verify)
            self.sock = ctx.wrap_socket(self.sock, server_hostname=self.host)
            self._tls = True
        except (ssl.SSLError, OSError) as e:
            raise FTPError(f"control TLS handshake failed: {e}", reply=reply) from e
        return reply

    def set_protection(self, level: str = "P") -> _ProtectionReplies:
        level = str(level).upper()
        if level not in ("P", "C"):
            raise FTPError(f"unsupported protection level {level!r} (expected P or C)")
        r1 = self.send_command("PBSZ", 0)
        if not (200 <= r1.code < 300):
            raise FTPError(f"PBSZ 0 refused: {r1.raw}", reply=r1)
        r2 = self.send_command("PROT", level)
        if not (200 <= r2.code < 300):
            raise FTPError(f"PROT {level} refused: {r2.raw}", reply=r2)
        return _ProtectionReplies((r1, r2))

    # -- data channels ---------------------------------------------------
    def prepare_data(self, mode: str = "pasv", tls: bool = False, verify: bool = False) -> DataChannel:
        normalized = str(mode).lower()
        if normalized in ("passive",):
            normalized = "pasv"
        elif normalized in ("active",):
            normalized = "port"
        if normalized == "pasv":
            reply = self.send_command("PASV")
            if reply.code != 227:
                raise FTPError(f"PASV refused: {reply.raw}", reply=reply)
            m = _PASV_RE.search(reply.raw)
            if not m:
                raise FTPError(f"cannot parse PASV reply: {reply.raw}", reply=reply)
            h1, h2, h3, h4, p1, p2 = (int(x) for x in m.groups())
            data_host = f"{h1}.{h2}.{h3}.{h4}"
            data_port = p1 * 256 + p2
            try:
                sock = socket.create_connection((data_host, data_port), timeout=self.timeout)
            except OSError as e:
                raise FTPError(f"cannot connect data channel to {data_host}:{data_port}: {e}") from e
            ch = DataChannel(sock=sock, listener=None, host=self.host, tls=tls, verify=verify, timeout=self.timeout)
            if tls:
                ch._start_wrap_thread()
            return ch
        if normalized == "port":
            if self.sock is None:
                raise FTPError("not connected")
            try:
                local_ip = self.sock.getsockname()[0]
            except OSError as e:
                raise FTPError(f"cannot determine local IP for PORT: {e}") from e
            if not local_ip or local_ip == "0.0.0.0":
                local_ip = socket.gethostbyname(socket.gethostname())
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                listener.bind((local_ip, 0))
                listener.listen(1)
            except OSError as e:
                listener.close()
                raise FTPError(f"cannot listen for PORT data connection on {local_ip}: {e}") from e
            port_no = listener.getsockname()[1]
            h1, h2, h3, h4 = local_ip.split(".")
            arg = f"{h1},{h2},{h3},{h4},{port_no // 256},{port_no % 256}"
            try:
                reply = self.send_command("PORT", arg)
            except FTPError:
                listener.close()
                raise
            if reply.code != 200:
                listener.close()
                raise FTPError(f"PORT refused: {reply.raw}", reply=reply)
            return DataChannel(sock=None, listener=listener, host=self.host, tls=tls, verify=verify, timeout=self.timeout)
        raise FTPError(f"unknown data mode {mode!r} (expected 'pasv' or 'port')")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False
