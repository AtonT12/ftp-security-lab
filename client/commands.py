"""High-level FTP client (spec section 5.3).

Synchronous stdlib client used by client/cli.py and attack scripts.
"""

from __future__ import annotations

import os
import re
import socket
import ssl
import tempfile
import threading

from client.connection import FTPConnection, FTPError, FTPReply


class FTPClient:
    def __init__(
        self,
        host: str,
        port: int = 2121,
        timeout: float = 10.0,
        tls: bool = False,
        prot_p: bool = False,
        verify_tls: bool = False,
    ):
        self.host = host
        self.port = int(port)
        self.timeout = timeout
        self.tls = bool(tls)
        self.prot_p = bool(prot_p)
        self.verify_tls = bool(verify_tls)
        self.mode = "pasv"
        self.conn = FTPConnection(host, self.port, timeout=timeout)
        self.user: str | None = None

    @property
    def connected(self) -> bool:
        return self.conn.connected

    def _data_tls(self) -> bool:
        return self.prot_p

    # -- session ---------------------------------------------------------
    def connect(self) -> str:
        welcome = self.conn.connect()
        if self.tls:
            self.conn.start_tls(verify=self.verify_tls)
        return welcome.message or welcome.raw

    def login(self, user: str, password: str) -> FTPReply:
        r = self.conn.send_command("USER", user)
        if r.code == 331:
            r = self.conn.send_command("PASS", password)
        elif r.code == 230:
            pass
        else:
            raise FTPError(f"USER refused: {r.raw}", reply=r)
        if r.code != 230:
            raise FTPError(f"login failed: {r.raw}", reply=r)
        self.user = user
        if self.prot_p:
            self.conn.set_protection("P")
        return r

    def quit(self):
        reply = None
        if self.conn.connected:
            try:
                reply = self.conn.send_command("QUIT")
            except Exception:
                reply = None
            finally:
                self.conn.close()
        return reply

    def close(self) -> None:
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    # -- simple commands ---------------------------------------------------
    def pwd(self) -> str:
        r = self.conn.send_command("PWD")
        if r.code != 257:
            raise FTPError(f"PWD failed: {r.raw}", reply=r)
        m = re.search(r'"((?:[^"]|"")*)"', r.raw)
        if m:
            return m.group(1).replace('""', '"')
        return r.message.strip()

    def cwd(self, path: str) -> FTPReply:
        r = self.conn.send_command("CWD", path)
        if not (200 <= r.code < 300):
            raise FTPError(f"CWD {path!r} failed: {r.raw}", reply=r)
        return r

    def cd(self, path: str) -> FTPReply:
        return self.cwd(path)

    def cdup(self) -> FTPReply:
        r = self.conn.send_command("CDUP")
        if not (200 <= r.code < 300):
            raise FTPError(f"CDUP failed: {r.raw}", reply=r)
        return r

    def set_type(self, typ: str) -> FTPReply:
        t = str(typ).upper()
        t = {"ASCII": "A", "BINARY": "I", "BIN": "I", "IMAGE": "I"}.get(t, t)
        if t not in ("A", "I"):
            raise FTPError(f"unsupported TYPE {typ!r} (expected 'A' or 'I')")
        r = self.conn.send_command("TYPE", t)
        if not (200 <= r.code < 300):
            raise FTPError(f"TYPE {t} failed: {r.raw}", reply=r)
        return r

    def set_mode(self, mode: str) -> str:
        m = str(mode).lower()
        if m in ("passive",):
            m = "pasv"
        elif m in ("active",):
            m = "port"
        if m not in ("pasv", "port"):
            raise FTPError(f"unsupported mode {mode!r} (expected 'pasv' or 'port')")
        self.mode = m
        return self.mode

    def raw_command(self, line: str) -> FTPReply:
        return self.conn.send_command(line)

    # -- transfer plumbing -------------------------------------------------
    def _open_transfer(self, cmd_line: str):
        """Prepare data channel, run establish() in a thread, send the
        transfer command, and return (channel, data_socket, first_reply).

        The establish thread is what makes TLS data handshakes work
        whether the server wraps the data socket before or after 150.
        """
        channel = self.conn.prepare_data(mode=self.mode, tls=self._data_tls(), verify=self.verify_tls)
        result: dict = {}

        def _establish():
            try:
                result["sock"] = channel.establish(timeout=self.timeout)
            except BaseException as e:  # surfaced on the main thread
                result["error"] = e

        thread = threading.Thread(target=_establish, daemon=True, name="ftp-establish")
        thread.start()
        try:
            first = self.conn.send_command(cmd_line)
        except BaseException:
            channel.close()
            thread.join(timeout=1.0)
            raise
        if first.code not in (125, 150):
            channel.close()
            thread.join(timeout=1.0)
            raise FTPError(f"transfer command refused: {first.raw}", reply=first)
        thread.join(timeout=max(float(self.timeout), 2.0))
        if thread.is_alive():
            channel.close()
            raise FTPError("timed out establishing data connection", reply=first)
        if "error" in result:
            err = result["error"]
            channel.close()
            if isinstance(err, FTPError):
                raise err
            raise FTPError(f"failed establishing data connection: {err}") from err
        return channel, result["sock"], first

    def _finish_transfer(self):
        final = self.conn.read_reply()
        if not (200 <= final.code < 300):
            raise FTPError(f"transfer failed: {final.raw}", reply=final)
        return final

    def _drain_after_failure(self):
        """Best-effort: consume the pending final reply after a failed
        transfer so the next command does not read a stale 226/426.
        If that reply never arrives, the control connection is no
        longer trustworthy, so close it (caller re-raises the original
        transfer exception)."""
        try:
            self.conn.read_reply(timeout=min(float(self.timeout or 5.0), 5.0))
        except Exception:
            try:
                self.conn.close()
            except Exception:
                pass

    def _download(self, cmd_line: str, sink) -> int:
        channel, data_sock, _first = self._open_transfer(cmd_line)
        total = 0
        try:
            while True:
                try:
                    chunk = data_sock.recv(65536)
                except (socket.timeout, TimeoutError) as e:
                    raise FTPError(f"timed out receiving data: {e}") from e
                except (ConnectionResetError, ssl.SSLError, BrokenPipeError):
                    break  # abrupt close == EOF for lab servers
                if not chunk:
                    break
                sink(chunk)
                total += len(chunk)
        except BaseException:
            try:
                channel.close()
            except Exception:
                pass
            self._drain_after_failure()
            raise
        channel.close()
        self._finish_transfer()
        return total

    def _upload(self, cmd_line: str, chunks) -> int:
        channel, data_sock, _first = self._open_transfer(cmd_line)
        total = 0
        try:
            for chunk in chunks:
                if not chunk:
                    continue
                if isinstance(chunk, str):
                    chunk = chunk.encode("utf-8")
                else:
                    chunk = bytes(chunk)
                try:
                    data_sock.sendall(chunk)
                except (ssl.SSLError, OSError) as e:
                    raise FTPError(f"failed sending data: {e}") from e
                total += len(chunk)
            if isinstance(data_sock, ssl.SSLSocket):
                # Send close_notify so strict TLS servers see a clean EOF
                # (a bare close can surface as "unexpected EOF" server-side
                # and kill the control session before the 226). Bounded:
                # servers that just close() without close_notify make
                # unwrap() fail fast on the FIN, which we ignore.
                try:
                    data_sock.settimeout(max(0.5, min(2.0, float(self.timeout or 2.0))))
                    plain = data_sock.unwrap()
                    plain.close()
                except Exception:
                    pass
            else:
                try:
                    data_sock.shutdown(socket.SHUT_WR)
                except Exception:
                    pass
        except BaseException:
            try:
                channel.close()
            except Exception:
                pass
            self._drain_after_failure()
            raise
        channel.close()
        self._finish_transfer()
        return total

    def _try_ascii(self):
        try:
            self.set_type("A")
        except FTPError:
            pass

    # -- transfers ---------------------------------------------------------
    def list(self, path: str = "") -> str:
        self._try_ascii()
        buf = bytearray()
        cmd = "LIST" if not path else f"LIST {path}"
        self._download(cmd, buf.extend)
        return bytes(buf).decode("utf-8", errors="replace")

    def ls(self, path: str = "") -> str:
        return self.list(path)

    def nlst(self, path: str = "") -> list[str]:
        self._try_ascii()
        buf = bytearray()
        cmd = "NLST" if not path else f"NLST {path}"
        self._download(cmd, buf.extend)
        text = bytes(buf).decode("utf-8", errors="replace")
        return [ln for ln in text.splitlines() if ln != ""]

    def retrbinary(self, remote: str, fileobj_or_path=None) -> int:
        self.set_type("I")
        dest = fileobj_or_path

        def _sink(chunk):
            if dest is None:
                return
            if hasattr(dest, "write"):
                try:
                    dest.write(chunk)
                except TypeError:
                    dest.write(chunk.decode("utf-8", errors="replace"))
            else:
                raise TypeError("fileobj_or_path must be a path, a binary file object, or None")

        if dest is not None and not hasattr(dest, "write"):
            # Download to a temp file in the destination directory and
            # atomically replace the target only after the transfer
            # (incl. the final reply check) succeeds, so a refused or
            # failed RETR never truncates an existing local file.
            dest_path = os.fspath(dest)
            dest_dir = os.path.dirname(os.path.abspath(dest_path))
            fd, tmp_path = tempfile.mkstemp(prefix=".ftp-get-", dir=dest_dir)
            try:
                try:
                    tmp_file = os.fdopen(fd, "wb")
                except BaseException:
                    os.close(fd)
                    raise
                with tmp_file as f:
                    total = self._download(f"RETR {remote}", f.write)
                os.replace(tmp_path, dest_path)
                return total
            except BaseException:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise
        return self._download(f"RETR {remote}", _sink)

    def storbinary(self, local_fileobj_or_path, remote: str) -> int:
        self.set_type("I")

        def _file_chunks(f):
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                yield chunk

        source = local_fileobj_or_path
        if hasattr(source, "read"):
            return self._upload(f"STOR {remote}", _file_chunks(source))
        if isinstance(source, (bytes, bytearray, memoryview)):
            return self._upload(f"STOR {remote}", [bytes(source)])
        with open(os.fspath(source), "rb") as f:
            return self._upload(f"STOR {remote}", _file_chunks(f))

    def get(self, remote: str, local) -> int:
        return self.retrbinary(remote, local)

    def put(self, local, remote: str) -> int:
        return self.storbinary(local, remote)
