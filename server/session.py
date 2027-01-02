"""Per-connection FTP session, command loop, and redacted JSONL logging.

The session owns the data-channel lifecycle (PASV listener / PORT target /
pending raw socket). Command semantics live in command_handler.py and the
raw-socket plumbing in data_connection.py.
"""
import asyncio
import json
import logging
import time
import uuid
from dataclasses import dataclass

from . import data_connection as dc
from . import filesystem as fs
from . import protocol as p
from .command_handler import CommandHandler
from .command_parser import CommandLineReader, parse_command
from .users import User

USER_PROVIDED = "USER_PROVIDED"
AUTHENTICATED = "AUTHENTICATED"
UNAUTHENTICATED = "UNAUTHENTICATED"


@dataclass
class SessionState:
    state: str = UNAUTHENTICATED
    username: str | None = None
    user: User | dict[str, object] | None = None
    cwd: str = "/"
    transfer_type: str = "I"
    # Data-channel setup state; all of it is cleared by _reset_data().
    pasv_server: dc.PassiveListener | None = None
    pasv_future: asyncio.Future[dc.PendingDataConnection] | None = None
    port_target: tuple[str, int] | None = None


class ClientSession:
    def __init__(self, reader, writer, users, policy, logger, config):
        self.reader = reader
        self.writer = writer
        self.users = users
        self.policy = policy
        self.logger = logger or logging.getLogger("ftp_server")
        self.config = config
        peer = writer.get_extra_info("peername") or ("127.0.0.1", 0)
        sock = writer.get_extra_info("sockname") or ("127.0.0.1", 0)
        self.peer_ip = peer[0]
        self.peer_port = peer[1] if len(peer) > 1 else 0
        self.local_ip = sock[0]
        self.session_id = uuid.uuid4().hex[:12]
        self.st = SessionState()
        self._pending_data: dc.PendingDataConnection | None = None
        self.should_close = False
        self.parser = CommandLineReader(
            reader,
            max_line_bytes=getattr(config, "max_command_line", 1024),
            idle_timeout=getattr(config, "idle_timeout_seconds", 300),
        )
        self.handler = CommandHandler(self)

    @staticmethod
    def _redact(line):
        cmd, _arg = parse_command(line)
        return "PASS ***" if cmd == "PASS" else line

    def _log(self, direction, line, code=None):
        safe_line = self._redact(line)
        cmd, arg = parse_command(safe_line)
        self.logger.info(json.dumps({
            "ts": time.time(),
            "session_id": self.session_id,
            "peer_ip": self.peer_ip,
            "peer_port": self.peer_port,
            "dir": direction,
            "command": cmd,
            "arg": "***" if cmd == "PASS" else arg,
            "line": safe_line,
            "code": code,
        }))

    async def _send(self, code, message):
        line = p.reply(code, message)
        self.writer.write(line.encode("utf-8"))
        await self.writer.drain()
        self._log("send", line.rstrip("\r\n"), code)

    def _user_root(self):
        user = self.st.user
        if user is None:
            return None
        if isinstance(user, User):
            return user.root
        elif isinstance(user, dict):
            return user.get("root")
        else:
            return None

    def _resolve_path(self, arg):
        root = self._user_root()
        return None if root is None else fs.resolve_path(root, self.st.cwd, arg)

    def _virtual_cwd(self, target):
        return fs.virtual_cwd(self._user_root(), target)

    # --- data connection lifecycle (Day 5)
    def _reset_data(self):
        """Release every outstanding data-channel resource: PASV listener +
        accept task, unconsumed raw socket, and the PORT target.

        Called by: new PASV, switching to PORT, after every transfer (success
        or failure), on data timeout, and in run()'s finally on session exit.
        """
        if self.st.pasv_server is not None:
            try:
                self.st.pasv_server.close()
            except Exception:
                pass
        if self.st.pasv_future is not None and not self.st.pasv_future.done():
            self.st.pasv_future.cancel()
        if self._pending_data is not None:
            self._pending_data.close()
            self._pending_data = None
        self.st.pasv_server = None
        self.st.pasv_future = None
        self.st.port_target = None

    def _data_timeout(self):
        return getattr(self.config, "data_timeout_seconds", 10.0)

    async def _obtain_pending_connection(self):
        """Return the connected RAW data socket for the next transfer.

        PASV: wait (bounded by data_timeout_seconds) for the one-shot accept
              future; on timeout -> _reset_data() + OSError (caller sends 425).
        PORT: connect out to the one-shot PORT target (cleared immediately so
              a failed transfer can never reuse a stale target).
        """
        timeout = self._data_timeout()
        if self.st.pasv_future is not None:
            fut = self.st.pasv_future
            try:
                pending = await asyncio.wait_for(fut, timeout=timeout)
            except (asyncio.TimeoutError, TimeoutError):
                self._reset_data()
                raise OSError("timed out waiting for PASV data connection") from None
            # Defensive re-check; the listener already filters peers on accept.
            try:
                ok = self.policy.validate_pasv_peer(self.peer_ip, pending.peer_ip)
            except Exception:
                ok = True
            if not ok:
                pending.close()
                self._reset_data()
                raise OSError("PASV data peer rejected")
            self._pending_data = pending
            return pending
        if self.st.port_target is not None:
            ip, port = self.st.port_target
            self.st.port_target = None  # one-shot whatever happens next
            pending = await dc.open_active_raw(ip, port, timeout=timeout)
            self._pending_data = pending
            return pending
        raise OSError("no PASV/PORT set up before transfer command")

    async def _finalize_pending_connection(self, pending):
        """Wrap the pending raw socket into (reader, writer) streams.
        Baseline is plaintext; Day 14 adds TLS here without touching callers.
        """
        try:
            reader, writer = await pending.finalize(timeout=self._data_timeout())
        except BaseException:
            pending.close()
            if self._pending_data is pending:
                self._pending_data = None
            self._reset_data()
            raise
        if self._pending_data is pending:
            self._pending_data = None
        return reader, writer

    async def _close_data_connection(self, writer):
        """Close the data streams, then release any remaining setup state."""
        if writer is not None:
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=2)
            except Exception:
                pass
        self._reset_data()

    # --- main loop 
    async def run(self):
        try:
            await self._send(p.R_220_WELCOME, "FTP server ready")
            while not self.should_close:
                result = await self.parser.read_line()
                if result.kind == "eof":
                    break
                if result.kind == "timeout":
                    await self._send(p.R_421_SERVICE_NOT_AVAILABLE, "idle timeout")
                    break
                if result.kind == "too_long_close":
                    break
                if result.kind == "too_long":
                    await self._send(p.R_500_SYNTAX_ERROR, "command line too long")
                    continue
                if result.kind == "bare_lf":
                    await self._send(p.R_500_SYNTAX_ERROR, "commands must end with CRLF")
                    continue
                cmd, arg = parse_command(result.text or "")
                if not cmd:
                    await self._send(p.R_500_SYNTAX_ERROR, "empty command")
                    continue
                self._log("recv", result.text or "")
                await self.handler.dispatch(cmd, arg)
        except asyncio.CancelledError:
            raise
        except (ConnectionError, OSError):
            pass  # peer reset / broken pipe: end this session quietly
        except Exception as exc:  # one bad session must never kill the server
            try:
                self.logger.info(json.dumps({
                    "ts": time.time(), "session_id": self.session_id,
                    "peer_ip": self.peer_ip, "event": "session_error",
                    "error": repr(exc),
                }))
            except Exception:
                pass
        finally:
            self._reset_data()
            try:
                self.writer.close()
            except Exception:
                pass
            try:
                await asyncio.wait_for(self.writer.wait_closed(), timeout=1)
            except Exception:
                pass
