"""Per-connection session: state machine, framing loop, reply/log helpers.

Command semantics live in command_handler.py; transport/data helpers
in data_connection.py; sandbox in filesystem.py. Session holds the
PASV/PORT state (reset on new setup, after transfer, on timeout, on
session end) and PROT state (persists across transfers, per RFC 4217).
"""
import asyncio
import json
import time
import uuid
from dataclasses import dataclass
from typing import Optional, Tuple

from . import protocol as p
from . import data_connection as dc
from . import filesystem as fs
from .command_parser import CommandLineReader, parse_command
from .command_handler import CommandHandler
from .users import User

UNAUTHENTICATED = "UNAUTHENTICATED"
USER_PROVIDED = "USER_PROVIDED"
AUTHENTICATED = "AUTHENTICATED"
# Back-compat aliases (older skeleton names).
UNAUTH = UNAUTHENTICATED
USER_SENT = USER_PROVIDED
AUTH = AUTHENTICATED


@dataclass
class SessionState:
    state: str = UNAUTHENTICATED
    username: Optional[str] = None
    user: object = None
    cwd: str = "/"
    transfer_type: str = "I"
    pasv_server: object = None
    pasv_future: object = None
    port_target: Optional[Tuple[str, int]] = None


def _normalize_users(users):
    out = {}
    for name, u in (users or {}).items():
        if isinstance(u, dict):
            out[name] = User(username=name, password=u["password"], root=u["root"])
        else:
            out[name] = u
    return out


class ClientSession:
    def __init__(self, reader, writer, users, policy, logger, config, ssl_context=None):
        self.reader = reader
        self.writer = writer
        self.users = _normalize_users(users)
        self.policy = policy
        self.logger = logger
        self.config = config
        self.ssl_context = ssl_context
        peer = writer.get_extra_info("peername") or ("127.0.0.1", 0)
        sock = writer.get_extra_info("sockname") or ("127.0.0.1", 0)
        self.peer_ip = peer[0]
        self.peer_port = peer[1] if len(peer) > 1 else 0
        self.local_ip = sock[0]
        self.session_id = uuid.uuid4().hex[:8]
        self.st = SessionState()
        self.tls_active = False
        self.prot_p = False
        self.pbsz = None
        self.should_close = False
        self._pending_data = None
        self._data_is_passive = False
        self._last_command = None
        self.handler = CommandHandler(self)
        self.parser = CommandLineReader(
            reader,
            max_line_bytes=getattr(config, "max_command_line", 1024),
            idle_timeout=getattr(config, "idle_timeout_seconds", 300),
        )

    # ---- policy-derived flags (config OR policy, v2/TLS only) ----------
    @property
    def require_tls_for_login(self):
        if not getattr(self.policy, "allows_tls", False):
            return False
        if getattr(self.policy, "require_tls_for_login", False):
            return True
        tls = getattr(self.config, "tls", None)
        return bool(getattr(tls, "require_tls_for_login", False))

    @property
    def require_prot_p(self):
        if not getattr(self.policy, "allows_tls", False):
            return False
        if getattr(self.policy, "require_prot_p", False):
            return True
        tls = getattr(self.config, "tls", None)
        return bool(getattr(tls, "require_prot_p", False))

    def _has_buffered_input(self) -> bool:
        """True if plaintext already read past the current command line
        (parser buffer or StreamReader buffer) sits ahead of a TLS upgrade."""
        if self.parser.has_buffered_data():
            return True
        if getattr(self.reader, "_buffer", b""):
            return True
        return False

    # ---- logging / reply -------------------------------------------------
    @staticmethod
    def _redact(line: str) -> str:
        stripped = line.strip()
        cmd = stripped.split(" ", 1)[0].split("\t", 1)[0] if stripped else ""
        if cmd.upper() == "PASS":
            return "PASS ***"
        return stripped

    def _log(self, direction, line, code=None, **extra):
        redacted = self._redact(line)
        cmd, arg = parse_command(redacted) if direction == "recv" else ("", "")
        rec = {
            "ts": time.time(),
            "session": self.session_id,
            "session_id": self.session_id,
            "peer": self.peer_ip,
            "peer_ip": self.peer_ip,
            "peer_port": self.peer_port,
            "dir": direction,
            "command": (cmd or self._last_command) if direction == "recv" else self._last_command,
            "arg": ("***" if cmd == "PASS" else arg) if direction == "recv" else None,
            "line": redacted,
            "code": code,
        }
        rec.update(extra)
        try:
            self.logger.info(json.dumps(rec))
        except Exception:
            pass

    async def _send(self, code, message, **extra):
        line = p.reply(code, message)
        self.writer.write(line.encode())
        await self.writer.drain()
        self._log("send", line, code, **extra)

    # ---- filesystem --------------------------------------------------------
    def _user_root(self):
        user = self.st.user
        if user is None:
            return None
        return user["root"] if isinstance(user, dict) else user.root

    def _resolve_path(self, arg):
        root = self._user_root()
        if root is None:
            return None
        return fs.resolve_path(root, self.st.cwd, arg)

    def _virtual_cwd(self, target) -> str:
        return fs.virtual_cwd(self._user_root(), target)

    # ---- data connection state ----------------------------------------------
    def _reset_data(self):
        """Close outstanding PASV listener/accept task, pending raw data
        socket (and any background handshake), clear future + PORT target."""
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
        self._data_is_passive = False

    reset_data = _reset_data

    async def _close_data_connection(self, writer):
        if writer is not None:
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=2)
            except Exception:
                pass
        self._reset_data()

    def _data_timeout(self):
        return getattr(self.config, "data_timeout_seconds", 10.0)

    def _maybe_start_early_tls(self, pending):
        """PASV accept-time callback: if PROT P is on, start the server-side
        TLS handshake in the background immediately, so an early ClientHello
        (curl/lftp/custom clients) is consumed by the TLS transport, not
        lost. Never blocks the command loop."""
        if self.prot_p and self.ssl_context is not None \
                and pending.handshake_task is None:
            pending.start_tls_handshake(self.ssl_context, self._data_timeout())

    # Back-compat alias name used by the PASV listener callback.
    _start_pending_tls = _maybe_start_early_tls

    async def _obtain_pending_connection(self):
        """Get the connected raw pending data socket (no streams created yet)."""
        timeout = self._data_timeout()
        if self.st.pasv_future is not None:
            fut = self.st.pasv_future
            try:
                pending = await asyncio.wait_for(fut, timeout=timeout)
            except (asyncio.TimeoutError, TimeoutError):
                self._reset_data()
                raise OSError("timed out waiting for PASV data connection") from None
            # Peer already validated by the accept task (v2); re-check
            # defensively in case a policy object was swapped.
            try:
                ok = self.policy.validate_pasv_peer(self.peer_ip, pending.peer_ip)
            except Exception:
                ok = True
            if not ok:
                pending.close()
                self._reset_data()
                raise OSError("PASV data peer rejected") from None
            self._pending_data = pending
            self._data_is_passive = True
            return pending
        if self.st.port_target is not None:
            ip, port = self.st.port_target
            self.st.port_target = None  # one-shot whatever happens next
            pending = await dc.open_active_raw(ip, port, timeout=timeout)
            self._pending_data = pending
            self._data_is_passive = False
            return pending
        raise OSError("no PASV/PORT set up before transfer command")

    async def _finalize_pending_connection(self, pending):
        """Create (reader, writer) streams on the pending raw socket:
        TLS server-side when PROT P, plain otherwise. Called after 150."""
        try:
            reader, writer = await dc.finalize_pending(
                pending,
                self.ssl_context if self.prot_p else None,
                self.prot_p,
                self._data_timeout())
        except BaseException:
            pending.close()
            if self._pending_data is pending:
                self._pending_data = None
            self._reset_data()
            raise
        if self._pending_data is pending:
            self._pending_data = None
        return reader, writer

    async def _open_data_connection(self):
        """Back-compat: obtain + finalize in one step (no 150 ordering)."""
        pending = await self._obtain_pending_connection()
        self._start_pending_tls(pending)
        return await self._finalize_pending_connection(pending)

    # ---- main loop ------------------------------------------------------------
    async def run(self):
        try:
            await self._send(p.R_220_WELCOME, "ftp-sec-lab server ready")
            while not self.should_close:
                result = await self.parser.read_line()
                if result.kind == "eof":
                    break
                if result.kind == "too_long_close":
                    self._log("recv", "<line too long, closing>")
                    break
                if result.kind == "timeout":
                    try:
                        await self._send(p.R_421_SERVICE_NOT_AVAILABLE,
                                         "idle timeout, closing connection")
                    except Exception:
                        pass
                    break
                if result.kind == "too_long":
                    self._log("recv", "<command line too long>")
                    await self._send(p.R_500_SYNTAX_ERROR, "command line too long")
                    continue
                text = result.text or ""
                if result.kind == "bare_lf":
                    self._log("recv", text)
                    await self._send(p.R_500_SYNTAX_ERROR, "expected CRLF line ending")
                    continue
                if not text.strip():
                    self._log("recv", text)
                    await self._send(p.R_500_SYNTAX_ERROR, "empty command line")
                    continue
                cmd, arg = parse_command(text)
                self._last_command = cmd or self._last_command
                if not cmd:
                    self._log("recv", text)
                    await self._send(p.R_500_SYNTAX_ERROR, "malformed command line")
                    continue
                self._log("recv", text)
                await self.handler.dispatch(cmd, arg)
        except asyncio.CancelledError:
            raise
        except (ConnectionError, BrokenPipeError, ConnectionResetError, OSError):
            pass
        except Exception as exc:  # one client must never kill the server
            try:
                self._log("send", f"error: {exc!r}")
            except Exception:
                pass
        finally:
            self._reset_data()
            try:
                self.writer.close()
            except Exception:
                pass
