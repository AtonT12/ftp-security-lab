"""Per-connection FTP session: the RFC 959 command/state machine.

This is the file worth reading closely before touching anything
else -- it is where protocol semantics live (spec section 5.1,
table FR-1..FR-10). Transport concerns live in data_channel.py;
security decisions are delegated to a SecurityPolicy instance
(security_policy.py), so this file is IDENTICAL between the baseline
and v2 servers -- only the policy object passed in changes.
"""
import asyncio
import json
import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Tuple

from . import protocol as p
from . import data_channel as dc

UNAUTH = "UNAUTH"
USER_SENT = "USER_SENT"
AUTH = "AUTH"


@dataclass
class SessionState:
    state: str = UNAUTH
    username: Optional[str] = None
    user: object = None
    cwd: str = "/"
    transfer_type: str = "I"
    pasv_server: object = None
    pasv_future: object = None
    port_target: Optional[Tuple[str, int]] = None


class ClientSession:
    def __init__(self, reader, writer, users, policy, logger, config):
        self.reader = reader
        self.writer = writer
        self.users = users
        self.policy = policy
        self.logger = logger
        self.config = config
        self.peer_ip = writer.get_extra_info("peername")[0]
        self.local_ip = writer.get_extra_info("sockname")[0]
        self.session_id = uuid.uuid4().hex[:8]
        self.st = SessionState()

    # ---- logging / reply helpers --------------------------------------
    @staticmethod
    def _redact(line: str) -> str:
        """Mask the password argument before anything touches disk.

        Matches the command token exactly (not a bare startswith), so
        this only fires on PASS itself -- never on, say, a LIST
        argument that happens to start with those letters.
        """
        stripped = line.strip()
        cmd = stripped.split(" ", 1)[0] if stripped else ""
        if cmd.upper() == "PASS":
            return "PASS ***"
        return stripped

    def _log(self, direction: str, line: str, code: int = None):
        rec = {
            "ts": time.time(),
            "session": self.session_id,
            "peer": self.peer_ip,
            "dir": direction,  # "recv" | "send"
            "line": self._redact(line),
            "code": code,
        }
        self.logger.info(json.dumps(rec))

    async def _send(self, code: int, message: str):
        line = p.reply(code, message)
        self.writer.write(line.encode())
        await self.writer.drain()
        self._log("send", line, code)

    def _resolve_path(self, arg: str):
        """Resolve a client-supplied path against cwd + user root.

        Returns an absolute, symlink-resolved path (as a str), or
        None if it would escape the user's root. normpath alone only
        collapses "..", so a symlink planted inside the root (e.g.
        pointing at /tmp) would sail through a plain prefix check
        untouched -- Path.resolve() follows symlinks before the
        containment check runs, which is what actually closes the
        jail. We reject escapes rather than silently clamping them,
        so a real bug surfaces as a clean 550 instead of hiding.
        """
        base = os.path.normpath(os.path.join(self.st.user.root, self.st.cwd.lstrip("/")))
        candidate = os.path.normpath(os.path.join(base, arg))
        try:
            root = Path(self.st.user.root).resolve()
            target = Path(candidate).resolve()
        except OSError:
            # e.g. a symlink loop (ELOOP) -- unavailable, not a crash.
            return None
        if target != root and root not in target.parents:
            return None
        return str(target)

    # ---- main loop -------------------------------------------------------
    async def run(self):
        await self._send(p.R_220_WELCOME, "ftp-sec-lab server ready")
        try:
            while True:
                raw = await asyncio.wait_for(
                    self.reader.readline(), timeout=self.config.idle_timeout_seconds
                )
                if not raw:
                    break
                if len(raw) > self.config.max_command_line:
                    await self._send(p.R_500_SYNTAX_ERROR, "command line too long")
                    continue
                line = raw.decode(errors="replace").strip("\r\n")
                if not line:
                    continue
                self._log("recv", line)
                await self._dispatch(line)
        except asyncio.TimeoutError:
            await self._send(p.R_421_SERVICE_NOT_AVAILABLE, "idle timeout, closing connection")
        except ConnectionResetError:
            pass
        finally:
            self._reset_data()
            self.writer.close()

    async def _dispatch(self, line: str):
        if " " in line:
            cmd, arg = line.split(" ", 1)
        else:
            cmd, arg = line, ""
        cmd = cmd.upper()
        handler = getattr(self, f"cmd_{cmd}", None)
        if handler is None:
            await self._send(p.R_502_NOT_IMPLEMENTED, f"{cmd} not implemented")
            return
        needs_auth = cmd not in ("USER", "PASS", "QUIT", "SYST", "HELP", "NOOP")
        if needs_auth and self.st.state != AUTH:
            await self._send(p.R_530_NOT_LOGGED_IN, "please login with USER and PASS")
            return
        await handler(arg)

    # ---- commands: FR-2 auth -------------------------------------------
    async def cmd_USER(self, arg: str):
        if not arg:
            await self._send(p.R_501_SYNTAX_ERROR_PARAMS, "USER requires a username")
            return
        self.st.username = arg
        self.st.state = USER_SENT
        await self._send(p.R_331_NEED_PASSWORD, f"password required for {arg}")

    async def cmd_PASS(self, arg: str):
        if self.st.state != USER_SENT:
            await self._send(p.R_503_BAD_SEQUENCE, "USER required before PASS")
            return
        allowed, retry_after = self.policy.check_login_allowed(self.peer_ip, self.st.username)
        if not allowed:
            await self._send(
                p.R_421_SERVICE_NOT_AVAILABLE, f"too many attempts, retry in {retry_after:.0f}s"
            )
            return
        user = self.users.get(self.st.username)
        success = user is not None and user.password == arg
        self.policy.record_login_attempt(self.peer_ip, self.st.username, success)
        if not success:
            self.st.state = UNAUTH
            await self._send(p.R_530_NOT_LOGGED_IN, "login incorrect")
            return
        self.st.user = user
        self.st.state = AUTH
        self.st.cwd = "/"
        await self._send(p.R_230_LOGGED_IN, f"user {self.st.username} logged in")

    async def cmd_QUIT(self, arg: str):
        await self._send(p.R_221_GOODBYE, "goodbye")
        self.writer.close()

    async def cmd_SYST(self, arg: str):
        await self._send(p.R_215_SYSTEM_TYPE, "UNIX Type: L8")

    async def cmd_NOOP(self, arg: str):
        await self._send(p.R_200_OK, "noop")

    # ---- commands: FR-4/5 housekeeping ----------------------------------
    async def cmd_TYPE(self, arg: str):
        arg = arg.strip().upper()
        if arg not in ("A", "I"):
            await self._send(p.R_504_NOT_IMPLEMENTED_FOR_PARAM, f"TYPE {arg} not supported")
            return
        self.st.transfer_type = arg
        await self._send(p.R_200_OK, f"type set to {arg}")

    async def cmd_PWD(self, arg: str):
        await self._send(p.R_257_PATHNAME_CREATED, f'"{self.st.cwd}" is the current directory')

    async def cmd_CWD(self, arg: str):
        target = self._resolve_path(arg)
        if target is None or not os.path.isdir(target):
            await self._send(p.R_550_FILE_UNAVAILABLE, "no such directory")
            return
        rel = os.path.relpath(target, self.st.user.root)
        self.st.cwd = "/" if rel == "." else "/" + rel
        await self._send(p.R_250_FILE_ACTION_OK, "directory changed")

    async def cmd_CDUP(self, arg: str):
        await self.cmd_CWD("..")

    # ---- commands: FR-6/7 data connection setup -------------------------
    def _reset_data(self):
        """Close any outstanding PASV listener and clear data-connection
        state (bug #4). Must run before setting up a new PASV/PORT,
        after a transfer finishes, on a PASV-wait timeout, and when
        the session itself ends -- otherwise an aborted or superseded
        PASV leaves its listening port open on labnet indefinitely.
        """
        if self.st.pasv_server is not None:
            self.st.pasv_server.close()
        if self.st.pasv_future is not None and not self.st.pasv_future.done():
            self.st.pasv_future.cancel()
        self.st.pasv_server = None
        self.st.pasv_future = None
        self.st.port_target = None

    async def cmd_PASV(self, arg: str):
        self._reset_data()  # close a previous PASV listener, if any
        server, port, fut = await dc.open_passive_listener(self.local_ip)
        self.st.pasv_server = server
        self.st.pasv_future = fut
        await self._send(
            p.R_227_PASSIVE_MODE,
            f"entering passive mode {dc.format_pasv_reply(self.local_ip, port)}",
        )

    async def cmd_PORT(self, arg: str):
        try:
            ip, port = dc.parse_port_args(arg)
        except ValueError:
            await self._send(p.R_501_SYNTAX_ERROR_PARAMS, "malformed PORT argument")
            return
        ok, reason = self.policy.validate_port_target(self.peer_ip, ip, port)
        if not ok:
            await self._send(p.R_501_SYNTAX_ERROR_PARAMS, reason or "PORT target rejected")
            return
        self._reset_data()  # close a previous PASV listener, if any
        self.st.port_target = (ip, port)
        await self._send(p.R_200_OK, "PORT command successful")

    async def _open_data_connection(self):
        if self.st.pasv_future is not None:
            try:
                return await asyncio.wait_for(self.st.pasv_future, timeout=10)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                # Don't leave the listener behind, and don't leave
                # pasv_future pointing at an already-cancelled future
                # for the *next* command to trip over (bug #4).
                self._reset_data()
                raise OSError("timed out waiting for PASV data connection")
        if self.st.port_target is not None:
            ip, port = self.st.port_target
            return await dc.open_active_connection(ip, port)
        raise OSError("no PASV/PORT set up before transfer command")

    def _close_data_connection(self, writer):
        """Close the data transfer socket, then reset PASV/PORT state
        so the listener doesn't outlive the transfer that used it."""
        if writer is not None:
            writer.close()
        self._reset_data()

    # ---- commands: FR-8 transfers ---------------------------------------
    async def cmd_LIST(self, arg: str):
        target = self._resolve_path(arg or ".")
        if target is None or not os.path.isdir(target):
            await self._send(p.R_550_FILE_UNAVAILABLE, "no such directory")
            return
        try:
            _, writer = await self._open_data_connection()
        except (OSError, asyncio.TimeoutError):
            await self._send(p.R_425_CANT_OPEN_DATA_CONN, "cannot open data connection")
            return
        await self._send(p.R_150_OPENING_DATA, "opening data connection for LIST")
        try:
            lines = []
            for name in sorted(os.listdir(target)):
                full = os.path.join(target, name)
                try:
                    st = os.stat(full)
                except OSError:
                    # A dangling symlink or an entry that vanished
                    # mid-listing -- skip it, don't abort the whole
                    # LIST and leave the client hanging (bug #3).
                    continue
                kind = "d" if os.path.isdir(full) else "-"
                lines.append(f"{kind}rw-r--r-- 1 ftp ftp {st.st_size:>10} {name}")
            body = ("\r\n".join(lines) + ("\r\n" if lines else "")).encode()
            writer.write(body)
            await writer.drain()
        except OSError as e:
            self._close_data_connection(writer)
            await self._send(p.R_426_CONN_CLOSED_TRANSFER_ABORTED, f"transfer aborted: {e}")
            return
        self._close_data_connection(writer)
        await self._send(p.R_226_TRANSFER_COMPLETE, "directory send ok")

    async def cmd_RETR(self, arg: str):
        target = self._resolve_path(arg)
        if target is None or not os.path.isfile(target):
            await self._send(p.R_550_FILE_UNAVAILABLE, "file not found")
            return
        try:
            _, writer = await self._open_data_connection()
        except (OSError, asyncio.TimeoutError):
            await self._send(p.R_425_CANT_OPEN_DATA_CONN, "cannot open data connection")
            return
        await self._send(p.R_150_OPENING_DATA, "opening data connection for RETR")
        try:
            with open(target, "rb") as f:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    writer.write(chunk)
                    await writer.drain()
        except OSError as e:
            # e.g. the file vanished or became unreadable mid-transfer
            self._close_data_connection(writer)
            await self._send(p.R_426_CONN_CLOSED_TRANSFER_ABORTED, f"transfer aborted: {e}")
            return
        self._close_data_connection(writer)
        await self._send(p.R_226_TRANSFER_COMPLETE, "transfer complete")

    async def cmd_STOR(self, arg: str):
        target = self._resolve_path(arg)
        if target is None:
            await self._send(p.R_550_FILE_UNAVAILABLE, "invalid path")
            return
        parent = os.path.dirname(target)
        if not os.path.isdir(parent):
            # Checked *before* 150/opening the data connection, so
            # this is a clean 550 instead of a crash once STOR tries
            # to open a file in a directory that doesn't exist.
            await self._send(p.R_550_FILE_UNAVAILABLE, "target directory does not exist")
            return
        try:
            reader, writer = await self._open_data_connection()
        except (OSError, asyncio.TimeoutError):
            await self._send(p.R_425_CANT_OPEN_DATA_CONN, "cannot open data connection")
            return
        await self._send(p.R_150_OPENING_DATA, "opening data connection for STOR")
        # Write to a temp file in the same directory and only rename
        # it over the target on a clean EOF (bug #5). If the transfer
        # errors out partway, the old file is never touched.
        tmp_path = f"{target}.part-{uuid.uuid4().hex[:8]}"
        try:
            with open(tmp_path, "wb") as f:
                while True:
                    chunk = await reader.read(65536)
                    if not chunk:
                        break
                    f.write(chunk)
        except OSError as e:
            self._close_data_connection(writer)
            try:
                os.remove(tmp_path)
            except OSError:
                pass
            await self._send(p.R_426_CONN_CLOSED_TRANSFER_ABORTED, f"transfer aborted: {e}")
            return
        os.replace(tmp_path, target)  # atomic on the same filesystem
        self._close_data_connection(writer)
        await self._send(p.R_226_TRANSFER_COMPLETE, "transfer complete")
