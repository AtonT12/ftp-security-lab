"""FR command dispatch and business logic (spec 5.1, section 7).

All baseline/v2 differences go through session.policy (and the
require_tls_for_login / require_prot_p helpers on the session); this
handler contains no mode branches of its own.
"""
import asyncio
import hmac
import os
import ssl
import uuid

from . import protocol as p
from . import data_connection as dc
from . import filesystem as fs
# Duplicated literals (not imported from session) to avoid a circular import.
AUTHENTICATED = "AUTHENTICATED"
USER_PROVIDED = "USER_PROVIDED"
UNAUTHENTICATED = "UNAUTHENTICATED"

KNOWN_COMMANDS = {
    "USER", "PASS", "QUIT", "SYST", "NOOP", "HELP", "TYPE",
    "PWD", "CWD", "CDUP", "PASV", "PORT", "LIST", "NLST",
    "RETR", "STOR", "AUTH", "PBSZ", "PROT",
}
PRE_AUTH_COMMANDS = {"USER", "PASS", "QUIT", "AUTH"}


class CommandHandler:
    def __init__(self, session):
        self.s = session

    # ---- dispatch / gating ---------------------------------------------------
    async def dispatch(self, cmd, arg):
        s = self.s
        if cmd not in KNOWN_COMMANDS:
            await s._send(p.R_502_NOT_IMPLEMENTED, f"{cmd} not implemented")
            return
        if s.st.state != AUTHENTICATED:
            # PBSZ/PROT may precede login only once the control channel
            # is already TLS-upgraded (RFC 4217 client order); in
            # plaintext they are ordinary pre-login commands -> 530.
            tls_early = cmd in ("PBSZ", "PROT") and s.tls_active
            if cmd not in PRE_AUTH_COMMANDS and not tls_early:
                await s._send(p.R_530_NOT_LOGGED_IN, "please login with USER and PASS")
                return
        handler = getattr(self, f"cmd_{cmd}")
        await handler(arg)

    # ---- helpers ---------------------------------------------------------------
    def _data_timeout(self):
        return getattr(self.s.config, "data_timeout_seconds", 10.0)

    async def _check_prot_p(self):
        if self.s.require_prot_p and not self.s.prot_p:
            await self.s._send(p.R_534_POLICY_DARK, "PROT P required for data transfers")
            return False
        return True

    async def _begin_transfer(self, msg):
        """Obtain raw pending data socket, send 150, then finalize streams.

        Ordering tolerates both client styles:
          * early handshake (curl/lftp/custom client): wraps the data
            socket right after connecting, possibly before sending the
            transfer command. No StreamReader exists yet, so its
            ClientHello sits in the kernel buffer -- or in the
            background handshake task started at PASV-accept time.
          * late handshake (stdlib ftplib): wraps only after reading
            150. We start the background handshake task now (it waits
            for the ClientHello), send 150 without waiting for it,
            then await the task in finalize.
        """
        s = self.s
        try:
            pending = await s._obtain_pending_connection()
        except (OSError, asyncio.TimeoutError, TimeoutError):
            await s._send(p.R_425_CANT_OPEN_DATA_CONN, "cannot open data connection")
            return None, None
        s._start_pending_tls(pending)
        await s._send(p.R_150_OPENING_DATA, msg)
        try:
            reader, writer = await s._finalize_pending_connection(pending)
        except Exception:
            await s._close_data_connection(None)
            if s.prot_p:
                await s._send(p.R_426_CONN_CLOSED_TRANSFER_ABORTED,
                              "data connection TLS upgrade failed")
            else:
                await s._send(p.R_426_CONN_CLOSED_TRANSFER_ABORTED,
                              "cannot open data connection")
            return None, None
        return reader, writer

    async def _write_all(self, writer, data: bytes):
        writer.write(data)
        await asyncio.wait_for(writer.drain(), timeout=self._data_timeout())

    # ---- FR-2 auth ---------------------------------------------------------------
    async def cmd_USER(self, arg):
        s = self.s
        if s.st.state == AUTHENTICATED:
            await s._send(p.R_503_BAD_SEQUENCE, "already logged in")
            return
        if not arg.strip():
            await s._send(p.R_501_SYNTAX_ERROR_PARAMS, "USER requires a username")
            return
        if s.require_tls_for_login and not s.tls_active:
            await s._send(p.R_534_POLICY_DARK, "TLS required for login",
                          auth_result="tls_required")
            return
        s.st.username = arg.strip()
        s.st.state = USER_PROVIDED
        await s._send(p.R_331_NEED_PASSWORD, f"password required for {arg.strip()}")

    async def cmd_PASS(self, arg):
        s = self.s
        if s.st.state == AUTHENTICATED:
            await s._send(p.R_503_BAD_SEQUENCE, "already logged in",
                          auth_result="bad_sequence")
            return
        if s.require_tls_for_login and not s.tls_active:
            await s._send(p.R_534_POLICY_DARK, "TLS required for login",
                          auth_result="tls_required")
            return
        if s.st.state != USER_PROVIDED:
            await s._send(p.R_503_BAD_SEQUENCE, "USER required before PASS",
                          auth_result="bad_sequence")
            return
        allowed, retry_after = s.policy.check_login_allowed(s.peer_ip, s.st.username)
        if not allowed:
            await s._send(p.R_421_SERVICE_NOT_AVAILABLE,
                          f"too many attempts, retry in {retry_after:.0f}s",
                          auth_result="locked")
            return
        user = s.users.get(s.st.username)
        password = arg.strip()
        success = user is not None and hmac.compare_digest(
            str(user.password).encode(), password.encode())
        s.policy.record_login_attempt(s.peer_ip, s.st.username, success)
        if not success:
            s.st.state = UNAUTHENTICATED
            s.st.username = None
            s.st.user = None
            await s._send(p.R_530_NOT_LOGGED_IN, "login incorrect",
                          auth_result="failure")
            return
        s.st.user = user
        s.st.state = AUTHENTICATED
        s.st.cwd = "/"
        await s._send(p.R_230_LOGGED_IN, f"user {s.st.username} logged in",
                      auth_result="success")

    async def cmd_QUIT(self, arg):
        await self.s._send(p.R_221_GOODBYE, "goodbye")
        self.s.should_close = True

    async def cmd_SYST(self, arg):
        await self.s._send(p.R_215_SYSTEM_TYPE, "UNIX Type: L8")

    async def cmd_NOOP(self, arg):
        await self.s._send(p.R_200_OK, "OK")

    async def cmd_HELP(self, arg):
        await self.s._send(p.R_214_HELP, "commands: USER PASS QUIT SYST TYPE PWD CWD CDUP PASV PORT LIST NLST RETR STOR")

    # ---- I3a/I3b TLS ---------------------------------------------------------------
    async def cmd_AUTH(self, arg):
        s = self.s
        mech = arg.strip().upper()
        if mech not in ("TLS", "SSL"):
            await s._send(p.R_502_NOT_IMPLEMENTED, "AUTH mechanism not implemented")
            return
        if not getattr(s.policy, "allows_tls", False) or s.ssl_context is None:
            await s._send(p.R_502_NOT_IMPLEMENTED, "AUTH TLS not implemented")
            return
        if s.tls_active:
            await s._send(p.R_234_SECURITY_MECHANISM_OK, "TLS already active")
            return
        if s.st.state == AUTHENTICATED:
            await s._send(p.R_503_BAD_SEQUENCE, "AUTH TLS must precede login")
            return
        # Fail closed on pipelined plaintext: anything already buffered
        # would otherwise be parsed as commands after the TLS upgrade.
        if s._has_buffered_input():
            await s._send(p.R_500_SYNTAX_ERROR, "unexpected data before TLS handshake")
            s.should_close = True
            return
        await s._send(p.R_234_SECURITY_MECHANISM_OK, "proceed with TLS negotiation")
        if s._has_buffered_input():
            s.should_close = True
            return
        try:
            await s.writer.start_tls(
                s.ssl_context, ssl_handshake_timeout=self._data_timeout())
        except Exception:
            s.should_close = True
            return
        s.tls_active = True

    async def cmd_PBSZ(self, arg):
        s = self.s
        if not getattr(s.policy, "allows_tls", False):
            await s._send(p.R_502_NOT_IMPLEMENTED, "PBSZ not implemented")
            return
        if not s.tls_active:
            await s._send(p.R_534_POLICY_DARK, "PBSZ requires TLS")
            return
        if arg.strip() != "0":
            await s._send(p.R_504_NOT_IMPLEMENTED_FOR_PARAM, "PBSZ 0 only")
            return
        s.pbsz = 0
        await s._send(p.R_200_OK, "PBSZ=0")

    async def cmd_PROT(self, arg):
        s = self.s
        if not getattr(s.policy, "allows_tls", False):
            await s._send(p.R_502_NOT_IMPLEMENTED, "PROT not implemented")
            return
        level = arg.strip().upper()
        if level == "P":
            if not s.tls_active:
                await s._send(p.R_534_POLICY_DARK, "PROT P requires TLS")
                return
            s.prot_p = True
            await s._send(p.R_200_OK, "PROT P")
        elif level == "C":
            s.prot_p = False
            await s._send(p.R_200_OK, "PROT C")
        else:
            await s._send(p.R_504_NOT_IMPLEMENTED_FOR_PARAM, f"PROT {level} not supported")

    # ---- FR-4/5 housekeeping -------------------------------------------------------
    async def cmd_TYPE(self, arg):
        tokens = arg.strip().upper().split()
        if tokens in (["A"], ["A", "N"]):
            self.s.st.transfer_type = "A"
            await self.s._send(p.R_200_OK, "type set to A")
        elif tokens == ["I"]:
            self.s.st.transfer_type = "I"
            await self.s._send(p.R_200_OK, "type set to I")
        else:
            await self.s._send(p.R_504_NOT_IMPLEMENTED_FOR_PARAM,
                               f"TYPE {arg.strip()} not supported")

    async def cmd_PWD(self, arg):
        cwd = self.s.st.cwd.replace('"', '""')
        await self.s._send(p.R_257_PATHNAME_CREATED,
                           f'"{cwd}" is the current directory')

    async def cmd_CWD(self, arg):
        s = self.s
        if not arg.strip():
            await s._send(p.R_501_SYNTAX_ERROR_PARAMS, "CWD requires a directory")
            return
        target = s._resolve_path(arg)
        if target is None or not target.is_dir():
            await s._send(p.R_550_FILE_UNAVAILABLE, "no such directory")
            return
        s.st.cwd = s._virtual_cwd(target)
        await s._send(p.R_250_FILE_ACTION_OK, "directory changed")

    async def cmd_CDUP(self, arg):
        s = self.s
        target = s._resolve_path(fs.parent_virtual(s.st.cwd))
        if target is None or not target.is_dir():
            await s._send(p.R_550_FILE_UNAVAILABLE, "no such directory")
            return
        s.st.cwd = s._virtual_cwd(target)
        await s._send(p.R_250_FILE_ACTION_OK, "directory changed to parent")

    # ---- FR-6/7 data setup ------------------------------------------------------------
    async def cmd_PASV(self, arg):
        s = self.s
        s._reset_data()
        bind_ip = s.local_ip if "." in s.local_ip else "127.0.0.1"
        try:
            server, port, fut = dc.open_passive_listener(
                bind_ip, policy=s.policy, control_peer_ip=s.peer_ip,
                on_pending=s._maybe_start_early_tls)
        except OSError:
            await s._send(p.R_425_CANT_OPEN_DATA_CONN, "cannot open passive listener")
            return
        s.st.pasv_server = server
        s.st.pasv_future = fut
        await s._send(p.R_227_PASSIVE_MODE,
                      f"entering passive mode {dc.format_pasv_reply(bind_ip, port)}")

    async def cmd_PORT(self, arg):
        s = self.s
        try:
            ip, port = dc.parse_port_args(arg)
        except ValueError:
            await s._send(p.R_501_SYNTAX_ERROR_PARAMS, "malformed PORT argument")
            return
        ok, reason = s.policy.validate_port_target(s.peer_ip, ip, port)
        if not ok:
            await s._send(p.R_501_SYNTAX_ERROR_PARAMS, reason or "PORT target rejected")
            return
        s._reset_data()
        s.st.port_target = (ip, port)
        await s._send(p.R_200_OK, "PORT command successful")

    # ---- FR-8 transfers ------------------------------------------------------------------
    async def cmd_LIST(self, arg):
        await self._do_list(arg, names_only=False)

    async def cmd_NLST(self, arg):
        await self._do_list(arg, names_only=True)

    async def _do_list(self, arg, names_only):
        s = self.s
        if not await self._check_prot_p():
            return
        target = s._resolve_path(arg.strip() or ".")
        if target is None or not (target.is_dir() or target.is_file()):
            await s._send(p.R_550_FILE_UNAVAILABLE, "no such directory",
                          file=arg.strip() or ".")
            return
        lines = []
        if target.is_file():
            entries = [(target.name, str(target))]
        else:
            try:
                names = sorted(os.listdir(target))
            except OSError:
                await s._send(p.R_550_FILE_UNAVAILABLE, "no such directory")
                return
            entries = [(n, os.path.join(str(target), n)) for n in names]
        for name, full in entries:
            try:
                st = os.stat(full)  # dangling symlink/vanished -> skip (bug #3)
            except OSError:
                continue
            if names_only:
                lines.append(name)
            else:
                kind = "d" if os.path.isdir(full) else "-"
                lines.append(f"{kind}rwxr-xr-x 1 ftp ftp {st.st_size:>10} {name}")
        reader, writer = await self._begin_transfer(
            "opening data connection for LIST")
        if writer is None:
            return
        try:
            body = ("\r\n".join(lines) + ("\r\n" if lines else "")).encode()
            if body:
                await self._write_all(writer, body)
        except Exception:
            await s._close_data_connection(writer)
            await s._send(p.R_426_CONN_CLOSED_TRANSFER_ABORTED, "transfer aborted")
            return
        await s._close_data_connection(writer)
        await s._send(p.R_226_TRANSFER_COMPLETE, "directory send ok")

    async def cmd_RETR(self, arg):
        s = self.s
        if not await self._check_prot_p():
            return
        if not arg.strip():
            await s._send(p.R_501_SYNTAX_ERROR_PARAMS, "RETR requires a filename")
            return
        target = s._resolve_path(arg)
        if target is None or not target.is_file():
            await s._send(p.R_550_FILE_UNAVAILABLE, "file not found", file=arg.strip())
            return
        reader, writer = await self._begin_transfer(
            "opening data connection for RETR")
        if writer is None:
            return
        try:
            with open(target, "rb") as f:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    await self._write_all(writer, chunk)
        except Exception:
            await s._close_data_connection(writer)
            await s._send(p.R_426_CONN_CLOSED_TRANSFER_ABORTED, "transfer aborted",
                          file=arg.strip())
            return
        await s._close_data_connection(writer)
        await s._send(p.R_226_TRANSFER_COMPLETE, "transfer complete", file=arg.strip())

    def _is_tls_abrupt_eof(self, exc) -> bool:
        """True only for a clean TLS EOF without close_notify (FIN seen as
        ssl.SSLEOFError / SSLError 'unexpected eof'), as lftp sends for
        small PROT P uploads. Reset/abort errors are NOT clean EOF:
        accepting them would commit a truncated upload after a peer RST.
        Gated on PROT P so plaintext behaviour is unchanged (426).
        """
        if not self.s.prot_p:
            return False
        if isinstance(exc, ssl.SSLEOFError):
            return True
        if isinstance(exc, ssl.SSLError) and "unexpected eof" in str(exc).lower():
            return True
        return False

    @staticmethod
    def _drain_reader_buffer(reader) -> bytes:
        """Recover decrypted bytes already buffered before an abrupt TLS
        EOF exception: StreamReader.read() raises its stored exception
        ahead of returning buffered data, which for small lftp uploads
        would otherwise commit a zero-byte file."""
        buf = getattr(reader, "_buffer", None)
        if not buf:
            return b""
        try:
            data = bytes(buf)
            buf.clear()
            return data
        except Exception:
            return b""

    async def cmd_STOR(self, arg):
        s = self.s
        if not await self._check_prot_p():
            return
        if not arg.strip():
            await s._send(p.R_501_SYNTAX_ERROR_PARAMS, "STOR requires a filename")
            return
        target = s._resolve_path(arg)
        if target is None or target.is_dir():
            await s._send(p.R_550_FILE_UNAVAILABLE, "invalid path", file=arg.strip())
            return
        parent = target.parent
        if not parent.is_dir():
            await s._send(p.R_550_FILE_UNAVAILABLE, "target directory does not exist",
                          file=arg.strip())
            return
        reader, writer = await self._begin_transfer(
            "opening data connection for STOR")
        if writer is None:
            return
        # Temp file in the same dir; atomic os.replace only on clean EOF,
        # so aborted/oversize uploads never corrupt the existing target.
        max_bytes = getattr(s.config, "max_upload_bytes", 128 * 1024 * 1024)
        tmp_path = parent / f".{target.name}.part-{uuid.uuid4().hex[:8]}"
        total = 0
        replaced = False
        error_code, error_msg = None, None
        error_detail = None
        try:
            with open(tmp_path, "wb") as f:
                while True:
                    try:
                        chunk = await asyncio.wait_for(
                            reader.read(65536), timeout=self._data_timeout())
                    except (asyncio.TimeoutError, TimeoutError):
                        error_code, error_msg = (
                            p.R_426_CONN_CLOSED_TRANSFER_ABORTED, "transfer aborted: data timeout")
                        break
                    except (ConnectionError, OSError) as e:
                        if self._is_tls_abrupt_eof(e):
                            # Clean EOF: keep any already-decrypted bytes
                            # sitting in the StreamReader buffer, then commit
                            # the temp file via the 226 path.
                            buffered = self._drain_reader_buffer(reader)
                            if buffered:
                                total += len(buffered)
                                if total > max_bytes:
                                    error_code, error_msg = (
                                        p.R_552_EXCEEDED_STORAGE,
                                        "exceeded storage allocation")
                                else:
                                    f.write(buffered)
                            break
                        error_code, error_msg = (
                            p.R_426_CONN_CLOSED_TRANSFER_ABORTED, "transfer aborted")
                        error_detail = repr(e)
                        break
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        error_code, error_msg = (
                            p.R_552_EXCEEDED_STORAGE, "exceeded storage allocation")
                        break
                    f.write(chunk)
            if error_code is None:
                os.replace(tmp_path, target)
                replaced = True
        except OSError as e:
            error_code, error_msg = p.R_426_CONN_CLOSED_TRANSFER_ABORTED, "transfer aborted"
            error_detail = repr(e)
        finally:
            if not replaced:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
        await s._close_data_connection(writer)
        if error_code is not None:
            extra = {"file": arg.strip()}
            if error_detail is not None:
                extra["error"] = error_detail
            await s._send(error_code, error_msg, **extra)
            return
        await s._send(p.R_226_TRANSFER_COMPLETE, "transfer complete", file=arg.strip())
