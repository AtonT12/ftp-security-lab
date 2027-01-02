"""Baseline FTP command dispatch and session business logic."""
import hmac

from . import data_connection as dc
from . import filesystem as fs
from . import protocol as p

AUTHENTICATED = "AUTHENTICATED"
USER_PROVIDED = "USER_PROVIDED"
UNAUTHENTICATED = "UNAUTHENTICATED"

KNOWN_COMMANDS = {
    "USER", "PASS", "QUIT", "SYST", "NOOP", "HELP", "TYPE",
    "PWD", "CWD", "CDUP", "PASV", "PORT",
}
PRE_AUTH_COMMANDS = {"USER", "PASS", "QUIT"}


class CommandHandler:
    def __init__(self, session):
        self.s = session

    async def dispatch(self, cmd, arg):
        if cmd not in KNOWN_COMMANDS:
            await self.s._send(p.R_502_NOT_IMPLEMENTED, f"{cmd} not implemented")
            return
        if self.s.st.state != AUTHENTICATED and cmd not in PRE_AUTH_COMMANDS:
            await self.s._send(p.R_530_NOT_LOGGED_IN, "please login with USER and PASS")
            return
        await getattr(self, f"cmd_{cmd}")(arg)

    async def cmd_USER(self, arg):
        s = self.s
        if s.st.state == AUTHENTICATED:
            await s._send(p.R_503_BAD_SEQUENCE, "already logged in")
        elif not arg.strip():
            await s._send(p.R_501_SYNTAX_ERROR_PARAMS, "USER requires a username")
        else:
            s.st.username = arg.strip()
            s.st.state = USER_PROVIDED
            await s._send(p.R_331_NEED_PASSWORD, "password required")

    async def cmd_PASS(self, arg):
        s = self.s
        if s.st.state != USER_PROVIDED:
            await s._send(p.R_503_BAD_SEQUENCE, "USER required before PASS")
            return
        user = s.users.get(s.st.username)
        supplied = arg.strip().encode("utf-8")
        valid = user is not None and hmac.compare_digest(
            str(user.password).encode("utf-8"), supplied)
        if not valid:
            s.st = type(s.st)()
            await s._send(p.R_530_NOT_LOGGED_IN, "login incorrect")
            return
        s.st.user = user
        s.st.state = AUTHENTICATED
        s.st.cwd = "/"
        await s._send(p.R_230_LOGGED_IN, "login successful")

    async def cmd_QUIT(self, arg):
        await self.s._send(p.R_221_GOODBYE, "goodbye")
        self.s.should_close = True

    async def cmd_SYST(self, arg):
        await self.s._send(p.R_215_SYSTEM_TYPE, "UNIX Type: L8")

    async def cmd_NOOP(self, arg):
        await self.s._send(p.R_200_OK, "OK")

    async def cmd_HELP(self, arg):
        await self.s._send(
            p.R_214_HELP,
            "commands: USER PASS QUIT SYST NOOP HELP TYPE PWD CWD CDUP PASV PORT")

    async def cmd_TYPE(self, arg):
        tokens = arg.strip().upper().split()
        if tokens in (["A"], ["A", "N"]):
            self.s.st.transfer_type = "A"
        elif tokens == ["I"]:
            self.s.st.transfer_type = "I"
        else:
            await self.s._send(p.R_504_NOT_IMPLEMENTED_FOR_PARAM, "unsupported TYPE")
            return
        await self.s._send(p.R_200_OK, f"type set to {self.s.st.transfer_type}")

    async def cmd_PWD(self, arg):
        cwd = self.s.st.cwd.replace('"', '""')
        await self.s._send(p.R_257_PATHNAME_CREATED, f'"{cwd}" is the current directory')

    async def cmd_CWD(self, arg):
        if not arg.strip():
            await self.s._send(p.R_501_SYNTAX_ERROR_PARAMS, "CWD requires a directory")
            return
        target = self.s._resolve_path(arg)
        if target is None or not target.is_dir():
            await self.s._send(p.R_550_FILE_UNAVAILABLE, "no such directory")
            return
        self.s.st.cwd = self.s._virtual_cwd(target)
        await self.s._send(p.R_250_FILE_ACTION_OK, "directory changed")

    async def cmd_CDUP(self, arg):
        target = self.s._resolve_path(fs.parent_virtual(self.s.st.cwd))
        if target is None or not target.is_dir():
            await self.s._send(p.R_550_FILE_UNAVAILABLE, "no such directory")
            return
        self.s.st.cwd = self.s._virtual_cwd(target)
        await self.s._send(p.R_250_FILE_ACTION_OK, "directory changed to parent")

    # FR-6/7 data-channel setup
    async def cmd_PASV(self, arg):
        s = self.s
        s._reset_data()  # a new PASV always discards any previous setup
        bind_ip = s.local_ip if "." in s.local_ip else "127.0.0.1"
        try:
            listener, port, fut = dc.open_passive_listener(
                bind_ip, policy=s.policy, control_peer_ip=s.peer_ip)
        except OSError:
            await s._send(p.R_425_CANT_OPEN_DATA_CONN, "cannot open passive listener")
            return
        s.st.pasv_server = listener
        s.st.pasv_future = fut
        await s._send(
            p.R_227_PASSIVE_MODE,
            f"entering passive mode {dc.format_pasv_reply(bind_ip, port)}")

    async def cmd_PORT(self, arg):
        s = self.s
        try:
            ip, port = dc.parse_port_args(arg)
        except ValueError:
            # Syntax error: do NOT disturb an existing PASV/PORT setup.
            await s._send(p.R_501_SYNTAX_ERROR_PARAMS, "malformed PORT argument")
            return
        # Baseline always allows any target (FR-7, needed for E3);
        # V2Policy (Day 12) rejects foreign IPs / privilege ports here.
        ok, reason = s.policy.validate_port_target(s.peer_ip, ip, port)
        if not ok:
            await s._send(p.R_501_SYNTAX_ERROR_PARAMS, reason or "PORT target rejected")
            return
        s._reset_data()  # switching to PORT discards any PASV listener
        s.st.port_target = (ip, port)
        await s._send(p.R_200_OK, "PORT command successful")
