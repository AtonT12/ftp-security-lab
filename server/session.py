"""Per-connection FTP session, command loop, and redacted JSONL logging."""
import json
import logging
import time
import uuid
from dataclasses import dataclass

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


class ClientSession:
    def __init__(self, reader, writer, users, policy, logger, config):
        self.reader = reader
        self.writer = writer
        self.users = users
        self.policy = policy
        self.logger = logger or logging.getLogger("ftp_server")
        self.config = config
        peer = writer.get_extra_info("peername") or ("127.0.0.1", 0)
        self.peer_ip = peer[0]
        self.peer_port = peer[1] if len(peer) > 1 else 0
        self.session_id = uuid.uuid4().hex[:12]
        self.state = SessionState()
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
        user = self.state.user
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
        return None if root is None else fs.resolve_path(root, self.state.cwd, arg)

    def _virtual_cwd(self, target):
        return fs.virtual_cwd(self._user_root(), target)

    async def run(self):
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

        self.writer.close()
        try:
            await self.writer.wait_closed()
        except (ConnectionError, OSError):
            pass
