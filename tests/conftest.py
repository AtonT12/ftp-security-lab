"""Shared pytest helpers: in-process asyncio server on 127.0.0.1:0, captured
JSONL logger, tmp user roots, and a minimal raw FTP control-connection driver.

Everything here is plain asyncio (no Docker, no third-party deps); tests wrap
async scenarios with asyncio.run(...) so no pytest-asyncio config is needed.
"""
import asyncio
import json
import logging
import re
import uuid

import pytest

from server.config import ServerConfig, TlsConfig
from server.security import SecurityPolicy
from server.server import start_ftp_server
from server.users import User

ALICE_PASSWORD = "alice-secret-1"
BOB_PASSWORD = "bob-secret-1"
READ_TIMEOUT = 5.0

_PASV_RE = re.compile(r"\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)")


def parse_pasv_reply(text):
    m = _PASV_RE.search(text)
    assert m, f"cannot parse PASV reply: {text!r}"
    h1, h2, h3, h4, p1, p2 = (int(x) for x in m.groups())
    return f"{h1}.{h2}.{h3}.{h4}", p1 * 256 + p2


def code_of(line):
    text = line.decode("utf-8", errors="replace") if isinstance(line, bytes) else str(line)
    m = re.match(r"^(\d{3})\b", text)
    return int(m.group(1)) if m else 0


class CaptureHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())

    @property
    def text(self):
        return "\n".join(self.lines)

    def json_records(self):
        out = []
        for line in self.lines:
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out


def make_capture_logger():
    handler = CaptureHandler()
    logger = logging.getLogger(f"ftp-test-{uuid.uuid4().hex}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.handlers.clear()
    logger.addHandler(handler)
    return logger, handler


def make_config(**overrides):
    cfg = ServerConfig(host="127.0.0.1", port=0, policy="baseline",
                       data_timeout_seconds=5.0, idle_timeout_seconds=10.0,
                       tls=TlsConfig())
    for key, value in overrides.items():
        setattr(cfg, key, value)
    return cfg


@pytest.fixture
def alice_root(tmp_path):
    root = tmp_path / "alice"
    root.mkdir(parents=True, exist_ok=True)
    (root / "greeting.txt").write_bytes(b"hello from alice\n")
    return root


@pytest.fixture
def users(alice_root, tmp_path):
    bob = tmp_path / "bob"
    bob.mkdir(parents=True, exist_ok=True)
    (bob / "greeting.txt").write_bytes(b"hello from bob\n")
    return {
        "alice": User("alice", ALICE_PASSWORD, str(alice_root)),
        "bob": User("bob", BOB_PASSWORD, str(bob)),
    }


class RawFTP:
    """Minimal async FTP control-connection driver for protocol tests."""

    def __init__(self, reader, writer):
        self.reader = reader
        self.writer = writer
        self.welcome = b""

    @classmethod
    async def connect(cls, port, host="127.0.0.1", timeout=READ_TIMEOUT):
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout)
        obj = cls(reader, writer)
        obj.welcome = await obj.read_line(timeout=timeout)
        return obj

    async def read_line(self, timeout=READ_TIMEOUT):
        return await asyncio.wait_for(self.reader.readline(), timeout=timeout)

    async def send_raw(self, data: bytes):
        self.writer.write(data)
        await self.writer.drain()

    async def command(self, line: str, timeout=READ_TIMEOUT):
        """Send one CRLF-terminated command; return (code, reply text)."""
        await self.send_raw((line + "\r\n").encode())
        raw = await self.read_line(timeout=timeout)
        return code_of(raw), raw.decode("utf-8", errors="replace").rstrip("\r\n")

    async def login(self, user="alice", password=ALICE_PASSWORD):
        c1, _ = await self.command(f"USER {user}")
        if c1 != 331:
            return c1, None
        c2, _ = await self.command(f"PASS {password}")
        return c1, c2

    async def login_ok(self, user="alice", password=ALICE_PASSWORD):
        c1, c2 = await self.login(user, password)
        assert c1 == 331, f"USER refused: {c1}"
        assert c2 == 230, f"PASS refused: {c2}"
        return self

    async def close(self):
        try:
            self.writer.close()
            await asyncio.wait_for(self.writer.wait_closed(), timeout=2)
        except Exception:
            pass


class RunningServer:
    """Async context manager: start_ftp_server on an ephemeral 127.0.0.1 port."""

    def __init__(self, users, config=None, policy=None):
        self.users = users
        self.config = config or make_config()
        self.policy = policy or SecurityPolicy()
        self.logger, self.log_handler = make_capture_logger()
        self.server = None
        self.port = None

    async def __aenter__(self):
        self.server = await start_ftp_server(
            self.config, self.users, self.policy, self.logger,
            host="127.0.0.1", port=0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, exc_type, exc, tb):
        if self.server is not None:
            self.server.close()
            try:
                await asyncio.wait_for(self.server.wait_closed(), timeout=2)
            except Exception:
                pass
            self.server = None
        return False
