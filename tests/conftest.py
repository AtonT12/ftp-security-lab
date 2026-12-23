"""Shared fixtures/helpers for the ftp-sec-lab test suite.

Everything runs in-process: an asyncio FTP server bound to
127.0.0.1:0 with tmp_path user roots, driven over a raw async
control connection (plus the sync lab client in a thread where TLS
data channels are exercised). No Docker required.
"""
import asyncio
import logging
import os
import re
import shutil
import socket
import struct
import subprocess
import uuid

import pytest

from server.config import ServerConfig, TlsConfig
from server.security import SecurityPolicy, V2Policy, build_policy
from server.server import start_ftp_server
from server.users import User

ALICE_PASSWORD = "alice-secret-1"
BOB_PASSWORD = "bob-secret-1"
READ_TIMEOUT = 5.0


# --------------------------------------------------------------------------
# Users / sample files
# --------------------------------------------------------------------------

@pytest.fixture
def alice_root(tmp_path):
    return tmp_path / "alice"


@pytest.fixture
def bob_root(tmp_path):
    return tmp_path / "bob"


@pytest.fixture
def users(alice_root, bob_root):
    alice_root.mkdir(parents=True, exist_ok=True)
    (alice_root / "greeting.txt").write_bytes(b"hello from alice\n")
    sub = alice_root / "subdir"
    sub.mkdir(exist_ok=True)
    (sub / "nested.txt").write_bytes(b"nested alice file\n")
    bob_root.mkdir(parents=True, exist_ok=True)
    (bob_root / "greeting.txt").write_bytes(b"hello from bob\n")
    (bob_root / "bob.txt").write_bytes(b"bob private file\n")
    return {
        "alice": User(username="alice", password=ALICE_PASSWORD, root=str(alice_root)),
        "bob": User(username="bob", password=BOB_PASSWORD, root=str(bob_root)),
    }


# --------------------------------------------------------------------------
# Logging capture
# --------------------------------------------------------------------------

class CaptureHandler(logging.Handler):
    """Collects emitted log messages so tests can inspect them."""

    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())

    @property
    def text(self):
        return "\n".join(self.lines)

    def json_records(self):
        """Parsed JSON log lines (non-JSON noise is skipped)."""
        import json
        out = []
        for line in self.lines:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out

    def session_records(self):
        return [r for r in self.json_records() if "session" in r]


def make_capture_logger(handler=None):
    handler = handler or CaptureHandler()
    logger = logging.getLogger(f"ftp-test-{uuid.uuid4().hex}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.handlers.clear()
    logger.addHandler(handler)
    return logger, handler


# --------------------------------------------------------------------------
# Server lifecycle
# --------------------------------------------------------------------------

def make_config(policy="baseline", tls=None, **overrides):
    cfg = ServerConfig(
        host="127.0.0.1",
        port=0,
        policy=policy,
        tls=tls if tls is not None else TlsConfig(),
        data_timeout_seconds=5.0,
        idle_timeout_seconds=30.0,
    )
    for key, value in overrides.items():
        setattr(cfg, key, value)
    return cfg


def make_tls_config(certfile, keyfile, **kw):
    return TlsConfig(certfile=str(certfile), keyfile=str(keyfile), **kw)


class RunningServer:
    """Async context manager around start_ftp_server on an ephemeral port."""

    def __init__(self, users, config=None, policy=None, handler=None):
        self.users = users
        self.config = config if config is not None else make_config()
        self.policy = policy if policy is not None else build_policy(self.config)
        self.logger, self.handler = make_capture_logger(handler)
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
                await self.server.wait_closed()
            except Exception:
                pass
            self.server = None
        return False


@pytest.fixture
def tls_cert_paths(tmp_path):
    """Self-signed cert/key for 127.0.0.1; skipped if openssl is absent."""
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("openssl binary not available for TLS cert fixture")
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    result = subprocess.run(
        [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "2",
         "-subj", "/CN=127.0.0.1"],
        capture_output=True, text=True, timeout=60)
    if result.returncode != 0:
        pytest.skip(f"openssl self-signed generation failed: {result.stderr!r}")
    return str(cert), str(key)


def make_client_ssl_context():
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


# --------------------------------------------------------------------------
# Raw async control connection
# --------------------------------------------------------------------------

_PASV_RE = re.compile(r"\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)")


def parse_pasv_reply(text):
    m = _PASV_RE.search(text)
    assert m, f"cannot parse PASV reply: {text!r}"
    h1, h2, h3, h4, p1, p2 = (int(x) for x in m.groups())
    return f"{h1}.{h2}.{h3}.{h4}", p1 * 256 + p2


def code_of(line):
    """FTP reply code from a raw reply line (bytes or str); 0 if absent/EOF."""
    if isinstance(line, bytes):
        text = line.decode("utf-8", errors="replace")
    else:
        text = str(line)
    m = re.match(r"^(\d{3})\b", text)
    return int(m.group(1)) if m else 0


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

    async def next_code(self, timeout=READ_TIMEOUT):
        return code_of(await self.read_line(timeout=timeout))

    async def send_raw(self, data: bytes):
        self.writer.write(data)
        await self.writer.drain()

    async def command(self, line: str, timeout=READ_TIMEOUT):
        """Send one CRLF-terminated command; return (code, reply text)."""
        await self.send_raw((line + "\r\n").encode())
        raw = await self.read_line(timeout=timeout)
        return code_of(raw), raw.decode("utf-8", errors="replace").rstrip("\r\n")

    async def cmd_code(self, line: str, timeout=READ_TIMEOUT):
        code, _ = await self.command(line, timeout=timeout)
        return code

    async def login(self, user="alice", password=ALICE_PASSWORD):
        """USER then PASS; returns (user_code, pass_code_or_None)."""
        c1, _ = await self.command(f"USER {user}")
        if c1 != 331:
            return c1, None
        c2, _ = await self.command(f"PASS {password}")
        return c1, c2

    async def login_ok(self, user="alice", password=ALICE_PASSWORD):
        c1, c2 = await self.login(user, password)
        assert c1 == 331, f"USER refused: {c1}"
        assert c2 == 230, f"login failed: PASS -> {c2}"
        return self

    async def pasv_connect(self, timeout=READ_TIMEOUT):
        """PASV + connect the data channel; returns (reader, writer, host, port)."""
        code, text = await self.command("PASV")
        assert code == 227, f"PASV refused: {code} {text!r}"
        host, port = parse_pasv_reply(text)
        dr, dw = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout)
        return dr, dw, host, port

    async def wrap_tls(self):
        """Upgrade this control connection to TLS (client side)."""
        await self.writer.start_tls(
            make_client_ssl_context(), server_hostname="127.0.0.1",
            ssl_handshake_timeout=READ_TIMEOUT)

    async def close(self):
        try:
            self.writer.close()
            await asyncio.wait_for(self.writer.wait_closed(), timeout=2)
        except Exception:
            pass


def abrupt_rst(writer):
    """Force an RST on close (SO_LINGER with timeout 0) instead of FIN."""
    try:
        sock = writer.get_extra_info("socket")
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                        struct.pack("ii", 1, 0))
    except Exception:
        pass
    try:
        writer.close()
    except Exception:
        pass


class ActiveListener:
    """One-shot active-mode (PORT) listener on 127.0.0.1, ephemeral port."""

    def __init__(self):
        self.server = None
        self.port = None
        self._future = None

    async def start(self):
        loop = asyncio.get_running_loop()
        self._future = loop.create_future()

        async def _cb(reader, writer):
            if not self._future.done():
                self._future.set_result((reader, writer))
            else:
                writer.close()

        self.server = await asyncio.start_server(_cb, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    def port_arg(self):
        p1, p2 = self.port // 256, self.port % 256
        return f"127,0,0,1,{p1},{p2}"

    async def accept(self, timeout=READ_TIMEOUT):
        return await asyncio.wait_for(asyncio.shield(self._future), timeout=timeout)

    async def close(self):
        if self.server is not None:
            self.server.close()
            try:
                await self.server.wait_closed()
            except Exception:
                pass
            self.server = None


# --------------------------------------------------------------------------
# Transfer helpers (passive / active, plaintext, via RawFTP)
# --------------------------------------------------------------------------

async def _read_all(reader, timeout=READ_TIMEOUT):
    return await asyncio.wait_for(reader.read(-1), timeout=timeout)


async def _close_writer(writer):
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), timeout=2)
    except Exception:
        pass


async def passive_download(raw: RawFTP, cmdline: str):
    """PASV download for LIST/NLST/RETR; returns (data_bytes, final_code)."""
    dr, dw, _h, _p = await raw.pasv_connect()
    code, text = await raw.command(cmdline)
    assert code == 150, f"{cmdline!r} opening reply {code}: {text!r}"
    try:
        data = await _read_all(dr)
    finally:
        await _close_writer(dw)
    final = await raw.read_line()
    return data, code_of(final)


async def passive_upload(raw: RawFTP, path: str, data: bytes):
    """PASV STOR upload; returns final reply code."""
    dr, dw, _h, _p = await raw.pasv_connect()
    code, text = await raw.command(f"STOR {path}")
    assert code == 150, f"STOR opening reply {code}: {text!r}"
    try:
        if data:
            dw.write(data)
            await dw.drain()
    finally:
        await _close_writer(dw)
    return code_of(await raw.read_line())


async def active_download(raw: RawFTP, cmdline: str, listener: ActiveListener = None):
    """PORT download; returns (data_bytes, final_code). Caller owns listener
    when one is passed in (it is closed here either way)."""
    listener = listener or await ActiveListener().start()
    try:
        code, text = await raw.command(f"PORT {listener.port_arg()}")
        assert code == 200, f"PORT refused: {code} {text!r}"
        code, text = await raw.command(cmdline)
        assert code == 150, f"{cmdline!r} opening reply {code}: {text!r}"
        dr, dw = await listener.accept()
        try:
            data = await _read_all(dr)
        finally:
            await _close_writer(dw)
        final = await raw.read_line()
        return data, code_of(final)
    finally:
        await listener.close()


async def active_upload(raw: RawFTP, path: str, data: bytes, listener: ActiveListener = None):
    """PORT STOR upload; returns final reply code."""
    listener = listener or await ActiveListener().start()
    try:
        code, text = await raw.command(f"PORT {listener.port_arg()}")
        assert code == 200, f"PORT refused: {code} {text!r}"
        code, text = await raw.command(f"STOR {path}")
        assert code == 150, f"STOR opening reply {code}: {text!r}"
        dr, dw = await listener.accept()
        try:
            if data:
                dw.write(data)
                await dw.drain()
        finally:
            await _close_writer(dw)
        return code_of(await raw.read_line())
    finally:
        await listener.close()


def part_files(root):
    """Leftover STOR temp files anywhere under root (should be none)."""
    root = str(root)
    found = []
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            if ".part-" in name:
                found.append(f"{dirpath}/{name}")
    return found
