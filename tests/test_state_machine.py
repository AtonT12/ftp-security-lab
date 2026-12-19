"""Unit tests for the session state machine (spec FR-2, FR-10) and for
the six bugs found in code review (symlink escape, password logging,
crash-on-bad-file, PASV listener leak, destructive STOR, PORT range).

These run the server in-process against an in-memory user dict, so
they're fast enough to run on every change -- no Docker needed. Full
interoperability (lftp/curl/ftplib against the real container) is
covered separately in tests/test_interop.md.
"""
import asyncio
import logging
import os
import socket
import struct
import uuid

import pytest

from server.config import ServerConfig
from server.security_policy import SecurityPolicy, V2Policy
from server.session import ClientSession
from server.users import User


class ListHandler(logging.Handler):
    """Collects emitted log lines so tests can inspect them directly,
    instead of reading back the log file from disk."""

    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


@pytest.fixture
def users(tmp_path):
    root = tmp_path / "alice"
    root.mkdir()
    (root / "greeting.txt").write_text("hello from alice's root\n")
    return {"alice": User(username="alice", password="secret", root=str(root))}


async def _start_test_server(users, policy=None, log_handler=None):
    policy = policy or SecurityPolicy()
    # Unique logger name per call -- getLogger("test") would return the
    # SAME logger every time and silently accumulate handlers across
    # tests/runs, which would make the log-redaction test unreliable.
    logger = logging.getLogger(f"test-{uuid.uuid4().hex}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.addHandler(log_handler if log_handler is not None else logging.NullHandler())
    config = ServerConfig()

    async def handle(reader, writer):
        session = ClientSession(reader, writer, users, policy, logger, config)
        await session.run()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, port


async def _login(reader, writer, username="alice", password="secret"):
    await reader.readline()  # 220
    writer.write(f"USER {username}\r\n".encode())
    await writer.drain()
    await reader.readline()  # 331
    writer.write(f"PASS {password}\r\n".encode())
    await writer.drain()
    return await reader.readline()  # 230 / 530


def _parse_pasv_reply(reply: str):
    inside = reply[reply.find("(") + 1 : reply.find(")")]
    h1, h2, h3, h4, p1, p2 = (int(x) for x in inside.split(","))
    return f"{h1}.{h2}.{h3}.{h4}", int(p1) * 256 + int(p2)


# ---- pre-existing behavior ----------------------------------------------

async def test_command_before_login_is_rejected(users):
    server, port = await _start_test_server(users)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    await reader.readline()
    writer.write(b"PWD\r\n")
    await writer.drain()
    assert (await reader.readline()).startswith(b"530")
    writer.close()
    server.close()


async def test_login_success_then_pwd(users):
    server, port = await _start_test_server(users)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    assert (await _login(reader, writer)).startswith(b"230")
    writer.write(b"PWD\r\n")
    await writer.drain()
    reply = await reader.readline()
    assert reply.startswith(b"257")
    assert b'"/"' in reply
    writer.close()
    server.close()


async def test_login_failure(users):
    server, port = await _start_test_server(users)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    assert (await _login(reader, writer, password="wrong")).startswith(b"530")
    writer.close()
    server.close()


async def test_unknown_command_after_login(users):
    server, port = await _start_test_server(users)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    await _login(reader, writer)
    writer.write(b"BOGUS\r\n")
    await writer.drain()
    assert (await reader.readline()).startswith(b"502")
    writer.close()
    server.close()


async def test_path_traversal_outside_root_is_rejected(users):
    server, port = await _start_test_server(users)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    await _login(reader, writer)
    writer.write(b"CWD ../../etc\r\n")
    await writer.drain()
    assert (await reader.readline()).startswith(b"550")
    writer.close()
    server.close()


async def test_v2_policy_rejects_mismatched_port_target(users):
    server, port = await _start_test_server(users, policy=V2Policy())
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    await _login(reader, writer)
    # 10,0,0,99 is not this client's own address -> I1 should reject it.
    writer.write(b"PORT 10,0,0,99,200,0\r\n")
    await writer.drain()
    assert (await reader.readline()).startswith(b"501")
    writer.close()
    server.close()


# ---- bug #1: symlink escapes the user jail -------------------------------

async def test_symlink_escape_is_rejected(users, tmp_path):
    user = next(iter(users.values()))
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("outside root\n")
    os.symlink(str(outside), os.path.join(user.root, "escape"))

    server, port = await _start_test_server(users)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    await _login(reader, writer)
    writer.write(b"RETR escape/secret.txt\r\n")
    await writer.drain()
    reply = await reader.readline()
    assert reply.startswith(b"550"), f"symlink escape should be rejected, got {reply!r}"
    writer.close()
    server.close()


async def test_cwd_into_symlink_escape_is_rejected(users, tmp_path):
    user = next(iter(users.values()))
    os.symlink(str(tmp_path), os.path.join(user.root, "escape"))

    server, port = await _start_test_server(users)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    await _login(reader, writer)
    writer.write(b"CWD escape\r\n")
    await writer.drain()
    assert (await reader.readline()).startswith(b"550")
    writer.close()
    server.close()


# ---- bug #2: passwords written to the log file ---------------------------

async def test_password_is_redacted_in_log(users):
    handler = ListHandler()
    server, port = await _start_test_server(users, log_handler=handler)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    await _login(reader, writer, password="secret")
    writer.close()
    server.close()

    logged = "\n".join(handler.lines)
    assert "secret" not in logged, "the real password leaked into the log"
    assert "PASS ***" in logged, "expected a redacted PASS line in the log"


# ---- bug #3: bad files crash the session / hang the client ---------------

async def test_list_skips_broken_symlink_instead_of_hanging(users):
    user = next(iter(users.values()))
    os.symlink("/nonexistent/target/xyz", os.path.join(user.root, "dangling"))

    server, port = await _start_test_server(users)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    await _login(reader, writer)

    writer.write(b"PASV\r\n")
    await writer.drain()
    host, dport = _parse_pasv_reply((await reader.readline()).decode())
    data_reader, data_writer = await asyncio.open_connection(host, dport)

    writer.write(b"LIST\r\n")
    await writer.drain()
    assert (await reader.readline()).startswith(b"150")

    data = await asyncio.wait_for(data_reader.read(-1), timeout=5)
    assert b"greeting.txt" in data
    # The real assertion: the control connection must not hang -- a
    # final reply has to arrive even though one entry was unreadable.
    final_reply = await asyncio.wait_for(reader.readline(), timeout=5)
    assert final_reply.startswith(b"226")

    data_writer.close()
    writer.close()
    server.close()


async def test_stor_to_missing_directory_returns_550(users):
    server, port = await _start_test_server(users)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    await _login(reader, writer)
    writer.write(b"STOR nosuchdir/file.txt\r\n")
    await writer.drain()
    reply = await asyncio.wait_for(reader.readline(), timeout=5)
    assert reply.startswith(b"550")
    writer.close()
    server.close()


# ---- bug #5: an aborted STOR must not corrupt the existing file ----------

async def test_aborted_stor_does_not_corrupt_existing_file(users):
    user = next(iter(users.values()))
    keep_path = os.path.join(user.root, "keep.txt")
    with open(keep_path, "w") as f:
        f.write("important existing content\n")

    server, port = await _start_test_server(users)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    await _login(reader, writer)

    writer.write(b"PASV\r\n")
    await writer.drain()
    host, dport = _parse_pasv_reply((await reader.readline()).decode())
    data_reader, data_writer = await asyncio.open_connection(host, dport)

    writer.write(b"STOR keep.txt\r\n")
    await writer.drain()
    assert (await reader.readline()).startswith(b"150")

    data_writer.write(b"partial garbage that must never land in keep.txt")
    await data_writer.drain()
    # Force an RST instead of a clean FIN, so the server's read() sees
    # a real error instead of a clean EOF.
    sock = data_writer.get_extra_info("socket")
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    data_writer.close()

    reply = await asyncio.wait_for(reader.readline(), timeout=5)
    assert not reply.startswith(b"226"), f"aborted upload must not report success: {reply!r}"

    with open(keep_path) as f:
        content = f.read()
    assert content == "important existing content\n", f"old file was corrupted: {content!r}"

    writer.close()
    server.close()


# ---- bug #4: PASV listeners leak ------------------------------------------

async def test_second_pasv_closes_the_first_listener(users):
    server, port = await _start_test_server(users)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    await _login(reader, writer)

    writer.write(b"PASV\r\n")
    await writer.drain()
    _, first_port = _parse_pasv_reply((await reader.readline()).decode())

    writer.write(b"PASV\r\n")
    await writer.drain()
    _, second_port = _parse_pasv_reply((await reader.readline()).decode())

    assert first_port != second_port
    with pytest.raises(OSError):
        await asyncio.wait_for(asyncio.open_connection("127.0.0.1", first_port), timeout=1)

    writer.close()
    server.close()


async def test_port_after_pasv_closes_the_pasv_listener(users):
    server, port = await _start_test_server(users)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    await _login(reader, writer)

    writer.write(b"PASV\r\n")
    await writer.drain()
    _, pasv_port = _parse_pasv_reply((await reader.readline()).decode())

    writer.write(b"PORT 127,0,0,1,0,80\r\n")
    await writer.drain()
    assert (await reader.readline()).startswith(b"200")

    with pytest.raises(OSError):
        await asyncio.wait_for(asyncio.open_connection("127.0.0.1", pasv_port), timeout=1)

    writer.close()
    server.close()


# ---- bug #6: PORT octets are not range-checked ----------------------------

async def test_port_with_out_of_range_octet_is_rejected_not_crashed(users):
    server, port = await _start_test_server(users)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    await _login(reader, writer)

    writer.write(b"PORT 127,0,0,1,999,999\r\n")
    await writer.drain()
    reply = await asyncio.wait_for(reader.readline(), timeout=5)
    assert reply.startswith(b"501")

    # the session must still be alive afterward, not silently dead
    writer.write(b"PWD\r\n")
    await writer.drain()
    reply2 = await asyncio.wait_for(reader.readline(), timeout=5)
    assert reply2.startswith(b"257")

    writer.close()
    server.close()


async def test_port_with_negative_octet_is_rejected(users):
    server, port = await _start_test_server(users)
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    await _login(reader, writer)

    writer.write(b"PORT 127,0,0,1,-1,0\r\n")
    await writer.drain()
    reply = await asyncio.wait_for(reader.readline(), timeout=5)
    assert reply.startswith(b"501")

    writer.close()
    server.close()
