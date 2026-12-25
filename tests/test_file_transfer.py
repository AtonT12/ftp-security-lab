"""File transfer: passive/active, binary integrity, limits, aborts, PROT P (FR-8, NFR-4/5, I3b)."""
import asyncio
import hashlib
import io
import os
import random
import socket
import struct

import pytest

from client.commands import FTPClient
from client.connection import FTPError
from server.security import SecurityPolicy, V2Policy
from conftest import (
    ALICE_PASSWORD, RawFTP, RunningServer, abrupt_rst, active_download,
    active_upload, make_client_ssl_context, make_config, make_tls_config,
    part_files, passive_download, passive_upload, parse_pasv_reply,
)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _rand_bytes(n: int) -> bytes:
    return random.Random(20240101 + n).randbytes(n)


SIZES = [0, 13, 256 * 1024]


# --------------------------------------------------------------------------
# Passive round-trips at several sizes (hash-identical)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("size", SIZES, ids=["0B", "small", "256KB"])
async def test_passive_stor_retr_roundtrip_hash(users, alice_root, size):
    payload = _rand_bytes(size) if size else b""
    name = f"passive-{size}.bin"
    async with RunningServer(users) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            await raw.login_ok()
            assert await raw.cmd_code("TYPE I") == 200
            assert await passive_upload(raw, name, payload) == 226
            assert (alice_root / name).read_bytes() == payload
            data, final = await passive_download(raw, f"RETR {name}")
            assert final == 226
            assert _sha(data) == _sha(payload)
        finally:
            await raw.close()


@pytest.mark.parametrize("size", [0, 4096, 64 * 1024], ids=["0B", "small", "64KB"])
async def test_active_stor_retr_roundtrip_hash(users, alice_root, size):
    payload = _rand_bytes(size) if size else b""
    name = f"active-{size}.bin"
    async with RunningServer(users) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            await raw.login_ok()
            assert await raw.cmd_code("TYPE I") == 200
            assert await active_upload(raw, name, payload) == 226
            assert (alice_root / name).read_bytes() == payload
            data, final = await active_download(raw, f"RETR {name}")
            assert final == 226
            assert _sha(data) == _sha(payload)
        finally:
            await raw.close()


# --------------------------------------------------------------------------
# LIST / NLST formats
# --------------------------------------------------------------------------

async def test_list_format_and_nlst_names(users, alice_root):
    (alice_root / "sized.bin").write_bytes(b"x" * 123)
    async with RunningServer(users) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            await raw.login_ok()
            data, final = await passive_download(raw, "LIST")
            assert final == 226
            lines = data.decode().splitlines()
            greet = [ln for ln in lines if ln.endswith(" greeting.txt")]
            sub = [ln for ln in lines if ln.endswith(" subdir")]
            assert greet and greet[0].startswith("-"), lines
            assert sub and sub[0].startswith("d"), lines
            assert "123" in greet[0] or "sized.bin" in data.decode()

            data, final = await passive_download(raw, "NLST")
            assert final == 226
            names = data.decode().splitlines()
            assert names == sorted(names) or set(names) >= {"greeting.txt", "subdir", "sized.bin"}
            assert "greeting.txt" in names

            # LIST on a single file lists just that file
            data, final = await passive_download(raw, "LIST greeting.txt")
            assert final == 226 and b"greeting.txt" in data
        finally:
            await raw.close()


# --------------------------------------------------------------------------
# Missing files / directories: 550 before any data flows
# --------------------------------------------------------------------------

async def test_retr_missing_550_and_session_alive(users):
    async with RunningServer(users) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            await raw.login_ok()
            assert await raw.cmd_code("RETR nosuch-file.bin") == 550
            assert await raw.cmd_code("RETR subdir") == 550  # directory, not a file
            assert await raw.cmd_code("PWD") == 257
        finally:
            await raw.close()


async def test_stor_into_missing_directory_550_before_data(users):
    async with RunningServer(users) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            await raw.login_ok()
            # no PASV/data setup: server must reject immediately, not wait
            code = await raw.cmd_code("STOR nosuchdir/file.txt", timeout=2)
            assert code == 550
            assert await raw.cmd_code("PWD") == 257
        finally:
            await raw.close()


# --------------------------------------------------------------------------
# Upload size limit: 552, previous file intact, no temp leftovers
# --------------------------------------------------------------------------

async def test_upload_limit_552_existing_file_intact(users, alice_root):
    (alice_root / "keep.txt").write_bytes(b"original content\n")
    cfg = make_config(max_upload_bytes=1000)
    async with RunningServer(users, config=cfg) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            await raw.login_ok()
            final = await passive_upload(raw, "keep.txt", b"y" * 2000)
            assert final == 552
            assert (alice_root / "keep.txt").read_bytes() == b"original content\n"
            assert part_files(alice_root) == []
            # boundary: exactly the limit is accepted
            exactly = b"z" * 1000
            assert await passive_upload(raw, "exact.bin", exactly) == 226
            assert (alice_root / "exact.bin").read_bytes() == exactly
            assert await raw.cmd_code("PWD") == 257  # session alive after 552
        finally:
            await raw.close()


# --------------------------------------------------------------------------
# Aborted upload (RST mid-STOR) must not corrupt the target
# --------------------------------------------------------------------------

async def test_aborted_stor_rst_does_not_corrupt(users, alice_root):
    keep = alice_root / "keep.txt"
    keep.write_bytes(b"important existing content\n")
    async with RunningServer(users) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            await raw.login_ok()
            dr, dw, _h, _p = await raw.pasv_connect()
            code, _ = await raw.command("STOR keep.txt")
            assert code == 150
            dw.write(b"partial garbage that must never land in keep.txt")
            await dw.drain()
            abrupt_rst(dw)
            final = await raw.read_line()
            assert final.startswith(b"426"), f"aborted upload should be 426, got {final!r}"
            assert keep.read_bytes() == b"important existing content\n"
            assert part_files(alice_root) == []
            assert await raw.cmd_code("PWD") == 257
        finally:
            await raw.close()


# --------------------------------------------------------------------------
# PASV listener lifecycle (no leaks)
# --------------------------------------------------------------------------

async def test_second_pasv_closes_first_listener(users):
    async with RunningServer(users) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            await raw.login_ok()
            code, text = await raw.command("PASV")
            assert code == 227
            _h1, first_port = parse_pasv_reply(text)
            code, text = await raw.command("PASV")
            assert code == 227
            _h2, second_port = parse_pasv_reply(text)
            assert first_port != second_port
            with pytest.raises(OSError):
                await asyncio.wait_for(
                    asyncio.open_connection("127.0.0.1", first_port), timeout=2)
        finally:
            await raw.close()


async def test_port_after_pasv_closes_pasv_listener(users):
    async with RunningServer(users, policy=SecurityPolicy()) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            await raw.login_ok()
            code, text = await raw.command("PASV")
            assert code == 227
            _h, pasv_port = parse_pasv_reply(text)
            assert await raw.cmd_code("PORT 127,0,0,1,0,80") == 200
            with pytest.raises(OSError):
                await asyncio.wait_for(
                    asyncio.open_connection("127.0.0.1", pasv_port), timeout=2)
        finally:
            await raw.close()


# --------------------------------------------------------------------------
# Data-connection timeout -> 425
# --------------------------------------------------------------------------

async def test_pasv_data_timeout_425(users):
    cfg = make_config(data_timeout_seconds=0.3)
    async with RunningServer(users, config=cfg) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            await raw.login_ok()
            assert await raw.cmd_code("PASV") == 227
            # never connect the data channel -> LIST times out waiting
            code = await raw.cmd_code("LIST", timeout=3)
            assert code == 425
            assert await raw.cmd_code("PWD") == 257  # session recovered
        finally:
            await raw.close()


async def test_retr_without_data_setup_425(users):
    async with RunningServer(users) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            await raw.login_ok()
            assert await raw.cmd_code("RETR greeting.txt") == 425
        finally:
            await raw.close()


# --------------------------------------------------------------------------
# v2 PROT P data channels via the lab client (sync client in a thread,
# so the in-process async server loop is never blocked)
# --------------------------------------------------------------------------

def _tls_client_roundtrip(port, mode, payload, remote):
    client = FTPClient("127.0.0.1", port, timeout=10, tls=True,
                       prot_p=True, verify_tls=False)
    try:
        client.connect()
        client.login("alice", ALICE_PASSWORD)
        client.set_mode(mode)
        client.storbinary(io.BytesIO(payload), remote)
        out = io.BytesIO()
        client.retrbinary(remote, out)
        client.quit()
        return out.getvalue()
    finally:
        client.close()


async def test_v2_prot_p_passive_roundtrip(users, alice_root, tls_cert_paths):
    cert, key = tls_cert_paths
    cfg = make_config(policy="v2", tls=make_tls_config(cert, key))
    payload = _rand_bytes(32 * 1024)
    async with RunningServer(users, config=cfg, policy=V2Policy(tls_available=True)) as srv:
        got = await asyncio.to_thread(
            _tls_client_roundtrip, srv.port, "pasv", payload, "protp-passive.bin")
        assert _sha(got) == _sha(payload)
        assert (alice_root / "protp-passive.bin").read_bytes() == payload


async def test_v2_prot_p_active_roundtrip(users, alice_root, tls_cert_paths):
    cert, key = tls_cert_paths
    cfg = make_config(policy="v2", tls=make_tls_config(cert, key))
    payload = _rand_bytes(32 * 1024)
    async with RunningServer(users, config=cfg, policy=V2Policy(tls_available=True)) as srv:
        got = await asyncio.to_thread(
            _tls_client_roundtrip, srv.port, "port", payload, "protp-active.bin")
        assert _sha(got) == _sha(payload)
        assert (alice_root / "protp-active.bin").read_bytes() == payload


def _tls_client_upload_oversize(port, payload):
    client = FTPClient("127.0.0.1", port, timeout=10, tls=True,
                       prot_p=True, verify_tls=False)
    try:
        client.connect()
        client.login("alice", ALICE_PASSWORD)
        try:
            client.storbinary(io.BytesIO(payload), "keep.txt")
        except FTPError as exc:
            code = exc.code
            client.quit()
            return code
        client.quit()
        return 226
    finally:
        client.close()


async def test_v2_prot_p_upload_limit(users, alice_root, tls_cert_paths):
    cert, key = tls_cert_paths
    (alice_root / "keep.txt").write_bytes(b"original over tls\n")
    cfg = make_config(policy="v2", tls=make_tls_config(cert, key),
                      max_upload_bytes=100)
    async with RunningServer(users, config=cfg, policy=V2Policy(tls_available=True)) as srv:
        code = await asyncio.to_thread(
            _tls_client_upload_oversize, srv.port, b"t" * 500)
        assert code == 552
        assert (alice_root / "keep.txt").read_bytes() == b"original over tls\n"
        assert part_files(alice_root) == []


async def test_v2_prot_p_rst_abort_does_not_corrupt(users, alice_root, tls_cert_paths):
    cert, key = tls_cert_paths
    keep = alice_root / "keep-tls.txt"
    keep.write_bytes(b"important existing tls content\n")
    cfg = make_config(policy="v2", tls=make_tls_config(cert, key))
    async with RunningServer(users, config=cfg, policy=V2Policy(tls_available=True)) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            assert await raw.cmd_code("AUTH TLS") == 234
            await raw.wrap_tls()
            await raw.login_ok()
            assert await raw.cmd_code("PBSZ 0") == 200
            assert await raw.cmd_code("PROT P") == 200
            _dr, dw, _h, _p = await raw.pasv_connect()
            await dw.start_tls(
                make_client_ssl_context(), server_hostname="127.0.0.1",
                ssl_handshake_timeout=5)
            code, _ = await raw.command("STOR keep-tls.txt")
            assert code == 150
            dw.write(b"partial tls garbage that must never land")
            await dw.drain()
            await asyncio.sleep(0.05)
            # Raw-socket RST (SO_LINGER 0): writer.close() on a TLS
            # transport would first send close_notify -- a clean EOF.
            # abort() closes immediately without close_notify.
            sock = dw.get_extra_info("socket")
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                            struct.pack("ii", 1, 0))
            dw.transport.abort()
            final = await raw.read_line()
            assert final.startswith(b"426"), f"PROT P RST abort should be 426, got {final!r}"
            assert keep.read_bytes() == b"important existing tls content\n"
            assert part_files(alice_root) == []
            assert await raw.cmd_code("PWD") == 257
        finally:
            await raw.close()


# --------------------------------------------------------------------------
# v2 PASV peer validation (I1): unit + best-effort integration
# --------------------------------------------------------------------------

def test_v2_pasv_peer_validation_unit():
    pol = V2Policy()
    assert pol.validate_pasv_peer("127.0.0.1", "127.0.0.1") is True
    assert pol.validate_pasv_peer("127.0.0.1", "127.0.0.2") is False
    assert pol.validate_pasv_peer("127.0.0.1", None) is False
    base = SecurityPolicy()
    assert base.validate_pasv_peer("127.0.0.1", "127.0.0.2") is True
    assert base.validate_pasv_peer("127.0.0.1", None) is True


async def test_v2_pasv_rejects_foreign_peer_listener_survives(users):
    cfg = make_config(policy="v2", data_timeout_seconds=0.5)
    async with RunningServer(users, config=cfg, policy=V2Policy()) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            await raw.login_ok()
            code, text = await raw.command("PASV")
            assert code == 227
            host, port = parse_pasv_reply(text)
            # try to connect the data channel from a different loopback
            # source address; platforms that refuse the bind just skip.
            try:
                bdr, bdw = await asyncio.wait_for(
                    asyncio.open_connection(host, port, local_addr=("127.0.0.2", 0)),
                    timeout=2)
            except OSError as exc:
                pytest.skip(f"cannot bind alt loopback source 127.0.0.2: {exc}")
            try:
                # v2 must reject and close the foreign data connection
                got = await asyncio.wait_for(bdr.read(1), timeout=2)
                assert got == b"", "foreign PASV peer was not closed by server"
            finally:
                bdw.close()
            # listener kept waiting: a same-peer connection still works
            dr, dw = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=2)
            code, _ = await raw.command("LIST")
            assert code == 150
            data = await asyncio.wait_for(dr.read(-1), timeout=3)
            assert b"greeting.txt" in data
            dw.close()
            assert await raw.next_code() == 226
        finally:
            await raw.close()
