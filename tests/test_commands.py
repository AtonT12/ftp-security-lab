"""Command semantics (spec 5.1 FR-3..FR-10), PORT policy (I1), JSONL logging (NFR-2)."""
import re

import pytest

from server.security import SecurityPolicy, V2Policy
from conftest import (
    ALICE_PASSWORD, BOB_PASSWORD, RawFTP, RunningServer,
    passive_download, passive_upload, parse_pasv_reply,
)


async def _logged_in(srv, user="alice", password=ALICE_PASSWORD):
    raw = await RawFTP.connect(srv.port)
    await raw.login_ok(user=user, password=password)
    return raw


# --------------------------------------------------------------------------
# Simple commands
# --------------------------------------------------------------------------

async def test_syst_215(users):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            code, text = await raw.command("SYST")
            assert code == 215 and "UNIX" in text
        finally:
            await raw.close()


async def test_noop_200_and_help_214(users):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            assert await raw.cmd_code("NOOP") == 200
            code, text = await raw.command("HELP")
            assert code == 214
            for cmd in ("USER", "PASS", "PWD", "PASV", "RETR", "STOR"):
                assert cmd in text
        finally:
            await raw.close()


@pytest.mark.parametrize("cmdline,want", [
    ("TYPE A", 200), ("TYPE A N", 200), ("TYPE I", 200),
    ("TYPE E", 504), ("TYPE X", 504), ("TYPE L 8", 504), ("TYPE", 504),
])
async def test_type_codes(users, cmdline, want):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            code, _ = await raw.command(cmdline)
            assert code == want, f"{cmdline!r} -> {code}"
            assert await raw.cmd_code("PWD") == 257  # session unharmed
        finally:
            await raw.close()


async def test_pwd_257_quoted_root(users):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            code, text = await raw.command("PWD")
            assert code == 257
            assert '"/"' in text
        finally:
            await raw.close()


async def test_cwd_cdup_and_pwd(users):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            assert await raw.cmd_code("CWD subdir") == 250
            code, text = await raw.command("PWD")
            assert code == 257 and '"/subdir"' in text
            assert await raw.cmd_code("CDUP") == 250
            code, text = await raw.command("PWD")
            assert '"/"' in text
            # CDUP at the virtual root stays at the root
            assert await raw.cmd_code("CDUP") == 250
            code, text = await raw.command("PWD")
            assert code == 257 and '"/"' in text
        finally:
            await raw.close()


async def test_cwd_missing_and_file_and_noarg(users):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            assert await raw.cmd_code("CWD nosuchdir") == 550
            assert await raw.cmd_code("CWD greeting.txt") == 550  # not a dir
            assert await raw.cmd_code("CWD") == 501
            assert await raw.cmd_code("PWD") == 257  # cwd unchanged/alive
        finally:
            await raw.close()


@pytest.mark.parametrize("cmdline", ["BOGUS", "BOGUS some arg", "EPSV", "EPSV ALL", "FEAT", "MLSD"])
async def test_unknown_epsv_feat_502_session_usable(users, cmdline):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            code, _ = await raw.command(cmdline)
            assert code == 502, f"{cmdline!r} -> {code}"
            assert await raw.cmd_code("NOOP") == 200
        finally:
            await raw.close()


async def test_quit_221_then_eof(users):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            assert await raw.cmd_code("QUIT") == 221
            # server closes the control connection after 221
            eof = await raw.read_line(timeout=2)
            assert eof == b""
        finally:
            await raw.close()


async def test_quit_before_login_221(users):
    async with RunningServer(users) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            assert await raw.cmd_code("QUIT") == 221
            assert await raw.read_line(timeout=2) == b""
        finally:
            await raw.close()


# --------------------------------------------------------------------------
# PASV / LIST / NLST / RETR / STOR basics over the raw protocol
# --------------------------------------------------------------------------

async def test_pasv_reply_format_and_connectable(users):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            code, text = await raw.command("PASV")
            assert code == 227
            m = re.search(r"\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)$", text.rstrip())
            assert m, text
            h1, h2, h3, h4, p1, p2 = (int(x) for x in m.groups())
            assert (h1, h2, h3, h4) == (127, 0, 0, 1)
            assert p1 * 256 + p2 > 0
            # the announced listener really accepts a data connection
            _dr, dw, _h, _p = await raw.pasv_connect()
            dw.close()
        finally:
            await raw.close()


async def test_list_nlst_retr_stor_basics(users, alice_root):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            data, final = await passive_download(raw, "LIST")
            assert final == 226
            text = data.decode()
            assert "greeting.txt" in text and "subdir" in text

            data, final = await passive_download(raw, "NLST")
            assert final == 226
            names = data.decode().splitlines()
            assert "greeting.txt" in names and "subdir" in names

            data, final = await passive_download(raw, "RETR greeting.txt")
            assert final == 226 and data == b"hello from alice\n"

            assert await passive_upload(raw, "basic-upload.txt", b"abc123") == 226
            assert (alice_root / "basic-upload.txt").read_bytes() == b"abc123"
        finally:
            await raw.close()


# --------------------------------------------------------------------------
# Concurrency / session isolation (NFR-1)
# --------------------------------------------------------------------------

async def test_concurrent_sessions_are_isolated(users):
    async with RunningServer(users) as srv:
        a = await _logged_in(srv, user="alice", password=ALICE_PASSWORD)
        b = await RawFTP.connect(srv.port)  # bob session, not logged in yet
        try:
            # b's unauthenticated state does not affect a
            assert await b.cmd_code("PWD") == 530
            assert await a.cmd_code("PWD") == 257
            await b.login_ok(user="bob", password=BOB_PASSWORD)
            # independent working directories
            assert await a.cmd_code("CWD subdir") == 250
            _c, ta = await a.command("PWD")
            _c, tb = await b.command("PWD")
            assert '"/subdir"' in ta
            assert '"/"' in tb
            # independent roots: same virtual path, different content
            # (a is in /subdir; retrieve by absolute virtual path)
            data_a, fa = await passive_download(a, "RETR /greeting.txt")
            data_b, fb = await passive_download(b, "RETR /greeting.txt")
            assert fa == fb == 226
            assert data_a == b"hello from alice\n"
            assert data_b == b"hello from bob\n"
        finally:
            await a.close()
            await b.close()


# --------------------------------------------------------------------------
# PORT policy: baseline (FR-7 literal) vs v2 I1
# --------------------------------------------------------------------------

async def test_v2_port_mismatched_ip_501(users):
    async with RunningServer(users, policy=V2Policy()) as srv:
        raw = await _logged_in(srv)
        try:
            code, _ = await raw.command("PORT 10,0,0,99,200,0")
            assert code == 501
            assert await raw.cmd_code("PWD") == 257
        finally:
            await raw.close()


@pytest.mark.parametrize("arg", ["127,0,0,1,0,80", "127,0,0,1,3,232", "127,0,0,1,0,21"])
async def test_v2_port_privileged_port_501(users, arg):
    async with RunningServer(users, policy=V2Policy()) as srv:
        raw = await _logged_in(srv)
        try:
            code, _ = await raw.command(f"PORT {arg}")
            assert code == 501, f"PORT {arg} -> {code}"
        finally:
            await raw.close()


async def test_v2_port_own_ip_ephemeral_200(users):
    async with RunningServer(users, policy=V2Policy()) as srv:
        raw = await _logged_in(srv)
        try:
            # 51200 >= 1024 and matches the control peer (127.0.0.1)
            assert await raw.cmd_code("PORT 127,0,0,1,200,0") == 200
        finally:
            await raw.close()


@pytest.mark.parametrize("arg", ["10,0,0,99,200,0", "192,168,0,7,0,21", "127,0,0,1,0,80"])
async def test_baseline_port_arbitrary_ip_and_port_200(users, arg):
    async with RunningServer(users, policy=SecurityPolicy()) as srv:
        raw = await _logged_in(srv)
        try:
            code, _ = await raw.command(f"PORT {arg}")
            assert code == 200, f"baseline PORT {arg} -> {code}"
        finally:
            await raw.close()


MALFORMED_PORTS = [
    "127,0,0,1,200",            # too few fields
    "127,0,0,1,200,0,9",        # too many fields
    "127,0,0,1,abc,0",          # non-integer
    "127,0,0,1,1.5,0",          # float
    "127,0,0,256,0,0",          # octet out of range
    "127,0,0,1,999,999",        # port octets out of range
    "127,0,0,1,-1,0",           # negative
    "",                          # missing argument
]


@pytest.mark.parametrize("arg", MALFORMED_PORTS)
async def test_malformed_port_501_session_alive(users, arg):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            code, _ = await raw.command(f"PORT {arg}" if arg else "PORT")
            assert code == 501, f"PORT {arg!r} -> {code}"
            assert await raw.cmd_code("PWD") == 257
        finally:
            await raw.close()


# --------------------------------------------------------------------------
# Structured JSONL audit logging (NFR-2)
# --------------------------------------------------------------------------

async def test_jsonl_logging_structure_and_redaction(users):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            assert await raw.cmd_code("PWD") == 257
            data, final = await passive_download(raw, "RETR greeting.txt")
            assert final == 226 and data.startswith(b"hello")
            assert await raw.cmd_code("RETR nosuch.txt") == 550
        finally:
            await raw.close()

        records = srv.handler.session_records()
        assert records, "no session JSON log records captured"
        required = {"ts", "session", "peer_ip", "peer_port", "dir", "command", "arg", "code"}
        for rec in records:
            assert required <= set(rec), f"log record missing fields: {rec}"
            assert isinstance(rec["ts"], (int, float))
            assert rec["peer_ip"] == "127.0.0.1"
            assert isinstance(rec["peer_port"], int) and rec["peer_port"] > 0
            assert rec["dir"] in ("recv", "send")
        # PASS redaction on the wire record + auth_result on the reply record
        pass_recv = [r for r in records if r.get("command") == "PASS" and r["dir"] == "recv"]
        assert pass_recv and all(r["arg"] == "***" for r in pass_recv)
        assert all(ALICE_PASSWORD not in str(r) for r in records)
        sends = [r for r in records if r["dir"] == "send"]
        assert any(r.get("code") == 230 and r.get("auth_result") == "success" for r in sends)
        # final file-operation replies (226/550) carry the file argument;
        # the preliminary 150 reply does not.
        retr_finals = [r for r in sends
                       if r.get("command") == "RETR" and r.get("code") in (226, 550)]
        assert retr_finals and all("file" in r for r in retr_finals)
        assert any(r.get("file") == "greeting.txt" and r.get("code") == 226
                   for r in retr_finals)
