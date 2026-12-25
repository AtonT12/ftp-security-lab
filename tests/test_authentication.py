"""Authentication & session state machine (spec 5.1 FR-1/FR-2/FR-10, 7 I2/I3)."""
import asyncio

import pytest

from server.security import SecurityPolicy, V2Policy
from conftest import (
    ALICE_PASSWORD, BOB_PASSWORD, RawFTP, RunningServer,
    code_of, make_config, make_tls_config,
)


# --------------------------------------------------------------------------
# Greeting / pre-auth gating
# --------------------------------------------------------------------------

async def test_welcome_220(users):
    async with RunningServer(users) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            assert raw.welcome.startswith(b"220"), raw.welcome
        finally:
            await raw.close()


@pytest.mark.parametrize("cmdline", [
    "PWD", "SYST", "NOOP", "TYPE I", "CWD /", "CDUP", "LIST", "RETR greeting.txt",
])
async def test_known_command_before_login_is_530(users, cmdline):
    async with RunningServer(users) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            code, _ = await raw.command(cmdline)
            assert code == 530, f"{cmdline!r} pre-auth -> {code}"
        finally:
            await raw.close()


@pytest.mark.parametrize("cmdline", ["BOGUS", "EPSV", "FEAT", "MLSD"])
async def test_unknown_command_before_login_is_502(users, cmdline):
    async with RunningServer(users) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            code, _ = await raw.command(cmdline)
            assert code == 502, f"{cmdline!r} pre-auth -> {code}"
            # unknown commands must not break the session
            await raw.login_ok()
        finally:
            await raw.close()


async def test_pass_before_user_is_503(users):
    async with RunningServer(users) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            code, _ = await raw.command("PASS whatever")
            assert code == 503
        finally:
            await raw.close()


async def test_blank_line_500_and_session_alive(users):
    async with RunningServer(users) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            await raw.send_raw(b"\r\n")
            assert code_of(await raw.read_line()) == 500
            await raw.login_ok()
        finally:
            await raw.close()


async def test_bare_lf_500_and_session_alive(users):
    async with RunningServer(users) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            await raw.send_raw(b"PWD\n")
            assert code_of(await raw.read_line()) == 500
            await raw.login_ok()
            assert await raw.cmd_code("PWD") == 257
        finally:
            await raw.close()


# --------------------------------------------------------------------------
# USER / PASS flows (baseline)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("line", ["USER", "USER   "])
async def test_user_empty_is_501(users, line):
    async with RunningServer(users) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            code, _ = await raw.command(line)
            assert code == 501
            # state unchanged: PASS still bad sequence, login still possible
            assert await raw.cmd_code("PASS whatever") == 503
            await raw.login_ok()
        finally:
            await raw.close()


async def test_login_success_230_then_pwd(users):
    async with RunningServer(users) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            c1, c2 = await raw.login()
            assert (c1, c2) == (331, 230)
            code, text = await raw.command("PWD")
            assert code == 257 and '"/"' in text
        finally:
            await raw.close()


async def test_failed_pass_530_resets_state_and_retry_succeeds(users):
    async with RunningServer(users) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            c1, c2 = await raw.login(password="wrong-guess-XYZ")
            assert c1 == 331 and c2 == 530
            # reset to UNAUTHENTICATED: bare PASS is bad sequence again
            assert await raw.cmd_code(f"PASS {ALICE_PASSWORD}") == 503
            await raw.login_ok()
        finally:
            await raw.close()


async def test_unknown_user_530(users):
    async with RunningServer(users) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            c1, c2 = await raw.login(user="mallory", password="whatever")
            assert c1 == 331 and c2 == 530
        finally:
            await raw.close()


async def test_user_and_pass_after_authenticated_are_503(users):
    async with RunningServer(users) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            await raw.login_ok()
            assert await raw.cmd_code("USER bob") == 503
            assert await raw.cmd_code("PASS whatever") == 503
            # still authenticated as alice
            assert await raw.cmd_code("PWD") == 257
        finally:
            await raw.close()


async def test_baseline_has_no_login_lockout(users):
    async with RunningServer(users, policy=SecurityPolicy()) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            for _ in range(5):
                _c1, c2 = await raw.login(password="nope-nope")
                assert c2 == 530
            # immediate correct login still works (E2 baseline posture)
            await raw.login_ok()
        finally:
            await raw.close()


# --------------------------------------------------------------------------
# v2 I2: exponential backoff lockout (unit, fake clock)
# --------------------------------------------------------------------------

class FakeClock:
    def __init__(self, start=1000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def test_v2_first_failure_locks_base_backoff():
    clock = FakeClock()
    pol = V2Policy(clock=clock)
    allowed, retry = pol.check_login_allowed("127.0.0.1", "alice")
    assert allowed and retry == 0.0
    pol.record_login_attempt("127.0.0.1", "alice", success=False)
    allowed, retry = pol.check_login_allowed("127.0.0.1", "alice")
    assert not allowed
    assert retry == pytest.approx(2.0)


def test_v2_backoff_is_exponential_and_capped():
    clock = FakeClock()
    pol = V2Policy(clock=clock)
    expected = [2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 120.0, 120.0, 120.0]
    for want in expected:
        pol.record_login_attempt("127.0.0.1", "alice", success=False)
        _allowed, retry = pol.check_login_allowed("127.0.0.1", "alice")
        assert retry == pytest.approx(want)


def test_v2_lock_expiry_allows_login_again():
    clock = FakeClock()
    pol = V2Policy(clock=clock)
    pol.record_login_attempt("127.0.0.1", "alice", success=False)
    clock.advance(1.9)
    allowed, _ = pol.check_login_allowed("127.0.0.1", "alice")
    assert not allowed
    clock.advance(0.2)  # past the 2s lock
    allowed, retry = pol.check_login_allowed("127.0.0.1", "alice")
    assert allowed and retry == 0.0


def test_v2_success_resets_failure_count():
    clock = FakeClock()
    pol = V2Policy(clock=clock)
    pol.record_login_attempt("127.0.0.1", "alice", success=False)
    pol.record_login_attempt("127.0.0.1", "alice", success=False)  # would be 4s
    pol.record_login_attempt("127.0.0.1", "alice", success=True)
    allowed, retry = pol.check_login_allowed("127.0.0.1", "alice")
    assert allowed and retry == 0.0
    pol.record_login_attempt("127.0.0.1", "alice", success=False)
    _a, retry = pol.check_login_allowed("127.0.0.1", "alice")
    assert retry == pytest.approx(2.0)  # restart from base, not escalated


def test_v2_lockout_is_per_ip_and_username():
    clock = FakeClock()
    pol = V2Policy(clock=clock)
    pol.record_login_attempt("127.0.0.1", "alice", success=False)
    assert pol.check_login_allowed("127.0.0.1", "alice")[0] is False
    # different account and different source IP are unaffected
    assert pol.check_login_allowed("127.0.0.1", "bob")[0] is True
    assert pol.check_login_allowed("10.0.0.9", "alice")[0] is True


def test_v2_custom_backoff_bounds():
    clock = FakeClock()
    pol = V2Policy(clock=clock, base_backoff_seconds=0.05, max_backoff_seconds=0.1)
    pol.record_login_attempt("127.0.0.1", "alice", success=False)
    assert pol.check_login_allowed("127.0.0.1", "alice")[1] == pytest.approx(0.05)
    pol.record_login_attempt("127.0.0.1", "alice", success=False)
    assert pol.check_login_allowed("127.0.0.1", "alice")[1] == pytest.approx(0.1)
    pol.record_login_attempt("127.0.0.1", "alice", success=False)
    assert pol.check_login_allowed("127.0.0.1", "alice")[1] == pytest.approx(0.1)


# --------------------------------------------------------------------------
# v2 I2 integration over the wire (small real-time backoff)
# --------------------------------------------------------------------------

async def test_v2_failed_login_then_immediate_pass_is_421_then_unlocks(users):
    pol = V2Policy(base_backoff_seconds=0.05, max_backoff_seconds=0.1)
    cfg = make_config(policy="v2")
    async with RunningServer(users, config=cfg, policy=pol) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            _c1, c2 = await raw.login(password="wrong-guess")
            assert c2 == 530
            # immediate retry with the correct password is locked out
            assert await raw.cmd_code("USER alice") == 331
            code, text = await raw.command(f"PASS {ALICE_PASSWORD}")
            assert code == 421, f"expected lockout 421, got {code}: {text}"
            assert "retry" in text.lower()
            # still in USER_PROVIDED after a 421: wait out the tiny lock,
            # then PASS succeeds on the same connection
            await asyncio.sleep(0.12)
            assert await raw.cmd_code(f"PASS {ALICE_PASSWORD}") == 230
            assert await raw.cmd_code("PWD") == 257
        finally:
            await raw.close()


async def test_v2_successful_login_resets_backoff_over_wire(users):
    pol = V2Policy(base_backoff_seconds=0.05, max_backoff_seconds=10.0)
    cfg = make_config(policy="v2")
    async with RunningServer(users, config=cfg, policy=pol) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            # build up: two failures -> lock would be 0.10s if escalated
            await raw.login(password="wrong-1")
            await asyncio.sleep(0.06)  # first lock (0.05) expired
            await raw.login(password="wrong-2")
            await asyncio.sleep(0.12)  # second lock (0.10) expired
            await raw.login_ok()        # success resets the counter
            assert await raw.cmd_code("QUIT") == 221
        finally:
            await raw.close()
        # new connection, same ip+user: one failure locks only the base
        # 0.05s again; after 0.07s the correct password must work (it
        # would still be locked had the counter not been reset).
        raw2 = await RawFTP.connect(srv.port)
        try:
            _c1, c2 = await raw2.login(password="wrong-again")
            assert c2 == 530
            assert await raw2.cmd_code("USER alice") == 331
            await asyncio.sleep(0.07)
            assert await raw2.cmd_code(f"PASS {ALICE_PASSWORD}") == 230
        finally:
            await raw2.close()


# --------------------------------------------------------------------------
# v2 I3a: AUTH TLS gating
# --------------------------------------------------------------------------

async def test_v2_require_tls_plaintext_user_and_pass_are_534(users, tls_cert_paths):
    cert, key = tls_cert_paths
    cfg = make_config(policy="v2", tls=make_tls_config(
        cert, key, require_tls_for_login=True))
    pol = V2Policy(require_tls_for_login=True, tls_available=True)
    async with RunningServer(users, config=cfg, policy=pol) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            code, _ = await raw.command("USER alice")
            assert code == 534
            # PASS plaintext is policy-denied before sequence checks
            code, _ = await raw.command("PASS whatever")
            assert code == 534
        finally:
            await raw.close()


async def test_v2_require_tls_auth_then_tls_login(users, tls_cert_paths):
    cert, key = tls_cert_paths
    cfg = make_config(policy="v2", tls=make_tls_config(
        cert, key, require_tls_for_login=True))
    pol = V2Policy(require_tls_for_login=True, tls_available=True)
    async with RunningServer(users, config=cfg, policy=pol) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            code, _ = await raw.command("AUTH TLS")
            assert code == 234
            await raw.wrap_tls()
            c1, c2 = await raw.login()
            assert (c1, c2) == (331, 230)
            assert await raw.cmd_code("PWD") == 257
        finally:
            await raw.close()


async def test_baseline_auth_tls_is_502(users):
    async with RunningServer(users, policy=SecurityPolicy()) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            assert await raw.cmd_code("AUTH TLS") == 502
            assert await raw.cmd_code("AUTH SSL") == 502
            await raw.login_ok()  # session still usable
        finally:
            await raw.close()


async def test_v2_auth_unsupported_mechanism_is_502(users, tls_cert_paths):
    cert, key = tls_cert_paths
    cfg = make_config(policy="v2", tls=make_tls_config(cert, key))
    pol = V2Policy(tls_available=True)
    async with RunningServer(users, config=cfg, policy=pol) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            assert await raw.cmd_code("AUTH GSSAPI") == 502
            assert await raw.cmd_code("AUTH") == 502
            await raw.login_ok()
        finally:
            await raw.close()


async def test_v2_auth_after_plaintext_login_is_503(users, tls_cert_paths):
    cert, key = tls_cert_paths
    cfg = make_config(policy="v2", tls=make_tls_config(cert, key))
    pol = V2Policy(tls_available=True)
    async with RunningServer(users, config=cfg, policy=pol) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            await raw.login_ok()  # plaintext login allowed (not required TLS)
            assert await raw.cmd_code("AUTH TLS") == 503
        finally:
            await raw.close()


async def test_v2_auth_when_tls_already_active_is_234(users, tls_cert_paths):
    cert, key = tls_cert_paths
    cfg = make_config(policy="v2", tls=make_tls_config(cert, key))
    pol = V2Policy(tls_available=True)
    async with RunningServer(users, config=cfg, policy=pol) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            assert await raw.cmd_code("AUTH TLS") == 234
            await raw.wrap_tls()
            assert await raw.cmd_code("AUTH TLS") == 234  # already active
        finally:
            await raw.close()


async def test_v2_auth_tls_pipelined_plaintext_is_rejected(users, tls_cert_paths):
    cert, key = tls_cert_paths
    cfg = make_config(policy="v2", tls=make_tls_config(
        cert, key, require_tls_for_login=True))
    pol = V2Policy(require_tls_for_login=True, tls_available=True)
    async with RunningServer(users, config=cfg, policy=pol) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            # One socket write: AUTH TLS + pipelined plaintext credentials.
            await raw.send_raw(
                f"AUTH TLS\r\nUSER alice\r\nPASS {ALICE_PASSWORD}\r\n".encode())
            lines = []
            while True:
                line = await raw.read_line(timeout=2)
                if not line:
                    break  # server closed the connection
                lines.append(line)
            codes = [code_of(ln) for ln in lines]
            assert 331 not in codes and 230 not in codes, lines
            assert 500 in codes or codes == [234], lines
        finally:
            await raw.close()


# --------------------------------------------------------------------------
# PBSZ / PROT (baseline vs v2, plaintext vs TLS)
# --------------------------------------------------------------------------

async def test_pbsz_prot_baseline_pre_auth_530_post_auth_502(users):
    async with RunningServer(users, policy=SecurityPolicy()) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            # dispatch gates PBSZ/PROT pre-login (not in PRE_AUTH_COMMANDS)
            assert await raw.cmd_code("PBSZ 0") == 530
            assert await raw.cmd_code("PROT P") == 530
            await raw.login_ok()
            assert await raw.cmd_code("PBSZ 0") == 502
            assert await raw.cmd_code("PROT P") == 502
            assert await raw.cmd_code("PROT C") == 502
        finally:
            await raw.close()


async def test_pbsz_prot_v2_plaintext_rejected(users, tls_cert_paths):
    cert, key = tls_cert_paths
    cfg = make_config(policy="v2", tls=make_tls_config(cert, key))
    pol = V2Policy(tls_available=True)
    async with RunningServer(users, config=cfg, policy=pol) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            # pre-login plaintext: gated by dispatch
            assert await raw.cmd_code("PBSZ 0") == 530
            assert await raw.cmd_code("PROT P") == 530
            await raw.login_ok()
            # post-login plaintext: handler-level TLS policy replies
            assert await raw.cmd_code("PBSZ 0") == 534
            assert await raw.cmd_code("PROT P") == 534
            assert await raw.cmd_code("PROT C") == 200  # clear level needs no TLS
            assert await raw.cmd_code("PROT X") == 504
        finally:
            await raw.close()


async def test_pbsz_prot_after_tls(users, tls_cert_paths):
    cert, key = tls_cert_paths
    cfg = make_config(policy="v2", tls=make_tls_config(cert, key))
    pol = V2Policy(tls_available=True)
    async with RunningServer(users, config=cfg, policy=pol) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            assert await raw.cmd_code("AUTH TLS") == 234
            await raw.wrap_tls()
            # PBSZ/PROT may precede login once the control channel is TLS
            assert await raw.cmd_code("PBSZ 0") == 200
            assert await raw.cmd_code("PBSZ 1") == 504
            assert await raw.cmd_code("PROT P") == 200
            assert await raw.cmd_code("PROT C") == 200
            assert await raw.cmd_code("PROT P") == 200
            assert await raw.cmd_code("PROT X") == 504
            await raw.login_ok()
            assert await raw.cmd_code("PBSZ 0") == 200
        finally:
            await raw.close()


# --------------------------------------------------------------------------
# Password must never reach the log
# --------------------------------------------------------------------------

async def test_password_never_appears_in_logs(users):
    async with RunningServer(users) as srv:
        raw = await RawFTP.connect(srv.port)
        try:
            await raw.login(password="wrong-guess-XYZ")
            await raw.login_ok()  # correct password, distinctive value
            assert await raw.cmd_code("PWD") == 257
        finally:
            await raw.close()
        logged = srv.handler.text
        assert ALICE_PASSWORD not in logged
        assert "wrong-guess-XYZ" not in logged
        assert "PASS ***" in logged
        for rec in srv.handler.session_records():
            assert ALICE_PASSWORD not in str(rec)
            if rec.get("command") == "PASS" and rec.get("dir") == "recv":
                assert rec.get("arg") == "***"
