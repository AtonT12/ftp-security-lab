"""Interoperability against a live lab server (spec 5.2 NFR-5, section 11).

Skipped wholesale unless FTP_HOST is set, e.g.:

    make lab-up
    FTP_HOST=172.28.0.10 FTP_POLICY=baseline python3 -m pytest tests/test_interop.py

Env knobs: FTP_HOST (required), FTP_PORT (2121), FTP_USER (alice),
FTP_PASS (lab-secret-1), FTP_POLICY (baseline | v2).

Tools (lftp / curl) are skipped individually when the binary is
absent on the host running pytest. Uploaded remote names are unique
per test; downloaded bytes are hash-compared in tmp_path.
"""
import ftplib
import hashlib
import os
import shutil
import ssl
import subprocess
import uuid

import pytest

pytestmark = pytest.mark.skipif(
    not os.environ.get("FTP_HOST"),
    reason="requires live lab: make lab-up, then set FTP_HOST (make test-interop)")

HOST = os.environ.get("FTP_HOST", "")
PORT = int(os.environ.get("FTP_PORT", "2121"))
USER = os.environ.get("FTP_USER", "alice")
PASSWORD = os.environ.get("FTP_PASS", "lab-secret-1")
POLICY = os.environ.get("FTP_POLICY", "baseline").strip().lower()

PAYLOAD = (b"ftp-sec-lab interop payload\n" * 64) + bytes(range(256)) * 4
PAYLOAD_SHA = hashlib.sha256(PAYLOAD).hexdigest()


def _unique_remote(tag):
    return f"interop-{tag}-{uuid.uuid4().hex[:10]}.bin"


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------
# ftplib
# --------------------------------------------------------------------------

def _ftplib_connect(active=False):
    if POLICY == "v2":
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ftp = ftplib.FTP_TLS(context=ctx)
        ftp.connect(HOST, PORT, timeout=30)
        ftp.auth()
        ftp.login(USER, PASSWORD)
        ftp.prot_p()
    else:
        ftp = ftplib.FTP()
        ftp.connect(HOST, PORT, timeout=30)
        ftp.login(USER, PASSWORD)
    ftp.set_pasv(not active)
    return ftp


def _ftplib_roundtrip(active, tag):
    remote = _unique_remote(tag)
    ftp = _ftplib_connect(active=active)
    try:
        import io
        ftp.storbinary(f"STOR {remote}", io.BytesIO(PAYLOAD))
        names = ftp.nlst()
        assert remote in names, f"{remote} missing from NLST {names!r}"
        listing = []
        ftp.retrlines("LIST", listing.append)
        assert any(remote in line for line in listing), listing
        out = io.BytesIO()
        ftp.retrbinary(f"RETR {remote}", out.write)
        assert hashlib.sha256(out.getvalue()).hexdigest() == PAYLOAD_SHA
    finally:
        try:
            ftp.delete(remote)
        except Exception:
            pass
        try:
            ftp.quit()
        except Exception:
            ftp.close()


def test_ftplib_passive():
    _ftplib_roundtrip(active=False, tag="ftplib-pasv")


def test_ftplib_active():
    _ftplib_roundtrip(active=True, tag="ftplib-act")


# --------------------------------------------------------------------------
# lftp
# --------------------------------------------------------------------------

def _lftp_settings(*, tls, passive, protect_data=True):
    settings = []
    if tls:
        settings += [
            "set ftp:ssl-force true",
            "set ssl:verify-certificate no",
            "set ftp:ssl-protect-data true" if protect_data else "set ftp:ssl-protect-data false",
        ]
    settings.append("set ftp:passive-mode true" if passive else "set ftp:passive-mode no")
    return settings


def _run_lftp_script(script, *, what, timeout=30):
    """Run one lftp invocation; 30s bound (transfers here are ~3KB --
    a longer wait only masks lftp's retry hang after a failed PUT)."""
    lftp = shutil.which("lftp")
    if not lftp:
        pytest.skip("lftp not found on this host")
    try:
        result = subprocess.run(
            [lftp, "-u", f"{USER},{PASSWORD}", f"ftp://{HOST}:{PORT}", "-e", script],
            capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        raise AssertionError(
            f"lftp {what} timed out after {timeout}s\nstdout:\n{out}\nstderr:\n{err}") from exc
    assert result.returncode == 0, (
        f"lftp {what} failed rc={result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}")
    return result


def _run_lftp(remote, local_src, local_dst, *, tls=False, passive=True, protect_data=True):
    settings = _lftp_settings(tls=tls, passive=passive, protect_data=protect_data)
    script = "; ".join(settings + [
        f"put {local_src} -o {remote}",
        f"get {remote} -o {local_dst}",
        "ls",
        "bye",
    ])
    _run_lftp_script(script, what="roundtrip")
    assert os.path.exists(local_dst), f"lftp produced no download for {remote}"
    assert _sha256_file(local_dst) == PAYLOAD_SHA, (
        f"lftp download hash mismatch for {remote}")


def _seed_remote_via_ftplib(remote):
    """Upload PAYLOAD with ftplib so lftp download-only tests do not
    depend on lftp's PUT path."""
    import io
    ftp = _ftplib_connect(active=False)
    try:
        ftp.storbinary(f"STOR {remote}", io.BytesIO(PAYLOAD))
    finally:
        try:
            ftp.quit()
        except Exception:
            ftp.close()


def _run_lftp_download(remote, local_dst, *, tls=False, passive=True):
    settings = _lftp_settings(tls=tls, passive=passive, protect_data=True)
    script = "; ".join(settings + [f"get {remote} -o {local_dst}", "bye"])
    _run_lftp_script(script, what=f"download {remote}")
    assert os.path.exists(local_dst), f"lftp produced no download for {remote}"
    assert _sha256_file(local_dst) == PAYLOAD_SHA, (
        f"lftp download hash mismatch for {remote}")


@pytest.mark.skipif(POLICY != "baseline", reason="baseline-only lftp test; set FTP_POLICY=baseline")
def test_lftp_passive_baseline(tmp_path):
    src = tmp_path / "lftp-src.bin"
    src.write_bytes(PAYLOAD)
    _run_lftp(_unique_remote("lftp-pasv"), str(src), str(tmp_path / "lftp-out.bin"),
              tls=False, passive=True)


@pytest.mark.skipif(POLICY != "baseline", reason="baseline-only lftp test; set FTP_POLICY=baseline")
def test_lftp_active_baseline(tmp_path):
    src = tmp_path / "lftp-src.bin"
    src.write_bytes(PAYLOAD)
    _run_lftp(_unique_remote("lftp-act"), str(src), str(tmp_path / "lftp-out.bin"),
              tls=False, passive=False)


@pytest.mark.skipif(POLICY != "v2", reason="v2-only lftp test; set FTP_POLICY=v2")
def test_lftp_v2_control_tls_login(tmp_path):
    """Control-channel TLS only (PROT C): login + PWD must work."""
    lftp = shutil.which("lftp")
    if not lftp:
        pytest.skip("lftp not found on this host")
    script = "; ".join([
        "set ftp:ssl-force true",
        "set ssl:verify-certificate no",
        "set ftp:ssl-protect-data false",
        "set ftp:passive-mode true",
        "pwd",
        "bye",
    ])
    result = subprocess.run(
        [lftp, "-u", f"{USER},{PASSWORD}", f"ftp://{HOST}:{PORT}", "-e", script],
        capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, (
        f"lftp v2 control TLS failed rc={result.returncode}\n"
        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}")


@pytest.mark.skipif(POLICY != "v2", reason="v2-only lftp test; set FTP_POLICY=v2")
def test_lftp_v2_prot_p_passive_download(tmp_path):
    """RETR over PROT P (passive) via lftp: verified working in lab."""
    remote = _unique_remote("lftp-protp-dl")
    _seed_remote_via_ftplib(remote)
    _run_lftp_download(remote, str(tmp_path / "lftp-out.bin"), tls=True, passive=True)


@pytest.mark.skipif(POLICY != "v2", reason="v2-only lftp test; set FTP_POLICY=v2")
def test_lftp_v2_prot_p_active_download(tmp_path):
    """RETR over PROT P (active/PORT) via lftp: verified working in lab."""
    remote = _unique_remote("lftp-protp-dl-act")
    _seed_remote_via_ftplib(remote)
    _run_lftp_download(remote, str(tmp_path / "lftp-out.bin"), tls=True, passive=False)


@pytest.mark.skipif(POLICY != "v2", reason="v2-only lftp test; set FTP_POLICY=v2")
@pytest.mark.parametrize("passive", [True, False], ids=["passive", "active"])
def test_lftp_v2_prot_p_roundtrip(tmp_path, passive):
    src = tmp_path / "lftp-src.bin"
    src.write_bytes(PAYLOAD)
    _run_lftp(_unique_remote("lftp-protp"), str(src), str(tmp_path / "lftp-out.bin"),
              tls=True, passive=passive, protect_data=True)


# --------------------------------------------------------------------------
# curl
# --------------------------------------------------------------------------

def _curl_args():
    # NOTE: no executable name here -- _run_curl prepends shutil.which("curl").
    args = ["--max-time", "60", "-sS", "-u", f"{USER}:{PASSWORD}"]
    if POLICY == "v2":
        # FTPS-required flag; curl's canonical spelling is --ftp-ssl-reqd
        # (--ssl-reqd is accepted as an alias by recent curl builds).
        args += ["--ftp-ssl-reqd", "--insecure"]
    return args


def _run_curl(args, what):
    curl = shutil.which("curl")
    if not curl:
        pytest.skip("curl not found on this host")
    result = subprocess.run([curl] + args, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, (
        f"curl {what} failed rc={result.returncode}\n"
        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}")
    return result


def _curl_roundtrip(tmp_path, *, active, tag):
    src = tmp_path / "curl-src.bin"
    src.write_bytes(PAYLOAD)
    dst = tmp_path / "curl-out.bin"
    remote = _unique_remote(tag)
    url = f"ftp://{HOST}:{PORT}/{remote}"
    mode_args = ["--ftp-port", "-"] if active else []  # active: -P - ; passive is default
    try:
        _run_curl(_curl_args() + mode_args + ["-T", str(src), url], f"upload {tag}")
        listing = _run_curl(
            _curl_args() + mode_args + ["--list-only", f"ftp://{HOST}:{PORT}/"],
            f"list {tag}")
        assert remote in listing.stdout, f"{remote} not in curl listing:\n{listing.stdout}"
        _run_curl(_curl_args() + mode_args + [url, "-o", str(dst)], f"download {tag}")
        assert _sha256_file(dst) == PAYLOAD_SHA
    finally:
        # best-effort remote cleanup via ftplib (server rejects curl
        # QUOTE, which sends a raw unknown command -- DELE is not a
        # command our server implements, only a transfer verb).
        try:
            ftp = _ftplib_connect(active=False)
            try:
                ftp.delete(remote)
            finally:
                try:
                    ftp.quit()
                except Exception:
                    ftp.close()
        except Exception:
            pass


def test_curl_passive_roundtrip(tmp_path):
    _curl_roundtrip(tmp_path, active=False, tag="curl-pasv")


@pytest.mark.xfail(
    POLICY == "v2",
    reason="curl active-mode FTPS never sends a TLS ClientHello on the "
           "accepted data socket (lab-observed: upload fails instantly "
           "rc=18 'sa_addr inet_ntop() failed', server logs 150 then "
           "426 'data connection TLS upgrade failed'; RFC 4217 requires "
           "the FTP client to act as TLS client). Tool limitation -- "
           "baseline curl active remains a hard test below",
    strict=False)
def test_curl_active_roundtrip(tmp_path):
    _curl_roundtrip(tmp_path, active=True, tag="curl-act")
