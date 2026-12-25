"""Tests for client download atomicity, transfer-failure resync, and lab guard.

Uses a small synchronous fake FTP server in a background thread; no
Docker and no real network beyond 127.0.0.1 ephemeral ports.
"""

from __future__ import annotations

import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from attacks.lab_guard import assert_in_lab, is_in_lab
from client.commands import FTPClient
from client.connection import FTPError

REPO_ROOT = Path(__file__).resolve().parent.parent


# --------------------------------------------------------------------------
# Fake FTP server (single control connection, synchronous thread)
# --------------------------------------------------------------------------

class FakeFTPServer:
    def __init__(self, retr_mode="ok", stor_mode="226", payload=b"hello world\n"):
        self.retr_mode = retr_mode
        self.stor_mode = stor_mode
        self.payload = payload
        self.errors = []
        self._stop = threading.Event()
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(5)
        self.port = self._listener.getsockname()[1]
        self._control = None
        self._data_listener = None
        self._data_conn = None
        self._thread = threading.Thread(target=self._serve, daemon=True, name="fake-ftp")

    def start(self):
        self._thread.start()
        return self

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.close()
        return False

    def close(self):
        self._stop.set()
        for sock in (self._data_conn, self._control, self._data_listener, self._listener):
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass
        self._thread.join(timeout=2.0)

    # -- helpers -----------------------------------------------------------
    def _send(self, conn, line):
        conn.sendall((line + "\r\n").encode("utf-8"))

    def _accept_data(self):
        listener = self._data_listener
        self._data_listener = None
        listener.settimeout(5.0)
        try:
            conn, _addr = listener.accept()
        finally:
            listener.close()
        conn.settimeout(5.0)
        self._data_conn = conn
        return conn

    def _close_data_listener(self):
        if self._data_listener is not None:
            try:
                self._data_listener.close()
            except OSError:
                pass
            self._data_listener = None

    def _serve(self):
        conn = None
        try:
            self._listener.settimeout(0.2)
            while not self._stop.is_set():
                try:
                    conn, _addr = self._listener.accept()
                    break
                except (socket.timeout, TimeoutError):
                    continue
            if conn is None:
                return
            self._control = conn
            conn.settimeout(10.0)
            reader = conn.makefile("rb")
            self._send(conn, "220 Fake FTP ready")
            while not self._stop.is_set():
                line = reader.readline()
                if not line:
                    break
                text = line.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                verb = text.split(None, 1)[0].upper()
                if verb == "USER":
                    self._send(conn, "331 Password required")
                elif verb == "PASS":
                    self._send(conn, "230 Logged in")
                elif verb == "TYPE":
                    self._send(conn, "200 Type set")
                elif verb == "PASV":
                    lst = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    lst.bind(("127.0.0.1", 0))
                    lst.listen(1)
                    self._data_listener = lst
                    port = lst.getsockname()[1]
                    self._send(conn, f"227 Entering Passive Mode (127,0,0,1,{port // 256},{port % 256})")
                elif verb == "RETR":
                    if self.retr_mode == "550":
                        self._close_data_listener()
                        self._send(conn, "550 File not found")
                    elif self.retr_mode == "partial":
                        self._send(conn, "150 Opening data connection")
                        data = self._accept_data()
                        try:
                            data.sendall(b"partial-")
                            # Wait for the client to abort (close data);
                            # only then send the final 426.
                            while True:
                                chunk = data.recv(4096)
                                if not chunk:
                                    break
                        except OSError:
                            pass
                        finally:
                            try:
                                data.close()
                            except OSError:
                                pass
                            self._data_conn = None
                        self._send(conn, "426 Transfer aborted")
                    else:  # "ok"
                        self._send(conn, "150 Opening data connection")
                        data = self._accept_data()
                        try:
                            data.sendall(self.payload)
                        finally:
                            try:
                                data.close()
                            except OSError:
                                pass
                            self._data_conn = None
                        self._send(conn, "226 Transfer complete")
                elif verb == "STOR":
                    self._send(conn, "150 Opening data connection")
                    data = self._accept_data()
                    try:
                        while True:
                            chunk = data.recv(4096)
                            if not chunk:
                                break
                    except OSError:
                        pass
                    finally:
                        try:
                            data.close()
                        except OSError:
                            pass
                        self._data_conn = None
                    self._send(conn, "426 Transfer aborted" if self.stor_mode == "426" else "226 Transfer complete")
                elif verb == "PWD":
                    self._send(conn, '257 "/" is current directory')
                elif verb == "QUIT":
                    self._send(conn, "221 Goodbye")
                    break
                else:
                    self._send(conn, "200 OK")
        except Exception as e:  # surfaced only for debugging; daemon thread
            self.errors.append(e)
        finally:
            self._close_data_listener()
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass


def _logged_client(server):
    client = FTPClient("127.0.0.1", server.port, timeout=3.0)
    client.connect()
    client.login("alice", "secret")
    return client


# --------------------------------------------------------------------------
# FIX 3: refused RETR must not truncate existing local file
# --------------------------------------------------------------------------

def test_get_refused_550_leaves_existing_file_unchanged(tmp_path):
    dest = tmp_path / "existing.txt"
    dest.write_bytes(b"original content\n")
    with FakeFTPServer(retr_mode="550") as server:
        client = _logged_client(server)
        try:
            with pytest.raises(FTPError):
                client.get("missing.txt", str(dest))
        finally:
            client.close()
    assert dest.read_bytes() == b"original content\n"
    assert list(tmp_path.glob(".ftp-get-*")) == []


def test_get_success_replaces_existing_file(tmp_path):
    dest = tmp_path / "existing.txt"
    dest.write_bytes(b"old content that should be replaced\n")
    payload = b"new content\x00\xff\n"
    with FakeFTPServer(retr_mode="ok", payload=payload) as server:
        client = _logged_client(server)
        try:
            total = client.get("remote.txt", dest)
        finally:
            client.close()
    assert total == len(payload)
    assert dest.read_bytes() == payload
    assert list(tmp_path.glob(".ftp-get-*")) == []


# --------------------------------------------------------------------------
# FIX 4: mid-transfer failure must not leave a stale final reply
# --------------------------------------------------------------------------

class FailingSink:
    def write(self, data):
        raise OSError("disk full")


def test_download_sink_failure_then_pwd_gets_real_reply():
    with FakeFTPServer(retr_mode="partial") as server:
        client = _logged_client(server)
        try:
            with pytest.raises(OSError, match="disk full"):
                client.get("remote.txt", FailingSink())
            # The stale 426 must have been drained (or the connection
            # closed); PWD must not return it.
            if client.connected:
                assert client.pwd() == "/"
            else:
                pytest.fail("client connection was closed instead of staying in sync")
        finally:
            client.close()


class FailingReader:
    def __init__(self):
        self._calls = 0

    def read(self, n=-1):
        self._calls += 1
        if self._calls == 1:
            return b"first-chunk"
        raise RuntimeError("read boom")


def test_upload_chunk_failure_then_pwd_gets_real_reply():
    with FakeFTPServer(stor_mode="426") as server:
        client = _logged_client(server)
        try:
            with pytest.raises(RuntimeError, match="read boom"):
                client.put(FailingReader(), "remote.txt")
            if client.connected:
                assert client.pwd() == "/"
            else:
                pytest.fail("client connection was closed instead of staying in sync")
        finally:
            client.close()


# --------------------------------------------------------------------------
# FIX 5: lab guard accepts IP literals only; benchmark enforces it
# --------------------------------------------------------------------------

def test_lab_guard_allows_lab_and_loopback_ips(capsys):
    assert is_in_lab("172.28.0.10")
    assert is_in_lab("127.0.0.1")
    assert assert_in_lab("172.28.0.10") is True
    assert assert_in_lab("127.0.0.1") is True


def test_lab_guard_rejects_outside_ip_and_hostname(capsys):
    assert not is_in_lab("8.8.8.8")
    assert not is_in_lab("localhost")
    with pytest.raises(SystemExit) as excinfo:
        assert_in_lab("8.8.8.8")
    assert excinfo.value.code == 1
    assert "REFUSING" in capsys.readouterr().err
    with pytest.raises(SystemExit) as excinfo:
        assert_in_lab("localhost")
    assert excinfo.value.code == 1
    assert "REFUSING" in capsys.readouterr().err


@pytest.mark.parametrize("host", ["8.8.8.8", "localhost"])
def test_benchmark_refuses_non_lab_host(host):
    result = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "benchmark.py"),
         "--host", host, "--sizes", "1024", "--login-repeats", "1"],
        cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 1
    assert "REFUSING" in result.stderr
