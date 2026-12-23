"""Filesystem jail (spec 5.1 FR-5, NFR-3): traversal, symlinks, per-user isolation."""
import os

import pytest

from conftest import (
    ALICE_PASSWORD, BOB_PASSWORD, RawFTP, RunningServer, part_files,
    passive_download, passive_upload,
)


async def _logged_in(srv, user="alice", password=ALICE_PASSWORD):
    raw = await RawFTP.connect(srv.port)
    await raw.login_ok(user=user, password=password)
    return raw


# --------------------------------------------------------------------------
# `..` traversal and absolute escapes
# --------------------------------------------------------------------------

TRAVERSALS = ["../bob/bob.txt", "../../etc/passwd", "subdir/../../bob/bob.txt", ".."]


@pytest.mark.parametrize("path", TRAVERSALS)
async def test_dotdot_traversal_rejected(users, path):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            assert await raw.cmd_code(f"RETR {path}") == 550, path
            assert await raw.cmd_code(f"CWD {path}") == 550, path
            assert await raw.cmd_code(f"STOR {path}") == 550, path
            assert await raw.cmd_code("PWD") == 257
        finally:
            await raw.close()


@pytest.mark.parametrize("path", ["/etc/passwd", "/etc", "/tmp"])
async def test_absolute_outside_root_rejected(users, path):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            assert await raw.cmd_code(f"RETR {path}") == 550, path
            assert await raw.cmd_code(f"CWD {path}") == 550, path
            assert await raw.cmd_code(f"STOR {path}/evil.txt") == 550, path
        finally:
            await raw.close()


async def test_virtual_absolute_inside_root_works(users):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            data, final = await passive_download(raw, "RETR /greeting.txt")
            assert final == 226 and data == b"hello from alice\n"
            assert await raw.cmd_code("CWD /subdir") == 250
            _c, text = await raw.command("PWD")
            assert '"/subdir"' in text
            data, final = await passive_download(raw, "RETR /subdir/nested.txt")
            assert final == 226 and data == b"nested alice file\n"
            assert await raw.cmd_code("CWD /") == 250
        finally:
            await raw.close()


# --------------------------------------------------------------------------
# Symlinks
# --------------------------------------------------------------------------

async def test_symlink_file_escape_rejected(users, alice_root, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_bytes(b"outside secret\n")
    os.symlink(str(outside / "secret.txt"), str(alice_root / "escape-file.txt"))
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            assert await raw.cmd_code("RETR escape-file.txt") == 550
        finally:
            await raw.close()


async def test_symlink_dir_escape_rejected(users, alice_root, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_bytes(b"outside secret\n")
    os.symlink(str(outside), str(alice_root / "escape-dir"))
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            assert await raw.cmd_code("CWD escape-dir") == 550
            assert await raw.cmd_code("RETR escape-dir/secret.txt") == 550
            assert await raw.cmd_code("STOR escape-dir/new.txt") == 550
            assert not (outside / "new.txt").exists()
        finally:
            await raw.close()


async def test_symlink_loop_rejected_and_list_survives(users, alice_root):
    root = str(alice_root)
    os.symlink(os.path.join(root, "loop-b"), os.path.join(root, "loop-a"))
    os.symlink(os.path.join(root, "loop-a"), os.path.join(root, "loop-b"))
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            assert await raw.cmd_code("RETR loop-a") == 550
            assert await raw.cmd_code("CWD loop-a") == 550
            # listing the root skips the loop entries instead of hanging
            data, final = await passive_download(raw, "LIST")
            assert final == 226 and b"greeting.txt" in data
        finally:
            await raw.close()


async def test_symlink_inside_root_works(users, alice_root):
    os.symlink(str(alice_root / "greeting.txt"), str(alice_root / "alias.txt"))
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            data, final = await passive_download(raw, "RETR alias.txt")
            assert final == 226 and data == b"hello from alice\n"
        finally:
            await raw.close()


async def test_dangling_symlink_skipped_in_list(users, alice_root):
    os.symlink("/nonexistent/target/xyz-ftp-sec-lab", str(alice_root / "dangling"))
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            data, final = await passive_download(raw, "LIST")
            assert final == 226, data
            assert b"greeting.txt" in data
            assert await raw.cmd_code("RETR dangling") == 550
        finally:
            await raw.close()


# --------------------------------------------------------------------------
# Normalisation inside the root, CDUP at root
# --------------------------------------------------------------------------

async def test_normalization_within_root(users):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            data, final = await passive_download(raw, "RETR subdir/../greeting.txt")
            assert final == 226 and data == b"hello from alice\n"
            assert await raw.cmd_code("CWD subdir/../subdir") == 250
            _c, text = await raw.command("PWD")
            assert '"/subdir"' in text
            assert await raw.cmd_code("CWD ..") == 250
            _c, text = await raw.command("PWD")
            assert '"/"' in text
        finally:
            await raw.close()


async def test_cdup_at_root_stays_at_root(users):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            assert await raw.cmd_code("CDUP") == 250
            _c, text = await raw.command("PWD")
            assert '"/"' in text
        finally:
            await raw.close()


# --------------------------------------------------------------------------
# Per-user isolation
# --------------------------------------------------------------------------

async def test_per_user_isolation(users, alice_root, bob_root):
    # alice plants a symlink into bob's root and tries every spelling of
    # reaching bob's file; none of them may succeed.
    os.symlink(str(bob_root / "bob.txt"), str(alice_root / "bob-link.txt"))
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            assert await raw.cmd_code("RETR bob-link.txt") == 550        # symlink
            assert await raw.cmd_code("RETR ../bob/bob.txt") == 550       # relative ..
            assert await raw.cmd_code("RETR /../bob/bob.txt") == 550      # virtual ..
            assert await raw.cmd_code(f"RETR {bob_root}/bob.txt") == 550  # literal fs path
            assert await raw.cmd_code("RETR /bob.txt") == 550             # not in alice root
            # bob, logged in as bob, sees his own file fine
            braw = await _logged_in(srv, user="bob", password=BOB_PASSWORD)
            try:
                data, final = await passive_download(braw, "RETR /bob.txt")
                assert final == 226 and data == b"bob private file\n"
            finally:
                await braw.close()
        finally:
            await raw.close()


async def test_stor_cannot_escape_via_dotdot_creates_nothing_outside(users, alice_root, tmp_path):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            assert await raw.cmd_code("STOR ../evil-ftp-sec-lab.txt") == 550
            assert await raw.cmd_code("STOR subdir/../../evil-ftp-sec-lab.txt") == 550
            assert not (tmp_path / "evil-ftp-sec-lab.txt").exists()
            assert not (alice_root.parent / "evil-ftp-sec-lab.txt").exists()
        finally:
            await raw.close()


# --------------------------------------------------------------------------
# STOR temp-file naming stays inside the target directory
# --------------------------------------------------------------------------

async def test_stor_temp_naming_and_successful_subdir_upload(users, alice_root):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            payload = b"landed in subdir\n"
            assert await passive_upload(raw, "subdir/uploaded.txt", payload) == 226
            assert (alice_root / "subdir" / "uploaded.txt").read_bytes() == payload
            assert not (alice_root / "uploaded.txt").exists()
            assert part_files(alice_root) == []
            # normalised spelling lands at the normalised location only
            assert await passive_upload(raw, "subdir/../normalised.txt", b"n\n") == 226
            assert (alice_root / "normalised.txt").read_bytes() == b"n\n"
            assert part_files(alice_root) == []
        finally:
            await raw.close()
