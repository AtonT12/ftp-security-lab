from pathlib import Path

from server.filesystem import parent_virtual, resolve_path, virtual_cwd


def test_resolve_root_and_relative_path(tmp_path):
    root = tmp_path / "alice"
    (root / "sub").mkdir(parents=True)
    (root / "sub" / "note.txt").write_text("x")
    assert resolve_path(root, "/", "") == root.resolve()
    assert resolve_path(root, "/sub", "note.txt") == (root / "sub" / "note.txt").resolve()


def test_virtual_absolute_paths_inside_root(tmp_path):
    root = tmp_path / "alice"
    (root / "sub").mkdir(parents=True)
    assert resolve_path(root, "/", "/sub") == (root / "sub").resolve()
    assert resolve_path(root, "/", str(root / "sub")) == (root / "sub").resolve()


def test_parent_traversal_and_absolute_escape_rejected(tmp_path):
    root = tmp_path / "alice"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    assert resolve_path(root, "/", "../../outside") is None
    # An absolute FTP path may be reinterpreted relative to the virtual
    # root, but it must never return the actual outside filesystem path.
    resolved = resolve_path(root, "/", str(outside))
    assert resolved != outside.resolve()
    assert resolved is None or resolved == root.resolve() or root.resolve() in resolved.parents


def test_symlink_escape_and_broken_symlink_do_not_escape(tmp_path):
    root = tmp_path / "alice"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("private")
    (root / "escape").symlink_to(outside)
    (root / "broken").symlink_to(root / "missing")
    assert resolve_path(root, "/", "escape") is None
    # A dangling link resolves to a nonexistent path inside root; it must
    # never resolve to an outside target or raise from the resolver.
    result = resolve_path(root, "/", "broken")
    assert result is None or root.resolve() in result.parents


def test_cwd_parent_and_users_remain_isolated(tmp_path):
    alice = tmp_path / "alice"
    bob = tmp_path / "bob"
    (alice / "sub").mkdir(parents=True)
    bob.mkdir()
    resolved = resolve_path(alice, "/", str(bob))
    assert resolved != bob.resolve()
    assert resolved is None or resolved == alice.resolve() or alice.resolve() in resolved.parents
    assert virtual_cwd(alice, alice / "sub") == "/sub"
    assert parent_virtual("/sub/child") == "/sub"
    assert parent_virtual("/") == "/"
