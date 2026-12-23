"""Root sandbox path resolution (spec 5.1 FR-5, NFR-3).

Every client path is resolved against the user's root + virtual cwd,
symlinks are resolved via Path.resolve() *before* the containment
check, and escapes (including symlink escapes and absolute paths
outside the root) are rejected by returning None -> caller sends 550.

Absolute arguments are accepted in two forms, checked in order:
  1. a literal filesystem path inside the root (e.g. /data/alice/sub)
  2. a virtual FTP path anchored at the root (e.g. /sub, "/")
Form 2 makes virtual "/" mean the user root, as FTP clients expect.
"""
import os
from pathlib import Path


def _root(user_root) -> Path:
    return Path(user_root).resolve()


def _contained(root: Path, target: Path):
    if target == root or root in target.parents:
        return target
    return None


def resolve_path(user_root, cwd: str, arg) -> Path | None:
    """Resolve arg against user_root+cwd; None if it escapes the root."""
    try:
        root = _root(user_root)
    except (OSError, RuntimeError):
        return None
    if arg is None:
        arg = ""
    arg = str(arg).strip()
    virtual_base = root / (cwd or "/").lstrip("/")
    if arg == "":
        candidates = [virtual_base]
    elif os.path.isabs(arg):
        candidates = [Path(arg), root / arg.lstrip("/")]
    else:
        candidates = [virtual_base / arg]

    for cand in candidates:
        norm = Path(os.path.normpath(cand))
        try:
            target = norm.resolve()  # follows symlinks (compat: ELOOP -> OSError/RuntimeError)
        except (OSError, RuntimeError):
            return None
        hit = _contained(root, target)
        if hit is not None:
            return hit
    return None


def virtual_cwd(user_root, target) -> str:
    """Virtual cwd string ("/" or "/sub/dir") for a resolved path inside root."""
    root = _root(user_root)
    rel = Path(target).resolve().relative_to(root)
    s = rel.as_posix()
    return "/" if s == "." else "/" + s


def parent_virtual(cwd: str) -> str:
    if not cwd or cwd == "/":
        return "/"
    parent = cwd.rsplit("/", 1)[0]
    return parent or "/"
