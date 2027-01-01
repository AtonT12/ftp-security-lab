"""Root sandbox path resolution (spec 5.1 FR-5, NFR-3).

Every client path is resolved against the user's root + virtual cwd,
symlinks are resolved via Path.resolve() *before* the containment
check, and escapes (including symlink escapes and absolute paths
outside the root) are rejected by returning None -> caller sends 550.

Absolute arguments are accepted in two forms, checked in order:
  1. a literal filesystem path inside the root (e.g. /data/alice/sub)
  2. a virtual FTP path anchored at the root (e.g. /sub, "/") ---> as FTP clients expect
"""

import os
from pathlib import Path

def _root(user_root) -> Path:
    return Path(user_root).resolve()

def _contained(root: Path, target: Path):
    if target.is_relative_to(root):
        return target
    return None


def resolve_path(user_root, cwd: str, arg) -> Path | None:
    #cwd: current working directory; arg: the path argument provided by the user
    "Resolve arg against user_root+cwd; None if it escapes the root."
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

    for c in candidates:
        norm = Path(os.path.normpath(c))
        try:
            target = norm.resolve()  # follows symlinks (compat: ELOOP -> OSError/RuntimeError)
        except (OSError, RuntimeError):
            return None
        hit = _contained(root, target)
        if hit is not None:
            return hit
    return None

def virtual_cwd(user_root, target) -> str:
    """Turn a resolved path inside root into a virtual cwd string ("/" or "/sub/dir")."""
    root = _root(user_root)
    rel = Path(target).resolve().relative_to(root)
    s = rel.as_posix()
    return "/" + s if s else "/"

def parent_virtual(cwd: str) -> str:
    """Parent of cwd ("/" if cwd is root)."""
    if cwd == "/" or not cwd:
        return "/"
    parent = Path(cwd).parent.as_posix()
    return parent if parent else "/"
    