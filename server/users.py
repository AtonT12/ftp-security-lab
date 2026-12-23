"""Load user accounts for the lab FTP server.

Baseline stores passwords plaintext on disk / wire -- deliberate
RFC 959 posture under study (spec 5.2 NFR-3, 2.3), not a bug.
"""
import json
import os
from dataclasses import dataclass


@dataclass
class User:
    username: str
    password: str
    root: str  # absolute path this user is confined to


def _user_from_dict(name, info):
    if isinstance(info, User):
        return info
    return User(username=name, password=info["password"], root=info["root"])


def load_users(path_or_dict) -> dict:
    """Load users from a JSON file path, or build them from a dict.

    File shape: {"alice": {"password": "...", "root": "..."}}
    (a wrapping {"users": {...}} object is also accepted).
    Dict input: {"alice": {"password": ..., "root": ...}} or
    {"alice": User(...)}.
    """
    if isinstance(path_or_dict, dict):
        raw = path_or_dict
    else:
        with open(path_or_dict, "r", encoding="utf-8") as f:
            raw = json.load(f)
    if isinstance(raw, dict) and isinstance(raw.get("users"), dict):
        raw = raw["users"]
    return {name: _user_from_dict(name, info) for name, info in raw.items()}


def ensure_user_dirs(users: dict) -> None:
    for user in users.values():
        root = user["root"] if isinstance(user, dict) else user.root
        os.makedirs(root, exist_ok=True)
