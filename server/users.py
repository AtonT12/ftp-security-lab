"""Load user accounts for the lab FTP server."""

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
    else:
        return User(name, info["password"], info["root"])

def load_users(source) -> dict[str, User]:
    """Load users from a JSON path or a mapping of username to user data."""
    if isinstance(source, dict):
        raw = source
    else:
        with open(source, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
    if isinstance(raw.get("users"), dict):
        raw = raw["users"]
    return {
        name: _user_from_dict(name, info)
        for name, info in raw.items()
    }

def ensure_user_dirs(users: dict[str, User]) -> None:
    for user in users.values():
        os.makedirs(user.root, exist_ok=True)