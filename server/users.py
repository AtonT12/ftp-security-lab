"""Load user accounts for the lab FTP server.

The baseline server stores passwords in plaintext on disk and sends
them in plaintext over the wire -- this matches the RFC 959 posture
under study (spec section 5.2, NFR-3). It is a deliberate, documented
property of the baseline, not an accidental implementation bug (see
spec section 2, "spec-faithful, not bug-faithful").
"""
import json
import os
from dataclasses import dataclass


@dataclass
class User:
    username: str
    password: str
    root: str  # absolute path this user is confined to


def load_users(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    users = {}
    for username, info in raw.items():
        users[username] = User(
            username=username,
            password=info["password"],
            root=info["root"],
        )
    return users


def ensure_user_dirs(users: dict) -> None:
    for user in users.values():
        os.makedirs(user.root, exist_ok=True)
