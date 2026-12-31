"""Load user accounts for the lab FTP server."""

import json
import os
from dataclasses import dataclass


@dataclass
class User:
    username: str
    password: str
    root: str  # absolute path this user is confined to
