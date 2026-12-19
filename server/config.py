"""Server configuration. See spec section 5.2 (NFR-2, NFR-4)."""
from dataclasses import dataclass


@dataclass
class ServerConfig:
    host: str = "0.0.0.0"
    port: int = 2121
    users_file: str = "/app/lab/users.json"
    policy: str = "baseline"       # "baseline" | "v2"  (spec section 7)
    log_path: str = "/app/results/server.jsonl"
    max_command_line: int = 4096   # NFR-4: bound a single command line's length
    idle_timeout_seconds: int = 300
