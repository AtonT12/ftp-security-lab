"""Server configuration (spec 5.2 NFR-3/NFR-4, section 9).

load_config(path) reads config/server.example.json shape:
  {"server": {...limits/tls...}, "users": {"alice": {...}, ...}}
and returns (ServerConfig, dict[str, User]).
"""
import json
from dataclasses import dataclass, field
from .users import User

@dataclass
class TlsConfig:
    certfile: str | None = None
    keyfile: str | None = None
    require_tls_for_login: bool = False
    require_prot_p: bool = False

@dataclass
class ServerConfig:
    host: str = "0.0.0.0"
    port: int = 2121
    policy: str = "baseline"  # "baseline" | "v2"
    log_path: str = "/app/results/server.jsonl"
    max_command_line: int = 1024
    max_upload_bytes: int = 128 * 1024 * 1024
    idle_timeout_seconds: float = 300
    data_timeout_seconds: float = 10.0
    tls: TlsConfig = field(default_factory=TlsConfig)


def load_config(path):
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    srv = raw.get("server", {}) or {} #Service configuration, default to empty dict if not present
    tls_raw = srv.get("tls", {}) or {}
    tls_cfg = TlsConfig(
        certfile=tls_raw.get("certfile"),
        keyfile=tls_raw.get("keyfile"),
        require_tls_for_login=bool(tls_raw.get("require_tls_for_login", False)),
        require_prot_p=bool(tls_raw.get("require_prot_p", False)),
    )
    cfg = ServerConfig(
        host=srv.get("host", "0.0.0.0"),
        port=int(srv.get("port", 2121)),
        policy=srv.get("policy", "baseline"),
        log_path=srv.get("log_path", "/app/results/server.jsonl"),
        max_command_line=int(srv.get("max_command_line", 1024)),
        max_upload_bytes=int(srv.get("max_upload_bytes", 128 * 1024 * 1024)),
        idle_timeout_seconds=srv.get("idle_timeout_seconds", 300),
        data_timeout_seconds=float(srv.get("data_timeout_seconds", 10.0)),
        tls=tls_cfg,
    )
    if cfg.policy not in ("baseline", "v2"):
        raise ValueError(f"unknown policy: {cfg.policy!r} (expected baseline|v2)")
    
    users = {}
    for name, info in (raw.get("users", {}) or {}).items():
        users[name] = User(name, str(info["password"]), str(info["root"]))
    return cfg, users