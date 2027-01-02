"""asyncio TCP entry point: logger, policy wiring, session isolation, CLI.

Run as:
    python -m server.server --config config/server.example.json
    python -m server.server --config PATH --port 2121 --log-path results/server.jsonl
"""
import argparse
import asyncio
import json
import logging
import os
import sys
import time

from .config import load_config
from .security import build_policy
from .session import ClientSession
from .users import ensure_user_dirs


def build_logger(log_path: str) -> logging.Logger:
    """JSON Lines audit logger: one JSON object per line to file + stdout."""
    logger = logging.getLogger("ftp_server")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    logger.propagate = False
    formatter = logging.Formatter("%(message)s")
    if log_path:
        parent = os.path.dirname(os.path.abspath(log_path))
        os.makedirs(parent, exist_ok=True)
        fh = logging.FileHandler(log_path, encoding="utf-8")
        fh.setFormatter(formatter)
        logger.addHandler(fh)
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(formatter)
    logger.addHandler(sh)
    return logger


def json_line(event: str, **fields) -> str:
    return json.dumps({"ts": time.time(), "event": event, **fields})


async def start_ftp_server(config, users, policy, logger, *,
                           host: str | None = None,
                           port: int | None = None) -> asyncio.Server:
    """Create (but do not serve) the FTP server; caller awaits serve_forever().

    * StreamReader limit = max_command_line + 2 keeps per-line memory bounded.
    * Every accepted socket gets its own ClientSession (independent state,
      cwd, data channel -> NFR-1). One failing session must never take down
      the accept loop, so errors are isolated here AND inside session.run().
    """
    if logger is None:
        logger = logging.getLogger("ftp_server")
    ensure_user_dirs(users)

    async def handle_client(reader, writer):
        session = ClientSession(reader, writer, users, policy, logger, config)
        try:
            await session.run()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            try:
                logger.info(json_line("session_error", error=repr(exc),
                                      peer_ip=session.peer_ip))
            except Exception:
                pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    bind_host = config.host if host is None else host
    bind_port = config.port if port is None else port
    server = await asyncio.start_server(
        handle_client, bind_host, bind_port,
        limit=config.max_command_line + 2)
    addr = server.sockets[0].getsockname()
    logger.info(json_line("listening", host=addr[0], port=addr[1],
                          policy=getattr(config, "policy", "baseline")))
    return server


async def main(argv=None):
    ap = argparse.ArgumentParser(description="ftp-sec-lab server (RFC 959 baseline)")
    ap.add_argument("--config", default="config/server.example.json")
    ap.add_argument("--policy", choices=["baseline", "v2"], default=None)
    ap.add_argument("--host", default=None)
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--log-path", default=None)
    args = ap.parse_args(argv)

    config, users = load_config(args.config)
    if args.policy is not None:
        config.policy = args.policy
    if args.host is not None:
        config.host = args.host
    if args.port is not None:
        config.port = args.port
    if args.log_path is not None:
        config.log_path = args.log_path

    ensure_user_dirs(users)
    policy = build_policy(config)
    logger = build_logger(config.log_path)
    server = await start_ftp_server(config, users, policy, logger)
    logger.info(json_line("server_start", policy=config.policy,
                          host=config.host, port=config.port))
    try:
        async with server:
            await server.serve_forever()
    except asyncio.CancelledError:
        pass
    finally:
        server.close()
        try:
            await server.wait_closed()
        except Exception:
            pass


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
