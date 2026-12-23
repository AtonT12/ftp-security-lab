"""asyncio TCP entry point, lifecycle, config/policy wiring, logger.

Run as:
    python -m server.server --config config/server.example.json
    python -m server.server --config PATH --policy v2 --port 2121
"""
import argparse
import asyncio
import json
import logging
import os
import sys
import time

from server.config import ServerConfig, load_config
from server.security import SecurityPolicy, V2Policy, build_policy, build_ssl_context, make_policy
from server.session import ClientSession
from server.users import ensure_user_dirs


def build_logger(log_path: str) -> logging.Logger:
    if log_path:
        parent = os.path.dirname(os.path.abspath(log_path))
        os.makedirs(parent, exist_ok=True)
    logger = logging.getLogger("ftp_server")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    logger.propagate = False
    if log_path:
        fh = logging.FileHandler(log_path)
        fh.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(fh)
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(sh)
    return logger


def json_line(event: str, **fields) -> str:
    return json.dumps({"ts": time.time(), "event": event, **fields})


async def start_ftp_server(config: ServerConfig, users: dict, policy: SecurityPolicy,
                           logger: logging.Logger, *, host: str | None = None,
                           port: int | None = None) -> asyncio.Server:
    """Create (but do not serve) the FTP server; caller awaits serve_forever().

    StreamReader limit is max_command_line+2 so overlong lines are
    detectable by command_parser while staying bounded. One client's
    failure never kills the server: sessions swallow their own errors
    and this callback swallows anything else.
    """
    if logger is None:
        logger = logging.getLogger("ftp_server")
    try:
        ensure_user_dirs(users)
    except Exception:
        pass
    ssl_context = None
    if getattr(policy, "allows_tls", False):
        ssl_context = build_ssl_context(getattr(config, "tls", None))

    async def handle_client(reader, writer):
        session = ClientSession(reader, writer, users, policy, logger, config,
                                ssl_context=ssl_context)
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

    bind_host = host if host is not None else config.host
    bind_port = port if port is not None else config.port
    server = await asyncio.start_server(
        handle_client, bind_host, bind_port,
        limit=config.max_command_line + 2)
    addr = server.sockets[0].getsockname()
    logger.info(json_line("listening", host=addr[0], port=addr[1],
                          policy=getattr(config, "policy", None)))
    return server


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config/server.example.json")
    ap.add_argument("--policy", choices=["baseline", "v2"], default=None)
    ap.add_argument("--host", default=None)
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--log-path", default=None)
    args = ap.parse_args()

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
