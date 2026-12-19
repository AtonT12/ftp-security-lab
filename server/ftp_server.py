"""Entry point. Run as:

    python -m server.ftp_server --policy baseline
    python -m server.ftp_server --policy v2

TODO (I3, spec section 7): neither policy currently wraps the
connection in TLS. Wiring that up means accepting --tls-cert/--tls-key
here, building an ssl.SSLContext, and upgrading the control connection
with loop.start_tls() after an AUTH TLS command (RFC 4217) -- left as
the next step once I1/I2 are validated.
"""
import argparse
import asyncio
import logging
import sys

from server.config import ServerConfig
from server.users import load_users, ensure_user_dirs
from server.security_policy import make_policy
from server.session import ClientSession


def build_logger(log_path: str) -> logging.Logger:
    logger = logging.getLogger("ftp_server")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    fh = logging.FileHandler(log_path)
    fh.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(fh)
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(sh)
    return logger


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=2121)
    ap.add_argument("--policy", choices=["baseline", "v2"], default="baseline")
    ap.add_argument("--users-file", default="/app/lab/users.json")
    ap.add_argument("--log-path", default="/app/results/server.jsonl")
    args = ap.parse_args()

    config = ServerConfig(
        host=args.host,
        port=args.port,
        policy=args.policy,
        users_file=args.users_file,
        log_path=args.log_path,
    )
    users = load_users(config.users_file)
    ensure_user_dirs(users)
    policy = make_policy(config.policy)
    logger = build_logger(config.log_path)

    async def handle_client(reader, writer):
        session = ClientSession(reader, writer, users, policy, logger, config)
        await session.run()

    server = await asyncio.start_server(handle_client, config.host, config.port)
    addr = server.sockets[0].getsockname()
    logger.info(json_line("listening", addr=str(addr), policy=config.policy))
    async with server:
        await server.serve_forever()


def json_line(event: str, **fields) -> str:
    import json
    return json.dumps({"event": event, **fields})


if __name__ == "__main__":
    asyncio.run(main())
