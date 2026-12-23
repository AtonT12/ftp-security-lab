"""Interactive / scriptable FTP CLI (spec section 5.3).

Usage:
    python -m client.cli HOST [PORT] [--tls] [--prot-p] [--insecure]
                           [--timeout SECONDS]

REPL commands: connect HOST PORT | login USER PASS | pwd | cd PATH |
cwd PATH | ls [PATH] | get REMOTE [LOCAL] | put LOCAL [REMOTE] |
mode pasv|port | quit | bye
Works with piped stdin; exits nonzero at EOF if any command failed
(non-interactive mode only).
"""

from __future__ import annotations

import argparse
import os
import shlex
import sys

from client.commands import FTPClient


def _remote_basename(p: str) -> str:
    return p.rstrip("/").rsplit("/", 1)[-1] or p


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="client.cli", description="Lab FTP client REPL")
    ap.add_argument("host", nargs="?", default=None, help="server host (auto-connect if given)")
    ap.add_argument("port", nargs="?", type=int, default=2121, help="server port (default 2121)")
    ap.add_argument("--tls", action="store_true", help="AUTH TLS on the control channel")
    ap.add_argument("--prot-p", action="store_true", help="PROT P (implies --tls)")
    ap.add_argument("--insecure", action="store_true", help="do not verify the TLS certificate")
    ap.add_argument("--timeout", type=float, default=10.0, help="socket timeout seconds")
    args = ap.parse_args(argv)

    tls = args.tls or args.prot_p
    verify_tls = not args.insecure
    interactive = sys.stdin.isatty()
    failures = 0

    client: FTPClient | None = None
    connected = False

    def make_client(host, port):
        return FTPClient(
            host, port, timeout=args.timeout, tls=tls, prot_p=args.prot_p, verify_tls=verify_tls
        )

    def do_connect(host, port) -> bool:
        nonlocal client, connected
        client = make_client(host, port)
        welcome = client.connect()
        connected = True
        print(welcome, flush=True)
        return True

    if args.host:
        try:
            do_connect(args.host, args.port)
        except Exception as e:
            print(f"ERROR: {e}", file=sys.stderr, flush=True)
            failures += 1
            connected = False

    while True:
        try:
            line = input("ftp> " if interactive else "")
        except EOFError:
            break
        except KeyboardInterrupt:
            break
        line = line.strip()
        if not line:
            continue
        try:
            parts = shlex.split(line)
        except ValueError:
            parts = line.split()
        if not parts:
            continue
        cmd = parts[0].lower()
        rest = parts[1:]
        try:
            if cmd == "connect":
                if connected:
                    print("Already connected.", flush=True)
                    continue
                if not rest:
                    raise ValueError("usage: connect HOST [PORT]")
                do_connect(rest[0], int(rest[1]) if len(rest) > 1 else 2121)
            elif cmd == "quit" or cmd == "bye":
                if client is not None and connected:
                    try:
                        r = client.quit()
                        if r is not None:
                            print(r.raw, flush=True)
                    except Exception as e:
                        print(f"ERROR: {e}", file=sys.stderr, flush=True)
                        failures += 1
                    connected = False
                break
            elif cmd == "help":
                print(
                    "commands: connect HOST PORT | login USER PASS | pwd | cd PATH | "
                    "ls [PATH] | get REMOTE [LOCAL] | put LOCAL [REMOTE] | "
                    "mode pasv|port | quit",
                    flush=True,
                )
            elif cmd == "login":
                if client is None or not connected:
                    raise RuntimeError("not connected (use connect HOST PORT first)")
                if len(rest) < 2:
                    raise ValueError("usage: login USER PASS")
                r = client.login(rest[0], rest[1])
                print(r.raw, flush=True)
            elif cmd == "pwd":
                if client is None or not connected:
                    raise RuntimeError("not connected")
                print(client.pwd(), flush=True)
            elif cmd in ("cd", "cwd"):
                if client is None or not connected:
                    raise RuntimeError("not connected")
                if not rest:
                    raise ValueError("usage: cd PATH")
                r = client.cd(rest[0])
                print(r.raw, flush=True)
            elif cmd == "ls":
                if client is None or not connected:
                    raise RuntimeError("not connected")
                out = client.list(rest[0] if rest else "")
                if out:
                    print(out, end="" if out.endswith("\n") else "\n", flush=True)
            elif cmd == "get":
                if client is None or not connected:
                    raise RuntimeError("not connected")
                if not rest:
                    raise ValueError("usage: get REMOTE [LOCAL]")
                local = rest[1] if len(rest) > 1 else _remote_basename(rest[0])
                n = client.get(rest[0], local)
                print(f"Downloaded {rest[0]} -> {local} ({n} bytes)", flush=True)
            elif cmd == "put":
                if client is None or not connected:
                    raise RuntimeError("not connected")
                if not rest:
                    raise ValueError("usage: put LOCAL [REMOTE]")
                remote = rest[1] if len(rest) > 1 else os.path.basename(rest[0])
                n = client.put(rest[0], remote)
                print(f"Uploaded {rest[0]} -> {remote} ({n} bytes)", flush=True)
            elif cmd == "mode":
                if client is None:
                    raise RuntimeError("not connected")
                if not rest:
                    raise ValueError("usage: mode pasv|port")
                print(f"mode: {client.set_mode(rest[0])}", flush=True)
            else:
                raise ValueError(f"unknown command: {cmd}")
        except Exception as e:
            failures += 1
            print(f"ERROR: {e}", file=sys.stderr, flush=True)

    if client is not None and connected:
        try:
            client.close()
        except Exception:
            pass
    if not interactive and failures:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
