"""Third-party TCP listener for E3 (FTP bounce).

Listens on the given ports and logs every connection to a JSONL file.
Only sources in --allow are accepted/logged as "connection"; others are
logged as "rejected". Either way the socket is closed immediately --
the evidence is the source IP in the log (172.28.0.10 = the FTP server).
Port 9998 is intentionally never bound, giving E3 an open/closed oracle.
"""
import argparse
import asyncio
import json
import os
import time


def parse_list(values, default):
    out = []
    for value in values or []:
        out.extend(p.strip() for p in str(value).split(",") if p.strip())
    return out or default


async def handle(reader, writer, ports_log, allow):
    peer = writer.get_extra_info("peername") or ("", 0)
    sockname = writer.get_extra_info("sockname") or ("", 0)
    peer_ip = peer[0]
    allowed = peer_ip in allow if allow else True
    record = {
        "ts": time.time(),
        "event": "connection" if allowed else "rejected",
        "port": sockname[1],
        "from": peer_ip,
        "peer": peer_ip,
        "peer_ip": peer_ip,
        "peer_port": peer[1] if len(peer) > 1 else None,
        "allowed": allowed,
    }
    ports_log.write(json.dumps(record) + "\n")
    ports_log.flush()
    print(json.dumps(record), flush=True)
    writer.close()
    try:
        await writer.wait_closed()
    except Exception:
        pass


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ports", action="append", default=None,
                        help="comma-separated ports, repeatable (e.g. 9999,10000)")
    parser.add_argument("--allow", action="append", default=None,
                        help="comma-separated allowed source IPs, repeatable")
    parser.add_argument("--log", default="/app/results/victim.jsonl")
    args = parser.parse_args()

    ports = [int(p) for p in parse_list(args.ports, ["9999", "10000"])]
    allow = parse_list(args.allow, ["172.28.0.10"])

    log_dir = os.path.dirname(os.path.abspath(args.log))
    os.makedirs(log_dir, exist_ok=True)
    log_file = open(args.log, "a", buffering=1)

    servers = []
    for port in ports:
        servers.append(await asyncio.start_server(
            lambda r, w, p=port: handle(r, w, log_file, allow), "0.0.0.0", port))

    print(json.dumps({
        "event": "victim listening",
        "ports": ports,
        "allow": allow,
        "log": args.log,
    }), flush=True)
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    asyncio.run(main())
