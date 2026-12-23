"""E1: recover credentials / files from a pcap using tshark (spec section 6).

Stdlib only; shells out to the system `tshark` binary.

Usage:
    python attacks/e1_sniff/analyze.py --pcap results/e1_capture.pcap \
        --out results/e1_analysis.json --expected-file lab/sample/greeting.txt \
        [--extract-dir results/e1_extracted] [--control-port 2121]

Exits 0 whenever the pcap was readable (recovery may simply fail, e.g.
on a TLS v2 capture); nonzero only on unreadable pcap / missing tshark.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _run_tshark(args: list[str]) -> str:
    tshark = shutil.which("tshark")
    if not tshark:
        print("ERROR: tshark not found on PATH", file=sys.stderr)
        sys.exit(2)
    proc = subprocess.run([tshark, *args], capture_output=True, text=True)
    if proc.returncode != 0:
        print(f"ERROR: tshark failed: {proc.stderr.strip()}", file=sys.stderr)
        sys.exit(2)
    return proc.stdout


def _fields(line: str, n: int) -> list[str]:
    parts = line.split("\t")
    return (parts + [""] * n)[:n]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Analyze an FTP pcap (E1 sniffing)")
    ap.add_argument("--pcap", required=True, help="pcap file to analyze")
    ap.add_argument("--out", default=None, help="summary JSON output path")
    ap.add_argument("--expected-file", default=None, help="file whose sha256 the recovered data must match")
    ap.add_argument("--expected-sha256", default=None, help="expected sha256 hex (overrides --expected-file)")
    ap.add_argument("--extract-dir", default=None, help="write recovered matching streams here")
    ap.add_argument("--control-port", type=int, default=2121, help="FTP control port (default 2121)")
    args = ap.parse_args(argv)

    if not os.path.isfile(args.pcap):
        print(f"ERROR: cannot read pcap: {args.pcap}", file=sys.stderr)
        return 2

    expected_sha256 = None
    if args.expected_sha256:
        expected_sha256 = args.expected_sha256.strip().lower()
    elif args.expected_file:
        try:
            expected_sha256 = _sha256_file(args.expected_file)
        except OSError as e:
            print(f"ERROR: cannot read expected file {args.expected_file}: {e}", file=sys.stderr)
            return 2

    # --- FTP plaintext command / response fields -------------------------
    ftp_out = _run_tshark([
        "-r", args.pcap, "-d", f"tcp.port=={args.control_port},ftp",
        "-Y", "ftp", "-T", "fields",
        "-e", "frame.number", "-e", "ip.src", "-e", "ip.dst",
        "-e", "ftp.request.command", "-e", "ftp.request.arg",
        "-e", "ftp.response.code", "-e", "ftp.response.arg",
    ])
    commands = []
    responses = []
    credentials = []
    current_user = None
    for raw_line in ftp_out.splitlines():
        if not raw_line.strip():
            continue
        frame, src, dst, req_cmd, req_arg, resp_code, resp_arg = _fields(raw_line, 7)
        if req_cmd:
            commands.append({
                "frame": int(frame) if frame.isdigit() else frame,
                "command": req_cmd, "arg": req_arg, "src": src, "dst": dst,
            })
            if req_cmd == "USER":
                current_user = req_arg
            elif req_cmd == "PASS":
                credentials.append({"user": current_user or "", "password": req_arg})
                current_user = None
        if resp_code:
            responses.append({
                "frame": int(frame) if frame.isdigit() else frame,
                "code": resp_code, "arg": resp_arg, "src": src, "dst": dst,
            })

    # --- data streams (anything not touching the control port) ----------
    data_out = _run_tshark([
        "-r", args.pcap, "-Y", "tcp.len>0 && !tcp.analysis.retransmission",
        "-T", "fields",
        "-e", "tcp.stream", "-e", "ip.src", "-e", "tcp.dstport",
        "-e", "tcp.srcport", "-e", "tcp.payload",
    ])
    streams: dict[str, dict] = {}
    order: list[str] = []
    for raw_line in data_out.splitlines():
        if not raw_line.strip():
            continue
        stream_id, src, dstport, srcport, payload = _fields(raw_line, 5)
        payload = payload.strip()
        if not payload:
            continue
        try:
            ports = {int(dstport), int(srcport)}
        except ValueError:
            ports = set()
        if args.control_port in ports:
            continue
        if stream_id not in streams:
            streams[stream_id] = {"stream": stream_id, "bytes": bytearray(), "srcs": set(), "ports": set()}
            order.append(stream_id)
        entry = streams[stream_id]
        entry["srcs"].add(src)
        entry["ports"].update(ports)
        try:
            entry["bytes"].extend(bytes.fromhex(payload.replace(":", "").replace(" ", "")))
        except ValueError:
            continue

    stream_stats = []
    recovered_files = []
    for sid in order:
        data = bytes(streams[sid]["bytes"])
        digest = hashlib.sha256(data).hexdigest()
        try:
            stream_no: int | str = int(sid)
        except ValueError:
            stream_no = sid
        stream_stats.append({"stream": stream_no, "size": len(data), "sha256": digest})
        match = bool(expected_sha256) and digest == expected_sha256
        if match:
            recovered_files.append({
                "stream": stream_no, "size": len(data), "sha256": digest,
                "expected_match": True,
            })
            if args.extract_dir:
                os.makedirs(args.extract_dir, exist_ok=True)
                out_path = os.path.join(args.extract_dir, f"recovered_stream_{sid}.bin")
                with open(out_path, "wb") as f:
                    f.write(data)

    summary = {
        "pcap": args.pcap,
        "control_commands_seen": len(commands),
        "plaintext_commands": commands,
        "responses_seen": len(responses),
        "credentials": credentials,
        "credentials_recovered": bool(credentials) and any(c["password"] for c in credentials),
        "expected_sha256": expected_sha256,
        "recovered_files": recovered_files,
        "file_recovered": bool(recovered_files),
        "data_streams": {
            "count": len(stream_stats),
            "total_bytes": sum(s["size"] for s in stream_stats),
            "streams": stream_stats,
        },
    }

    if args.out:
        parent = os.path.dirname(os.path.abspath(args.out))
        os.makedirs(parent, exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)
            f.write("\n")
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
