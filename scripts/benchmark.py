"""Performance benchmark: login latency + upload/download throughput.

Runs inside the attacker container (/app/scripts/benchmark.py) and on the
host from the repo root (scripts/benchmark.py); both layouts have the repo
root (containing client/) as the parent of scripts/.

Usage (Makefile `bench`):
    python scripts/benchmark.py --host 172.28.0.10 --port 2121 \
        --user alice --password lab-secret-1 \
        --sizes 1024,1048576,104857600 \
        --out /app/results/perf_baseline.json --label baseline \
        [--tls --prot-p --insecure] [--timeout 60] [--login-repeats 5]

--host must be a literal IP address inside the lab network
(172.28.0.0/24, or 127.0.0.0/8 for local self-tests); hostnames and
non-lab addresses are refused by attacks.lab_guard.assert_in_lab.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from attacks.lab_guard import assert_in_lab  # noqa: E402
from client.commands import FTPClient  # noqa: E402
from client.connection import FTPError  # noqa: E402


def _parse_sizes(text: str) -> list[int]:
    sizes: list[int] = []
    for chunk in str(text).split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            value = int(chunk)
        except ValueError:
            raise ValueError(f"invalid size {chunk!r} (expected positive integer bytes)")
        if value <= 0:
            raise ValueError(f"invalid size {value} (expected positive bytes)")
        if value not in sizes:
            sizes.append(value)
    if not sizes:
        raise ValueError("at least one size is required")
    return sizes


def _make_file(path: Path, size: int) -> None:
    """Deterministic pseudo-random file, generated in 1 MiB chunks."""
    rng = random.Random(42)
    remaining = size
    with open(path, "wb") as f:
        while remaining > 0:
            n = min(1024 * 1024, remaining)
            f.write(rng.randbytes(n))
            remaining -= n


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _new_client(args) -> FTPClient:
    return FTPClient(
        args.host,
        args.port,
        timeout=args.timeout,
        tls=args.tls,
        prot_p=args.prot_p,
        verify_tls=not args.insecure,
    )


def _login_latency(args) -> list[float]:
    samples_ms: list[float] = []
    for i in range(1, args.login_repeats + 1):
        client = _new_client(args)
        t0 = time.perf_counter()
        try:
            client.connect()
            client.login(args.user, args.password)
        except FTPError as e:
            code = f" code={e.code}" if e.code is not None else ""
            print(f"ERROR: login repeat {i}/{args.login_repeats} failed:{code} {e}", file=sys.stderr)
            try:
                client.close()
            except Exception:
                pass
            raise SystemExit(1)
        except Exception as e:
            print(f"ERROR: login repeat {i}/{args.login_repeats} failed: {type(e).__name__}: {e}", file=sys.stderr)
            try:
                client.close()
            except Exception:
                pass
            raise SystemExit(1)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        samples_ms.append(elapsed_ms)
        try:
            client.quit()
        except Exception:
            try:
                client.close()
            except Exception:
                pass
        print(f"login {i}/{args.login_repeats}: {elapsed_ms:.2f} ms", flush=True)
    return samples_ms


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="FTP login/transfer benchmark")
    ap.add_argument("--host", default="172.28.0.10")
    ap.add_argument("--port", type=int, default=2121)
    ap.add_argument("--user", default="alice")
    ap.add_argument("--password", default="lab-secret-1")
    ap.add_argument("--sizes", default="1024,1048576,104857600")
    ap.add_argument("--out", default=None, help="output JSON path (default results/perf_<label>.json)")
    ap.add_argument("--label", default="baseline")
    ap.add_argument("--tls", action="store_true", help="AUTH TLS on control channel")
    ap.add_argument("--prot-p", action="store_true", help="PBSZ 0 + PROT P (TLS data channel)")
    ap.add_argument("--insecure", action="store_true", help="do not verify TLS certificate")
    ap.add_argument("--timeout", type=float, default=60.0)
    ap.add_argument("--login-repeats", type=int, default=5)
    args = ap.parse_args(argv)
    assert_in_lab(args.host)

    if args.login_repeats < 1:
        print("ERROR: --login-repeats must be >= 1", file=sys.stderr)
        return 2
    if args.timeout <= 0:
        print("ERROR: --timeout must be > 0", file=sys.stderr)
        return 2
    try:
        sizes = _parse_sizes(args.sizes)
    except ValueError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2

    out_path = Path(args.out) if args.out else Path("results") / f"perf_{args.label}.json"
    remote_label = re.sub(r"[^A-Za-z0-9_-]", "_", str(args.label))

    samples_ms = _login_latency(args)
    login_stats = {
        "repeats": len(samples_ms),
        "samples_ms": samples_ms,
        "mean_ms": statistics.mean(samples_ms) if samples_ms else 0.0,
        "median_ms": statistics.median(samples_ms) if samples_ms else 0.0,
        "min_ms": min(samples_ms) if samples_ms else 0.0,
        "max_ms": max(samples_ms) if samples_ms else 0.0,
    }

    transfers = []
    all_ok = True
    client = None
    try:
        with tempfile.TemporaryDirectory(prefix="ftp-bench-") as tmp:
            tmpdir = Path(tmp)
            client = _new_client(args)
            try:
                client.connect()
                client.login(args.user, args.password)
            except FTPError as e:
                code = f" code={e.code}" if e.code is not None else ""
                print(f"ERROR: transfer-session login failed:{code} {e}", file=sys.stderr)
                return 1
            except Exception as e:
                print(f"ERROR: transfer-session login failed: {type(e).__name__}: {e}", file=sys.stderr)
                return 1

            # client.mode defaults to "pasv".
            for size in sizes:
                local = tmpdir / f"orig_{size}.bin"
                downloaded = tmpdir / f"down_{size}.bin"
                remote = f"bench_{remote_label}_{size}.bin"
                print(f"transfer {size} bytes: generating tmp file...", flush=True)
                _make_file(local, size)
                sha256 = _sha256_file(local)

                print(f"transfer {size} bytes: uploading to {remote} ...", flush=True)
                t0 = time.perf_counter()
                try:
                    client.put(str(local), remote)
                except FTPError as e:
                    print(f"ERROR: upload of {size} bytes failed: {e}", file=sys.stderr)
                    return 1
                except Exception as e:
                    print(f"ERROR: upload of {size} bytes failed: {type(e).__name__}: {e}", file=sys.stderr)
                    return 1
                upload_seconds = time.perf_counter() - t0

                print(f"transfer {size} bytes: downloading {remote} ...", flush=True)
                t0 = time.perf_counter()
                try:
                    client.get(remote, str(downloaded))
                except FTPError as e:
                    print(f"ERROR: download of {size} bytes failed: {e}", file=sys.stderr)
                    return 1
                except Exception as e:
                    print(f"ERROR: download of {size} bytes failed: {type(e).__name__}: {e}", file=sys.stderr)
                    return 1
                download_seconds = time.perf_counter() - t0

                if not downloaded.is_file():
                    print(f"ERROR: downloaded file missing for size {size}", file=sys.stderr)
                    return 1
                downloaded_size = downloaded.stat().st_size
                downloaded_sha256 = _sha256_file(downloaded)
                integrity_ok = downloaded_size == size and downloaded_sha256 == sha256
                if downloaded_size != size:
                    print(f"ERROR: downloaded size {downloaded_size} != expected {size}", file=sys.stderr)
                all_ok = all_ok and integrity_ok

                transfers.append({
                    "size_bytes": size,
                    "upload_seconds": upload_seconds,
                    "download_seconds": download_seconds,
                    "upload_mib_per_s": (size / 1048576 / upload_seconds) if upload_seconds > 0 else 0.0,
                    "download_mib_per_s": (size / 1048576 / download_seconds) if download_seconds > 0 else 0.0,
                    "sha256": sha256,
                    "downloaded_sha256": downloaded_sha256,
                    "integrity_ok": integrity_ok,
                })
                print(
                    f"transfer {size} bytes: upload {upload_seconds:.3f}s "
                    f"({transfers[-1]['upload_mib_per_s']:.2f} MiB/s), "
                    f"download {download_seconds:.3f}s "
                    f"({transfers[-1]['download_mib_per_s']:.2f} MiB/s), integrity_ok={integrity_ok}",
                    flush=True,
                )
    except SystemExit:
        raise
    except Exception as e:
        print(f"ERROR: benchmark failed: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    finally:
        if client is not None:
            try:
                client.quit()
            except Exception:
                try:
                    client.close()
                except Exception:
                    pass

    result = {
        "label": args.label,
        "host": args.host,
        "port": args.port,
        "tls": bool(args.tls),
        "prot_p": bool(args.prot_p),
        "timestamp": int(time.time()),
        "login": login_stats,
        "transfers": transfers,
        "all_integrity_ok": bool(all_ok),
    }
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)
            f.write("\n")
    except OSError as e:
        print(f"ERROR: cannot write output {out_path}: {e}", file=sys.stderr)
        return 2

    print(
        f"wrote {out_path} label={args.label} login_mean_ms={login_stats['mean_ms']:.2f} "
        f"transfers={len(transfers)} all_integrity_ok={result['all_integrity_ok']}",
        flush=True,
    )
    if not result["all_integrity_ok"]:
        print("ERROR: integrity check failed for at least one transfer (see JSON)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
