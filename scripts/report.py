"""Generate results/report.md from experiment artifacts (spec 7.2 / D5).

Pure stdlib. Numbers come only from files in --results; a missing artifact
is reported as "N/A (missing <file>)" and never fabricated.

Usage (Makefile `report`):
    python3 scripts/report.py --results results --out results/report.md
"""

from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

POLICIES = ("baseline", "v2")

EXPECTED = [
    "e1_baseline.json", "e1_v2.json",
    "e2_baseline.json", "e2_v2.json",
    "e3_baseline.json", "e3_v2.json",
    "e3_baseline_victim.jsonl", "e3_v2_victim.jsonl",
    "perf_baseline.json", "perf_v2.json",
    "interop_baseline.txt", "interop_v2.txt",
]


# -- loading / formatting helpers ------------------------------------------

def load_json(results: Path, name: str):
    """Return (data|None, error_note|None). error_note set when missing/bad."""
    path = results / name
    if not path.is_file():
        return None, f"N/A (missing {name})"
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return json.load(f), None
    except (OSError, ValueError) as e:
        return None, f"N/A (unreadable {name}: {e})"


def na_for(name: str, note: str | None) -> str:
    return note if note else f"N/A (missing {name})"


def esc(value) -> str:
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def cell_json(data, name, note, key, fmt=None):
    """Cell for data[key]; missing file/key -> N/A, JSON null -> em dash."""
    if data is None:
        return na_for(name, note)
    if not isinstance(data, dict) or key not in data:
        return f"N/A (missing {key} in {name})"
    value = data[key]
    if value is None:
        return "—"
    return fmt(value) if fmt else esc(fmt_value(value))


def fmt_value(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return f"{value:.3f}"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, (list, tuple)):
        return ", ".join(fmt_value(v) for v in value) if value else "—"
    if isinstance(value, dict):
        return ", ".join(f"{k}={fmt_value(v)}" for k, v in sorted(value.items(), key=lambda kv: str(kv[0])))
    return esc(value)


def fmt_bool(value) -> str:
    return fmt_value(value)


def fmt_num(value, digits=2) -> str:
    try:
        return f"{float(value):.{digits}f}"
    except (TypeError, ValueError):
        return esc(value)


def fmt_seconds(value) -> str:
    return fmt_num(value, 3)


def fmt_delta_pct(base, new) -> str:
    try:
        b, n = float(base), float(new)
    except (TypeError, ValueError):
        return "N/A"
    if b == 0:
        return "N/A"
    return f"{(n - b) / b * 100:+.2f}%"


def human_size(size) -> str:
    try:
        n = int(size)
    except (TypeError, ValueError):
        return esc(size)
    if n % (1024 * 1024) == 0 and n >= 1024 * 1024:
        return f"{n // (1024 * 1024)} MB ({n} B)"
    if n % 1024 == 0 and n >= 1024:
        return f"{n // 1024} KB ({n} B)"
    return f"{n} B"


def table(headers, rows) -> list[str]:
    out = ["| " + " | ".join(headers) + " |",
           "|" + "|".join("---" for _ in headers) + "|"]
    for row in rows:
        out.append("| " + " | ".join(str(c) for c in row) + " |")
    return out


def missing_note(data, name, note):
    return data is None


# -- per-artifact extractors -----------------------------------------------

def e1_credentials(value) -> str:
    # `value` is the credentials field itself (a list); tolerate a full dict too.
    creds = value.get("credentials") if isinstance(value, dict) else value
    if not isinstance(creds, list) or not creds:
        return "— (none recovered)"
    parts = []
    for c in creds:
        if isinstance(c, dict):
            parts.append(f"{esc(c.get('user', ''))} / {esc(c.get('password', ''))}")
        else:
            parts.append(esc(c))
    return "<br>".join(parts)


def e1_plaintext_count(data):
    if not isinstance(data, dict):
        return None
    v = data.get("plaintext_commands")
    if isinstance(v, list):
        return len(v)
    if isinstance(v, int):
        return v
    return None


def e1_stream_count(data):
    if not isinstance(data, dict):
        return None
    ds = data.get("data_streams")
    if isinstance(ds, dict):
        return ds.get("count")
    return None


def e1_stream_bytes(data):
    if not isinstance(data, dict):
        return None
    ds = data.get("data_streams")
    if isinstance(ds, dict):
        return ds.get("total_bytes")
    return None


def summarize_victim(results: Path, name: str):
    path = results / name
    if not path.is_file():
        return None
    accepted_ips, accepted_ports = set(), set()
    accepted = rejected = bad = 0
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            bad += 1
            continue
        if not isinstance(rec, dict):
            bad += 1
            continue
        is_accepted = rec.get("allowed") is True or (
            rec.get("allowed") is None and rec.get("event") == "connection"
        )
        if is_accepted:
            accepted += 1
            ip = rec.get("peer_ip") or rec.get("from") or rec.get("peer")
            if ip:
                accepted_ips.add(str(ip))
            if rec.get("port") is not None:
                accepted_ports.add(str(rec["port"]))
        elif rec.get("event") == "rejected" or rec.get("allowed") is False:
            rejected += 1
    return {
        "accepted": accepted, "rejected": rejected, "bad_lines": bad,
        "ips": sorted(accepted_ips), "ports": sorted(accepted_ports, key=lambda s: int(s) if s.isdigit() else s),
    }


def parse_interop(results: Path, name: str):
    path = results / name
    if not path.is_file():
        return None
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

    def last_count(pattern):
        m = re.findall(pattern, text)
        return int(m[-1]) if m else None

    passed = last_count(r"(\d+)\s+passed")
    failed = last_count(r"(\d+)\s+failed")
    skipped = last_count(r"(\d+)\s+skipped")
    errors = last_count(r"(\d+)\s+errors?\b")
    summary = None
    for line in reversed(text.splitlines()):
        if re.search(r"\d+\s+(passed|failed|skipped|error)", line) or "passed" in line:
            summary = line.strip()
            break
    if summary is None:
        nonempty = [ln for ln in text.splitlines() if ln.strip()]
        summary = nonempty[-1].strip() if nonempty else ""
    if failed and failed > 0 or errors and errors > 0:
        verdict = "FAIL"
    elif passed:
        verdict = "PASS"
    else:
        verdict = "UNKNOWN (summary not recognized)"
    tail = [ln.rstrip() for ln in text.splitlines() if ln.strip()][-5:]
    return {"passed": passed, "failed": failed, "skipped": skipped, "errors": errors,
            "summary": summary, "verdict": verdict, "tail": tail, "parse_ok": passed is not None or failed is not None}


def perf_login(data, key):
    if not isinstance(data, dict):
        return None
    login = data.get("login")
    if not isinstance(login, dict):
        return None
    if key in login:
        return login[key]
    samples = login.get("samples_ms")
    if isinstance(samples, list) and samples:
        try:
            vals = [float(s) for s in samples]
        except ValueError:
            return None
        if key == "mean_ms":
            return statistics.mean(vals)
        if key == "median_ms":
            return statistics.median(vals)
        if key == "min_ms":
            return min(vals)
        if key == "max_ms":
            return max(vals)
        if key == "repeats":
            return len(vals)
    return None


def perf_transfers(data):
    if isinstance(data, dict) and isinstance(data.get("transfers"), list):
        return [t for t in data["transfers"] if isinstance(t, dict)]
    return []


def bool_of(data, key):
    return data.get(key) if isinstance(data, dict) else None


# -- report -----------------------------------------------------------------

def build_report(results: Path) -> str:
    loaded = {}
    notes = {}
    for policy in POLICIES:
        for stem in ("e1", "e2", "e3", "perf"):
            name = f"{stem}_{policy}.json"
            loaded[(stem, policy)], notes[(stem, policy)] = load_json(results, name)

    lines: list[str] = []
    lines.append("# FTP Security Lab — Baseline vs v2 Comparison Report")
    lines.append("")
    lines.append(f"- Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}")
    lines.append(f"- Results directory: `{results}`")
    lines.append("- Source: `scripts/report.py` (stdlib only); every number below is read from the artifact files.")
    lines.append("")
    lines.append("## Policy definitions")
    lines.append("")
    lines.append("- **baseline (v1)**: RFC 959 plaintext FTP. No TLS (I3a/I3b absent), no brute-force "
                 "throttling/lockout (I2 absent), `PORT` accepts arbitrary target IP/port (I1 absent).")
    lines.append("- **v2**: I1 `PORT` restricted to the control-connection client IP and port ≥ 1024; "
                 "I2 per-(source IP + account) failure counting with backoff/lockout (421 replies); "
                 "I3a explicit TLS (`AUTH TLS`) on the control channel; I3b `PBSZ 0`/`PROT P` TLS on the "
                 "data channel when the benchmark client requests it (`tls`/`prot_p` fields in `perf_*.json`).")
    lines.append("")

    # ---- E1 ----
    lines.append("## E1 — Passive sniffing: credentials & file exposure")
    lines.append("")
    e1b, e1v = loaded[("e1", "baseline")], loaded[("e1", "v2")]
    nb, nv = notes[("e1", "baseline")], notes[("e1", "v2")]
    rows = [
        ["credentials_recovered",
         cell_json(e1b, "e1_baseline.json", nb, "credentials_recovered", fmt_bool),
         cell_json(e1v, "e1_v2.json", nv, "credentials_recovered", fmt_bool)],
        ["recovered credentials (user / password)",
         cell_json(e1b, "e1_baseline.json", nb, "credentials", e1_credentials) if e1b is not None else na_for("e1_baseline.json", nb),
         cell_json(e1v, "e1_v2.json", nv, "credentials", e1_credentials) if e1v is not None else na_for("e1_v2.json", nv)],
        ["credentials count",
         fmt_value(len(e1b["credentials"])) if isinstance(e1b, dict) and isinstance(e1b.get("credentials"), list) else (na_for("e1_baseline.json", nb) if e1b is None else "N/A"),
         fmt_value(len(e1v["credentials"])) if isinstance(e1v, dict) and isinstance(e1v.get("credentials"), list) else (na_for("e1_v2.json", nv) if e1v is None else "N/A")],
        ["file_recovered",
         cell_json(e1b, "e1_baseline.json", nb, "file_recovered", fmt_bool),
         cell_json(e1v, "e1_v2.json", nv, "file_recovered", fmt_bool)],
        ["control_commands_seen",
         cell_json(e1b, "e1_baseline.json", nb, "control_commands_seen"),
         cell_json(e1v, "e1_v2.json", nv, "control_commands_seen")],
        ["plaintext_commands (count)",
         fmt_value(e1_plaintext_count(e1b)) if e1_plaintext_count(e1b) is not None else (na_for("e1_baseline.json", nb) if e1b is None else "N/A"),
         fmt_value(e1_plaintext_count(e1v)) if e1_plaintext_count(e1v) is not None else (na_for("e1_v2.json", nv) if e1v is None else "N/A")],
        ["data_streams.count",
         fmt_value(e1_stream_count(e1b)) if e1_stream_count(e1b) is not None else (na_for("e1_baseline.json", nb) if e1b is None else "N/A"),
         fmt_value(e1_stream_count(e1v)) if e1_stream_count(e1v) is not None else (na_for("e1_v2.json", nv) if e1v is None else "N/A")],
        ["data_streams.total_bytes",
         fmt_value(e1_stream_bytes(e1b)) if e1_stream_bytes(e1b) is not None else (na_for("e1_baseline.json", nb) if e1b is None else "N/A"),
         fmt_value(e1_stream_bytes(e1v)) if e1_stream_bytes(e1v) is not None else (na_for("e1_v2.json", nv) if e1v is None else "N/A")],
    ]
    lines += table(["Metric", "baseline", "v2"], rows)
    lines.append("")
    if e1b is None or e1v is None:
        lines.append("**Verdict:** cannot conclude — at least one E1 artifact is missing (see table).")
    else:
        bc, bf = bool_of(e1b, "credentials_recovered"), bool_of(e1b, "file_recovered")
        vc, vf = bool_of(e1v, "credentials_recovered"), bool_of(e1v, "file_recovered")
        lines.append(
            f"**Verdict (from artifacts above):** baseline credentials_recovered={fmt_bool(bc)}, "
            f"file_recovered={fmt_bool(bf)} — plaintext capture exposes both. "
            f"v2 credentials_recovered={fmt_bool(vc)}, file_recovered={fmt_bool(vf)} — "
            "TLS capture is expected to recover neither; judge by the `e1_v2.json` values above, not by assumption."
        )
    lines.append("")
    lines.append("Artifacts: `e1_baseline.pcap` / `e1_baseline.json`, `e1_v2.pcap` / `e1_v2.json`.")
    lines.append("")

    # ---- E2 ----
    lines.append("## E2 — Online brute force (dictionary attack)")
    lines.append("")
    e2b, e2v = loaded[("e2", "baseline")], loaded[("e2", "v2")]
    nb, nv = notes[("e2", "baseline")], notes[("e2", "v2")]
    e2_rows = []
    for label, key, fmt in [
        ("success", "success", fmt_bool),
        ("password", "password", None),
        ("attempts", "attempts", None),
        ("total_seconds", "total_seconds", lambda v: fmt_num(v, 2)),
        ("attempts_per_second", "attempts_per_second", lambda v: fmt_num(v, 2)),
        ("first_success_seconds", "first_success_seconds", lambda v: fmt_num(v, 3)),
        ("blocked_421", "blocked_421", None),
        ("reply_histogram", "reply_histogram", None),
    ]:
        e2_rows.append([label,
                        cell_json(e2b, "e2_baseline.json", nb, key, fmt),
                        cell_json(e2v, "e2_v2.json", nv, key, fmt)])
    lines += table(["Metric", "baseline", "v2"], e2_rows)
    lines.append("")
    if e2b is None or e2v is None:
        lines.append("**Verdict:** cannot conclude — at least one E2 artifact is missing (see table).")
    else:
        lines.append(
            f"**Verdict (from artifacts above):** baseline success={fmt_bool(bool_of(e2b, 'success'))} "
            f"(first_success_seconds={cell_json(e2b, 'e2_baseline.json', nb, 'first_success_seconds', lambda v: fmt_num(v, 3))}); "
            f"v2 success={fmt_bool(bool_of(e2v, 'success'))}, blocked_421={cell_json(e2v, 'e2_v2.json', nv, 'blocked_421')}. "
            "Baseline is expected to crack the weak test password quickly; v2 (I2) is expected to throttle/block "
            "with 421 replies — judge by the values above."
        )
    lines.append("")
    lines.append("Artifacts: `e2_baseline.json` (+ `.jsonl` attempt lines), `e2_v2.json` (+ `.jsonl`).")
    lines.append("")

    # ---- E3 ----
    lines.append("## E3 — FTP bounce (`PORT` abuse / port-scan oracle)")
    lines.append("")
    lines.append("Per-policy, per-port replies (150/125 on LIST ⇒ server connected to the victim ⇒ oracle-open):")
    lines.append("")
    e3_rows = []
    for policy in POLICIES:
        data = loaded[("e3", policy)]
        name, note = f"e3_{policy}.json", notes[("e3", policy)]
        if data is None:
            e3_rows.append([policy, na_for(name, note), "", "", "", "", ""])
            continue
        ports = data.get("ports") if isinstance(data, dict) else None
        if not isinstance(ports, list) or not ports:
            e3_rows.append([policy, "N/A (no ports[] in " + name + ")", "", "", "", "", ""])
            continue
        for ent in ports:
            if not isinstance(ent, dict):
                continue
            e3_rows.append([
                policy,
                fmt_value(ent.get("port")) if ent.get("port") is not None else "N/A",
                fmt_value(ent.get("port_reply_code")) if ent.get("port_reply_code") is not None else "—",
                fmt_value(ent.get("list_reply_code")) if ent.get("list_reply_code") is not None else "—",
                fmt_value(ent.get("list_final_code")) if ent.get("list_final_code") is not None else "—",
                fmt_bool(ent.get("oracle_open")) if ent.get("oracle_open") is not None else (
                    fmt_bool(ent.get("port_open")) if ent.get("port_open") is not None else "—"),
                fmt_bool(ent.get("port_open")) if ent.get("port_open") is not None else "—",
            ])
    lines += table(["Policy", "Port", "port_reply_code", "list_reply_code", "list_final_code", "oracle_open", "port_open"], e3_rows)
    lines.append("")
    bounce_rows = []
    for policy in POLICIES:
        data = loaded[("e3", policy)]
        name, note = f"e3_{policy}.json", notes[("e3", policy)]
        bounce_rows.append([policy,
                            cell_json(data, name, note, "bounce_success", fmt_bool),
                            cell_json(data, name, note, "success_by_port")])
    lines += table(["Policy", "bounce_success", "success_by_port"], bounce_rows)
    lines.append("")
    lines.append("Victim-side log summary (accepted = victim logged a `connection` from that source):")
    lines.append("")
    victim_rows = []
    victim_summaries = {}
    for policy in POLICIES:
        name = f"e3_{policy}_victim.jsonl"
        s = summarize_victim(results, name)
        victim_summaries[policy] = s
        if s is None:
            victim_rows.append([policy, na_for(name, None), "", "", "", ""])
        else:
            victim_rows.append([
                policy,
                str(s["accepted"]),
                ", ".join(esc(ip) for ip in s["ips"]) if s["ips"] else "— (none)",
                ", ".join(esc(p) for p in s["ports"]) if s["ports"] else "— (none)",
                str(s["rejected"]),
                str(s["bad_lines"]),
            ])
    lines += table(["Policy", "accepted connections", "distinct accepted source IPs", "distinct accepted ports", "rejected", "unparseable lines"], victim_rows)
    lines.append("")
    e3b, e3v = loaded[("e3", "baseline")], loaded[("e3", "v2")]
    if e3b is None or e3v is None:
        lines.append("**Verdict:** cannot conclude — at least one E3 artifact is missing (see tables).")
    else:
        vb, vv = victim_summaries.get("baseline"), victim_summaries.get("v2")
        lines.append(
            f"**Verdict (from artifacts above):** baseline bounce_success={fmt_bool(bool_of(e3b, 'bounce_success'))}; "
            f"victim accepted {vb['accepted'] if vb else 'N/A'} connection(s)"
            + (f" from {', '.join(vb['ips'])}" if vb and vb["ips"] else "")
            + f". v2 bounce_success={fmt_bool(bool_of(e3v, 'bounce_success'))}; "
            f"victim accepted {vv['accepted'] if vv else 'N/A'} connection(s)"
            + (f" from {', '.join(vv['ips'])}" if vv and vv["ips"] else " (none)")
            + ". Baseline is expected to expose the server IP (172.28.0.10) in the victim log; "
            "v2 (I1) is expected to show no accepted victim connections — judge by the tables above."
        )
    lines.append("")
    lines.append("Artifacts: `e3_baseline.json`, `e3_baseline_victim.jsonl`, `e3_v2.json`, `e3_v2_victim.jsonl`.")
    lines.append("")

    # ---- Performance ----
    lines.append("## Performance overhead (login latency & throughput)")
    lines.append("")
    pb, pv = loaded[("perf", "baseline")], loaded[("perf", "v2")]
    pnb, pnv = notes[("perf", "baseline")], notes[("perf", "v2")]
    for policy, data, note in (("baseline", pb, pnb), ("v2", pv, pnv)):
        name = f"perf_{policy}.json"
        if data is None:
            lines.append(f"- {policy}: {na_for(name, note)}")
        elif isinstance(data, dict):
            lines.append(
                f"- {policy}: label={esc(data.get('label', 'N/A'))}, host={esc(data.get('host', 'N/A'))}, "
                f"port={fmt_value(data.get('port')) if data.get('port') is not None else 'N/A'}, "
                f"tls={fmt_bool(data.get('tls')) if 'tls' in data else 'N/A'}, "
                f"prot_p={fmt_bool(data.get('prot_p')) if 'prot_p' in data else 'N/A'}, "
                f"timestamp={fmt_value(data.get('timestamp')) if data.get('timestamp') is not None else 'N/A'}, "
                f"all_integrity_ok={fmt_bool(data.get('all_integrity_ok')) if 'all_integrity_ok' in data else 'N/A'}"
            )
        else:
            lines.append(f"- {policy}: N/A (unexpected JSON shape in {name})")
    lines.append("")
    login_rows = []
    for label, key in [("repeats", "repeats"), ("mean_ms", "mean_ms"), ("median_ms", "median_ms"),
                       ("min_ms", "min_ms"), ("max_ms", "max_ms")]:
        def _login_cell(data, note, name):
            v = perf_login(data, key)
            if v is None:
                return na_for(name, note) if data is None else "N/A"
            return fmt_value(v) if key == "repeats" else fmt_num(v, 2)
        login_rows.append([label,
                           _login_cell(pb, pnb, "perf_baseline.json"),
                           _login_cell(pv, pnv, "perf_v2.json"),
                           fmt_delta_pct(perf_login(pb, key), perf_login(pv, key))])
    lines += table(["Login metric", "baseline", "v2", "Δ % ((v2−baseline)/baseline×100)"], login_rows)
    lines.append("")
    lines.append("Transfer throughput by size (Δ % = (v2−baseline)/baseline×100; negative ⇒ v2 slower):")
    lines.append("")
    tb = {t.get("size_bytes"): t for t in perf_transfers(pb)}
    tv = {t.get("size_bytes"): t for t in perf_transfers(pv)}
    sizes = sorted({k for k in list(tb) + list(tv) if isinstance(k, int)}, reverse=False)
    if not sizes:
        lines.append("- No transfer rows: " +
                     (na_for("perf_baseline.json", pnb) if pb is None else "missing transfers[] in perf_baseline.json") +
                     "; " +
                     (na_for("perf_v2.json", pnv) if pv is None else "missing transfers[] in perf_v2.json"))
        lines.append("")
    else:
        trows = []
        for size in sizes:
            b, v = tb.get(size), tv.get(size)
            def rate(t, key):
                return fmt_num(t[key], 2) if t and t.get(key) is not None else "N/A"
            trows.append([
                human_size(size),
                rate(b, "upload_mib_per_s"), rate(v, "upload_mib_per_s"),
                fmt_delta_pct(b.get("upload_mib_per_s") if b else None, v.get("upload_mib_per_s") if v else None),
                rate(b, "download_mib_per_s"), rate(v, "download_mib_per_s"),
                fmt_delta_pct(b.get("download_mib_per_s") if b else None, v.get("download_mib_per_s") if v else None),
                fmt_bool(b.get("integrity_ok")) if b and "integrity_ok" in b else "N/A",
                fmt_bool(v.get("integrity_ok")) if v and "integrity_ok" in v else "N/A",
            ])
        lines += table(["Size", "upload MiB/s baseline", "upload MiB/s v2", "upload Δ %",
                        "download MiB/s baseline", "download MiB/s v2", "download Δ %",
                        "integrity baseline", "integrity v2"], trows)
        lines.append("")
        # per-size seconds detail (small, keeps the numbers auditable)
        srows = []
        for size in sizes:
            b, v = tb.get(size), tv.get(size)
            def secs(t, key):
                return fmt_num(t[key], 3) if t and t.get(key) is not None else "N/A"
            srows.append([human_size(size), secs(b, "upload_seconds"), secs(v, "upload_seconds"),
                          secs(b, "download_seconds"), secs(v, "download_seconds")])
        lines.append("Transfer times (seconds):")
        lines.append("")
        lines += table(["Size", "upload s baseline", "upload s v2", "download s baseline", "download s v2"], srows)
        lines.append("")
    lines.append("Artifacts: `perf_baseline.json`, `perf_v2.json`.")
    lines.append("")

    # ---- Interop ----
    lines.append("## Compatibility / interop (`make test-interop` output)")
    lines.append("")
    interop = {}
    irows = []
    for policy in POLICIES:
        name = f"interop_{policy}.txt"
        parsed = parse_interop(results, name)
        interop[policy] = parsed
        if parsed is None:
            irows.append([policy, na_for(name, None), "N/A", "N/A", "N/A", "N/A", "N/A"])
        else:
            def c(v):
                return str(v) if v is not None else "—"
            irows.append([policy, esc(parsed["summary"]) if parsed["summary"] else "—",
                          c(parsed["passed"]), c(parsed["failed"]), c(parsed["skipped"]), c(parsed["errors"]),
                          esc(parsed["verdict"])])
    lines += table(["Policy", "last summary line", "passed", "failed", "skipped", "errors", "verdict"], irows)
    lines.append("")
    for policy in POLICIES:
        parsed = interop[policy]
        if parsed is not None and not parsed["parse_ok"]:
            lines.append(f"Tail of `interop_{policy}.txt` (no recognized pytest summary):")
            lines.append("")
            lines.append("```text")
            lines += parsed["tail"]
            lines.append("```")
            lines.append("")
    lines.append("Details and failure analysis live in `docs/security_analysis.md`; this section only extracts counts.")
    lines.append("")

    # ---- Evidence index + caveats ----
    lines.append("## Evidence file index")
    lines.append("")
    present = []
    try:
        present = sorted(p.name for p in results.iterdir() if p.is_file())
    except OSError:
        present = []
    idx_rows = []
    for name in EXPECTED:
        path = results / name
        if path.is_file():
            idx_rows.append([f"`{name}`", "present", str(path.stat().st_size)])
        else:
            idx_rows.append([f"`{name}`", f"N/A (missing {name})", "—"])
    lines += table(["Artifact", "Status", "size (bytes)"], idx_rows)
    lines.append("")
    others = [n for n in present if n not in EXPECTED and n != "report.md"]
    if others:
        lines.append("Other files present in results dir: " + ", ".join(f"`{esc(n)}`" for n in others) + ".")
        lines.append("")
    lines.append("## Caveats")
    lines.append("")
    lines.append("- Numbers above are copied/computed only from the artifact files listed; missing artifacts are marked "
                 "`N/A (missing <file>)` and are never replaced with invented defaults.")
    lines.append("- Δ % is always `(v2 − baseline) / baseline × 100`; a negative throughput Δ % means v2 was slower in that run.")
    lines.append("- Benchmark/login timings are single-run measurements inside the local Docker lab and vary with host load; "
                 "compare baseline vs v2 within the same generated report, not across runs.")
    lines.append("- E2 `password` is shown only as recorded in `e2_*.json` (synthetic lab weak password); E1 credentials likewise.")
    missing = [n for n in EXPECTED if not (results / n).is_file()]
    if missing:
        lines.append("- Missing at generation time: " + ", ".join(f"`{n}`" for n in missing) +
                     " — re-run the corresponding `make` targets and regenerate this report.")
    lines.append("")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Generate baseline-vs-v2 comparison report")
    ap.add_argument("--results", default="results")
    ap.add_argument("--out", default="results/report.md")
    args = ap.parse_args(argv)

    results = Path(args.results)
    if not results.is_dir():
        print(f"ERROR: results directory missing or not a directory: {results}", file=sys.stderr)
        return 2

    report = build_report(results)
    out = Path(args.out)
    try:
        if out.parent and str(out.parent):
            out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            f.write(report)
    except OSError as e:
        print(f"ERROR: cannot write output {out}: {e}", file=sys.stderr)
        return 2
    print(f"Wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
