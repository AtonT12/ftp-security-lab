# FTP Security Lab — Baseline vs v2 Comparison Report

- Generated: 2026-12-20 03:51:06 UTC
- Results directory: `results`
- Source: `scripts/report.py` (stdlib only); every number below is read from the artifact files.

## Policy definitions

- **baseline (v1)**: RFC 959 plaintext FTP. No TLS (I3a/I3b absent), no brute-force throttling/lockout (I2 absent), `PORT` accepts arbitrary target IP/port (I1 absent).
- **v2**: I1 `PORT` restricted to the control-connection client IP and port ≥ 1024; I2 per-(source IP + account) failure counting with backoff/lockout (421 replies); I3a explicit TLS (`AUTH TLS`) on the control channel; I3b `PBSZ 0`/`PROT P` TLS on the data channel when the benchmark client requests it (`tls`/`prot_p` fields in `perf_*.json`).

## E1 — Passive sniffing: credentials & file exposure

| Metric | baseline | v2 |
|---|---|---|
| credentials_recovered | true | false |
| recovered credentials (user / password) | alice / lab-secret-1 | — (none recovered) |
| credentials count | 1 | 0 |
| file_recovered | true | false |
| control_commands_seen | 6 | 1 |
| plaintext_commands (count) | 6 | 1 |
| data_streams.count | 1 | 1 |
| data_streams.total_bytes | 29 | 2550 |

**Verdict (from artifacts above):** baseline credentials_recovered=true, file_recovered=true — plaintext capture exposes both. v2 credentials_recovered=false, file_recovered=false — TLS capture is expected to recover neither; judge by the `e1_v2.json` values above, not by assumption.

Artifacts: `e1_baseline.pcap` / `e1_baseline.json`, `e1_v2.pcap` / `e1_v2.json`.

## E2 — Online brute force (dictionary attack)

| Metric | baseline | v2 |
|---|---|---|
| success | true | false |
| password | lab-secret-1 | — |
| attempts | 120 | 200 |
| total_seconds | 0.04 | 0.07 |
| attempts_per_second | 3192.95 | 2826.23 |
| first_success_seconds | 0.038 | — |
| blocked_421 | 0 | 199 |
| reply_histogram | 230=1, 530=119 | 421=199, 530=1 |

**Verdict (from artifacts above):** baseline success=true (first_success_seconds=0.038); v2 success=false, blocked_421=199. Baseline is expected to crack the weak test password quickly; v2 (I2) is expected to throttle/block with 421 replies — judge by the values above.

Artifacts: `e2_baseline.json` (+ `.jsonl` attempt lines), `e2_v2.json` (+ `.jsonl`).

## E3 — FTP bounce (`PORT` abuse / port-scan oracle)

Per-policy, per-port replies (150/125 on LIST ⇒ server connected to the victim ⇒ oracle-open):

| Policy | Port | port_reply_code | list_reply_code | list_final_code | oracle_open | port_open |
|---|---|---|---|---|---|---|
| baseline | 9999 | 200 | 150 | 226 | true | true |
| baseline | 9998 | 200 | 425 | — | false | false |
| v2 | 9999 | 501 | 425 | — | false | false |
| v2 | 9998 | 501 | 425 | — | false | false |

| Policy | bounce_success | success_by_port |
|---|---|---|
| baseline | true | 9998=false, 9999=true |
| v2 | false | 9998=false, 9999=false |

Victim-side log summary (accepted = victim logged a `connection` from that source):

| Policy | accepted connections | distinct accepted source IPs | distinct accepted ports | rejected | unparseable lines |
|---|---|---|---|---|---|
| baseline | 1 | 172.28.0.10 | 9999 | 0 | 0 |
| v2 | 0 | — (none) | — (none) | 0 | 0 |

**Verdict (from artifacts above):** baseline bounce_success=true; victim accepted 1 connection(s) from 172.28.0.10. v2 bounce_success=false; victim accepted 0 connection(s) (none). Baseline is expected to expose the server IP (172.28.0.10) in the victim log; v2 (I1) is expected to show no accepted victim connections — judge by the tables above.

Artifacts: `e3_baseline.json`, `e3_baseline_victim.jsonl`, `e3_v2.json`, `e3_v2_victim.jsonl`.

## Performance overhead (login latency & throughput)

- baseline: label=baseline, host=172.28.0.10, port=2121, tls=false, prot_p=false, timestamp=1797738613, all_integrity_ok=true
- v2: label=v2, host=172.28.0.10, port=2121, tls=true, prot_p=true, timestamp=1797738663, all_integrity_ok=true

| Login metric | baseline | v2 | Δ % ((v2−baseline)/baseline×100) |
|---|---|---|---|
| repeats | 5 | 5 | +0.00% |
| mean_ms | 0.45 | 2.36 | +424.76% |
| median_ms | 0.29 | 1.95 | +573.03% |
| min_ms | 0.25 | 1.80 | +616.53% |
| max_ms | 0.89 | 3.92 | +338.69% |

Transfer throughput by size (Δ % = (v2−baseline)/baseline×100; negative ⇒ v2 slower):

| Size | upload MiB/s baseline | upload MiB/s v2 | upload Δ % | download MiB/s baseline | download MiB/s v2 | download Δ % | integrity baseline | integrity v2 |
|---|---|---|---|---|---|---|---|---|
| 1 KB (1024 B) | 1.60 | 0.02 | -98.67% | 1.89 | 0.02 | -98.90% | true | true |
| 1 MB (1048576 B) | 757.12 | 192.67 | -74.55% | 782.70 | 253.98 | -67.55% | true | true |
| 100 MB (104857600 B) | 1627.83 | 979.38 | -39.84% | 2066.17 | 1456.12 | -29.53% | true | true |

Transfer times (seconds):

| Size | upload s baseline | upload s v2 | download s baseline | download s v2 |
|---|---|---|---|---|
| 1 KB (1024 B) | 0.001 | 0.046 | 0.001 | 0.047 |
| 1 MB (1048576 B) | 0.001 | 0.005 | 0.001 | 0.004 |
| 100 MB (104857600 B) | 0.061 | 0.102 | 0.048 | 0.069 |

Artifacts: `perf_baseline.json`, `perf_v2.json`.

## Compatibility / interop (`make test-interop` output)

| Policy | last summary line | passed | failed | skipped | errors | verdict |
|---|---|---|---|---|---|---|
| baseline | 6 passed, 5 skipped in 0.04s | 6 | — | 5 | — | PASS |
| v2 | 8 passed, 2 skipped, 1 xfailed in 1.34s | 8 | — | 2 | — | PASS |

Details and failure analysis live in `docs/security_analysis.md`; this section only extracts counts.

## Evidence file index

| Artifact | Status | size (bytes) |
|---|---|---|
| `e1_baseline.json` | present | 1590 |
| `e1_v2.json` | present | 683 |
| `e2_baseline.json` | present | 376 |
| `e2_v2.json` | present | 359 |
| `e3_baseline.json` | present | 833 |
| `e3_v2.json` | present | 990 |
| `e3_baseline_victim.jsonl` | present | 172 |
| `e3_v2_victim.jsonl` | present | 0 |
| `perf_baseline.json` | present | 1817 |
| `perf_v2.json` | present | 1800 |
| `interop_baseline.txt` | present | 734 |
| `interop_v2.txt` | present | 745 |

Other files present in results dir: `.gitkeep`, `e1_baseline.pcap`, `e1_v2.pcap`, `e2_baseline.jsonl`, `e2_v2.jsonl`, `server.jsonl`, `victim.jsonl`.

## Caveats

- Numbers above are copied/computed only from the artifact files listed; missing artifacts are marked `N/A (missing <file>)` and are never replaced with invented defaults.
- Δ % is always `(v2 − baseline) / baseline × 100`; a negative throughput Δ % means v2 was slower in that run.
- Benchmark/login timings are single-run measurements inside the local Docker lab and vary with host load; compare baseline vs v2 within the same generated report, not across runs.
- E2 `password` is shown only as recorded in `e2_*.json` (synthetic lab weak password); E1 credentials likewise.

