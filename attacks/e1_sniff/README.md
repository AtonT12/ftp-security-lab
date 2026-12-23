# E1 — Control/data channel plaintext sniffing

Design root: RFC 959 has no transport-layer encryption. USER, PASS,
commands and file contents travel in cleartext (spec section 6, E1).

## Capture

```bash
make exp-e1   # docker exec ftp_tap bash /app/attacks/e1_sniff/capture.sh eth0 /app/results/e1_capture.pcap 2121
```

`capture.sh IFACE OUT [PCAP_PORT]` runs tcpdump in the foreground
(Ctrl-C to stop) and creates the output directory if needed.

In another shell, drive a login + transfer:

```bash
docker exec ftp_client python -m client.cli 172.28.0.10 2121
ftp> login alice lab-secret-1
ftp> ls
ftp> get greeting.txt out.txt
ftp> quit
```

## Analyze

```bash
python attacks/e1_sniff/analyze.py \
  --pcap results/e1_capture.pcap \
  --out results/e1_analysis.json \
  --expected-file lab/sample/greeting.txt \
  --extract-dir results/e1_extracted
# or: --expected-sha256 <hex> instead of --expected-file
```

`analyze.py` uses stdlib + the system `tshark` binary. It prints a
one-line JSON summary to stdout and writes the full summary to
`--out`, including `credentials`, `credentials_recovered`,
`expected_sha256`, `recovered_files` (`{stream,size,sha256,
expected_match}`), `file_recovered`, and `data_streams` stats.
Matching plaintext streams are written to the extract dir as
`recovered_stream_<n>.bin`. It exits 0 even when nothing is
recovered; nonzero only on unreadable pcap / missing tshark.

## Baseline vs v2

Baseline: credentials and the downloaded file recover 100% from the
pcap alone (`credentials_recovered` and `file_recovered` both true).

v2 rerun (`python -m client.cli ... --tls --prot-p --insecure`):
expect no FTP fields, no credentials, and no plaintext hash match —
both booleans false. That contrast is the E1 evidence for I3a/I3b.
