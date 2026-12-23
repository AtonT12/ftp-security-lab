# E2 — Authentication brute force

Design root: RFC 959 mandates no failure rate-limiting or lockout
(spec section 6, E2; RFC 2577 only recommends it).

## Run

```bash
python attacks/e2_bruteforce/bruteforce.py \
  --host 172.28.0.10 --port 2121 --user alice \
  --wordlist attacks/e2_bruteforce/wordlist.txt \
  --out results/e2_bruteforce.jsonl \
  --summary results/e2_summary.json \
  --label baseline --max-attempts 500 --timeout 3.0 --max-seconds 60
```

A fresh TCP connection is used per attempt. The run stops on a 230
success, `--max-attempts`, or `--max-seconds`; 421 replies are
counted as `blocked_421` and never slept on. JSONL lines record
`{attempt, password, code, reply, elapsed_s}`; the summary records
label/host/user/wordlist, attempts, `blocked_421`, success/password,
timing, attempts-per-second, and a reply-code histogram. Exit 0 even
if the password is not found.

`wordlist.txt` is a deterministic, fictional 200-line lab dictionary
(no blanks/duplicates). The real lab password `lab-secret-1` sits at
line 120, so a baseline run should crack it in about 120 fast tries.

## Baseline vs v2

Baseline: rapid 530 failures until the 230 success — that rate is
the pre-mitigation measurement.

v2 rerun (`--label v2` against the v2 server): expect growing 421 /
lockout replies in the histogram and `blocked_421 > 0`. Whether
v2 ever reaches line 120 is the quantified I2 effect; compare
`attempts_per_second` and `first_success_seconds` between labels.
