# E3 — FTP bounce (PORT abuse)

Design root: RFC 959's PORT lets the client name an arbitrary
(IP, port) and the server opens the data connection to it without
verifying the target is the client. See RFC 2577 (spec section 6, E3).

## Run

```bash
make exp-e3
# equivalent explicit form:
python attacks/e3_bounce/bounce.py \
  --host 172.28.0.10 --port 2121 --user alice --password lab-secret-1 \
  --victim-host 172.28.0.30 --victim-ports 9999,9998 \
  --out results/e3_bounce.json --label baseline
# --victim-port 9999 (repeatable) is also accepted, for Makefile compat.
```

Per port the script logs in fresh, sends `PORT` at the victim, then
`LIST`. The oracle is the LIST first reply: 150/125 = the server
connected to the victim (port open); the summary JSON records
`{port, port_reply, list_reply, list_final, oracle_open}` per port
plus `bounce_success` / `success_by_port`.

Check the victim log (`docker logs ftp_victim` or
`results/victim.jsonl`): on baseline the connection source is the
**server** (172.28.0.10), not the attacker — that is the bounce.

## Baseline vs v2

Baseline: PORT gets 200 even for the victim address; an open victim
port yields 150/226 and a closed one 425, so PORT+LIST is a
port-scan oracle through the server.

v2 rerun (`--label v2`): expect PORT rejected with 501 (target must
be the control peer's own IP, port >= 1024) and LIST answered 425,
`oracle_open` false for every port, `bounce_success` false.
