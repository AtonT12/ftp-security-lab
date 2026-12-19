# E3 — FTP bounce (PORT abuse)

Design root: RFC 959's PORT command lets the client name an arbitrary
(IP, port), and the server opens the data connection to it without
verifying the target is the client itself. See RFC 2577 ("FTP
Security Considerations") for the original writeup of this class of
problem.

## Run

```
make exp-e3
```

This logs in as `alice`, points PORT at the `victim` container
instead of the attacker, and issues `LIST`. Check `victim`'s stdout
(`docker logs ftp_victim`) for the connection -- it should show the
**server's** address (172.28.0.10), not the attacker's (172.28.0.21).

## What to record

- the victim's logged source IP (proves the bounce)
- the response code difference between a victim port that is
  listening (150/226) and one that is not (425) -- this is the
  "oracle" that lets an attacker port-scan the victim through the
  server without ever talking to the victim directly
- rerun with `FTP_POLICY=v2` once I1 (PORT target restricted to the
  client's own IP) lands, and confirm the server now rejects the
  PORT command with 501
