# ftp-sec-lab

A spec-faithful FTP (RFC 959) client/server, a controlled lab for
reproducing its inherent design-level security vulnerabilities, and a
v2 redesign that mitigates them. Built for a course project; see the
full spec/design doc for research questions, scope, and the 14-day
plan (ask whoever has the doc link, or regenerate from `docs/`).

## Layout

```
server/     shared protocol/session code; baseline and v2 differ only
            in which SecurityPolicy is plugged in (server/security_policy.py)
client/     a small FTP client used to drive the lab and the experiments
attacks/    one folder per experiment (E1-E5) + lab_guard.py, which
            every attack script uses to refuse to run outside the lab
lab/        docker-compose.yml + Dockerfiles + sample user accounts
tests/      state-machine unit tests (no Docker needed) +
            interop checklist (needs Docker + real FTP clients)
docs/       quick-reference threat model
results/    pcaps / logs / experiment output (gitignored except .gitkeep)
```

## Quickstart

```bash
make lab-up          # builds and starts server, client, attacker, victim, tap
make test            # runs the state-machine unit tests (no Docker needed)
make exp-e1          # E1: sniff a login + transfer
make exp-e2          # E2: dictionary attack
make exp-e3          # E3: FTP bounce via the victim container
make lab-down        # tear down
```

To run the v2 (hardened) server instead of baseline:

```bash
FTP_POLICY=v2 make lab-up
```

Everything in `lab/docker-compose.yml` sits on an `internal: true`
Docker network (`172.28.0.0/24`) with no route to the host or the
internet -- see spec section 8 and `attacks/lab_guard.py`.

## Status

This is the MVP skeleton: baseline server (FR-1..FR-10) and client
are implemented; E1-E3 have runnable scripts; v2's I1 (PORT
restriction) and I2 (login rate limiting) are implemented in
`server/security_policy.py`. Still open (see spec section 7 and the
E4/E5 READMEs under `attacks/`):

- [ ] I3: TLS on control/data channels (RFC 4217-style `AUTH TLS`)
- [ ] E4: data-connection hijacking experiment (design only so far)
- [ ] E5: parser/state-machine fuzzing (design only so far)
- [ ] performance/compatibility comparison numbers (spec section 7)
