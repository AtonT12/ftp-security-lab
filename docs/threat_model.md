# Threat model (quick reference)

Full version with rationale lives in the project spec doc (see
`README.md` for the link). This file is the condensed table kept
alongside the code for quick reference while implementing.

**Protected assets**: login credentials, confidentiality/integrity of
transferred files, server availability, the server's trustworthiness
as a relay (it should not be usable to attack third parties).

| Attacker | Capability | Experiment |
|---|---|---|
| A1 passive eavesdropper | observe traffic between client and server | E1 |
| A2 active MITM | observe, intercept, modify, inject traffic | E4 |
| A3 unauthenticated network attacker | open arbitrary connections to the server and attempt login | E2, E5 |
| A4 authenticated malicious client | holds valid credentials, abuses protocol commands | E3 |

**Trust assumptions**: server host itself is trusted and out of
scope; attacker cannot physically access the host or read server
memory; TLS/HMAC primitives are assumed sound where used in v2.

**Out of scope**: implementation-level memory-safety bugs (buffer
overflow, path traversal via a coding mistake) -- the baseline is
written to avoid these so that findings are attributable to the
*protocol's* design, not to this implementation.
