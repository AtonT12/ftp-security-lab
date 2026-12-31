# Threat Model (FTP Protocol Security Research MVP)

This document is a reviewable version of Section 3 of `ftp_spec.md`: it defines the protected assets, attacker capabilities, experiment mapping, trust assumptions, exclusions, and the three categories of security properties strictly distinguished throughout this project. For the full research background, see `ftp_spec.md`.

## 1. Research Questions (RQ)

- **RQ1**: What exploitable design-level security flaws exist in the RFC 959 specification itself (as opposed to implementation coding bugs)? What are their design root causes?
- **RQ2**: Which flaws can be mitigated while preserving protocol semantics and client compatibility, and which require structural changes to the protocol (e.g., a single-channel or encrypted data model)?
- **RQ3**: What is the overhead of these security improvements (login latency, throughput, client compatibility)? How do they compare to standard FTPS (RFC 4217)?

## 2. Protected Assets

1. **Login credentials**: `USER` / `PASS` authentication information.
2. **Data in transit**: Confidentiality and integrity of uploaded/downloaded files (directory structure also constitutes a metadata exposure surface).
3. **Server boundaries and availability**: Scope of authorized root directory access, continuous service availability, and ensuring the server is not abused as a network intermediary/pivot against third parties (FTP bounce).

## 3. Attacker Model and Experiment Mapping

| Role | Capability Assumptions | Experiment | Target Assets |
| --- | --- | --- | --- |
| **A1 Passive Eavesdropper** | Can observe all traffic between client and server, but cannot modify it | E1 | Credentials, file contents, directory structure |
| **A2 Active Man-in-the-Middle** | Can observe, intercept, tamper with, and inject traffic, and hijack unauthenticated connections | E4 (optional, design phase) | Data connection contents/integrity |
| **A3 Unauthenticated On-Network Attacker** | Can initiate arbitrary concurrent TCP connections to the server, attempt logins, or send malformed messages | E2, E5 (optional; partially covered by robustness testing) | Credentials, service availability |
| **A4 Authenticated Malicious Client** | Holds a valid test account and can abuse legitimate protocol commands (e.g., `PORT`) | E3 | Server boundaries, third-party targets |

Before running, all attack scripts must call `attacks/lab_guard.py::assert_in_lab()`. The target IP must fall within the hard-coded allowlist `172.28.0.0/24` (`127.0.0.0/8` is also permitted strictly for local self-testing); otherwise, the script prints `REFUSING` and exits with a non-zero status.

## 4. Trust Assumptions and Out of Scope

**Trust Assumptions**

- The server host itself is trusted; attackers cannot obtain physical access, read server memory, or carry out supply-chain attacks.
- Standard cryptographic primitives (TLS, HMAC, etc.) are secure; v2 trusts the OpenSSL/Python `ssl` implementation.
- The baseline (v1) assumes no encryption or integrity protection from the underlying network; v2 provides protection only on channels where TLS is explicitly enabled.

**Out of Scope**

- Real-world FTP software, third-party services, and public internet targets; this project targets only an isolated Docker lab network.
- Implementation-level coding vulnerabilities (path traversal, buffer overflows, command injection, etc.); following the "Spec-Faithful, Not Bug-Faithful" principle, the baseline properly implements root directory sandboxing, input length limits, and exception handling to avoid misattributing implementation bugs to the protocol.
- Formal verification, custom cryptography, production-grade performance optimization, and the full RFC 959/4217 command sets (e.g., `EPSV`, `EPRT`, `MLSD`, `REST`, `CCC`, `REIN`).

## 5. Separation of the Three Security Property Categories

All conclusions in this project must distinguish among:

1. **Inherent protocol specification limitations** (primary research focus):
   - Plaintext control/data channels (no encryption, no integrity protection) → E1.
   - No failure rate limiting or lockout mechanism (RFC 2577 provides recommendations only) → E2.
   - `PORT` accepts arbitrary third-party IPs/ports; the server actively connects without verifying peer identity → E3 (FTP bounce / port-scanning oracle).
   - No binding credential between the data connection and the authenticated control session → E4 design discussion.
2. **Engineering defects introduced by application implementations** (must be avoided/defended against):
   - Path traversal/symlink escapes, unauthenticated command bypasses, crashes or resource leaks from oversized lines/partial packets/truncation, destructive uploads, PASV listener leaks, out-of-range PORT octets, etc. These are covered by tests and fixed in the baseline, and are not reported as protocol flaws.
3. **Security enhancements from add-on mechanisms** (v2 experimental variables):
   - I1: `PORT`/PASV peer-address restrictions and blocking of privileged ports.
   - I2: Failure counting per `(source IP, account)`, exponential backoff, and temporary lockout (421).
   - I3a: Explicit TLS on the control channel (`AUTH TLS`, `PBSZ 0`, `PROT P/C`, with optional mandatory encrypted login).
   - I3b: TLS on the data channel (`PROT P`).

## 6. Experiment Success Criteria (Summary)

- **E1**: Using only the pcap, the login password and original file can be recovered with 100% accuracy (matching SHA-256); under v2, the same pcap cannot be used to recover plaintext credentials or file contents.
- **E2**: Without defenses, the baseline hits the weak password within the expected time/attempt count and establishes a rate baseline; v2 predominantly returns 421 temporary lockouts and cannot be cracked within the configured limits.
- **E3**: Against the baseline, the victim observes a connection originating from **Server** (172.28.0.10) rather than the attacker (172.28.0.21), and differing response codes for open versus closed ports form a scanning oracle; under v2, `PORT` is rejected with 501 and the victim receives no connection from the server.
- **E4/E5 (optional)**: E4 is retained strictly as a design analysis; E5's malformed input categories are incorporated into automated regression testing in `tests/test_protocol_errors.py`.

## 7. Ethics and Experimental Boundaries

- All components run on the `internal: true` Docker bridge network `172.28.0.0/24`, with no host port mappings and no external internet egress.
- Only fictitious test accounts (e.g., `alice`/`lab-secret-1`) and the non-sensitive sample file `lab/sample/greeting.txt` are used.
- The brute-force script hard-codes caps such as `--max-attempts 500` and `--max-seconds 30`; the wordlist contains only 200 synthetic weak passwords; `lab_guard` rejects any target outside the allowlist.
- Results can be reproduced in one command via `Makefile` (`make exp-all`); random samples and deterministic file generation (`random.Random(42)`) ensure repeatability.