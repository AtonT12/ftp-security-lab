"""Pluggable security policy.

The session layer (session.py) calls into a SecurityPolicy for every
decision that the spec's v2 redesign changes: PORT target validation
(I1), login rate limiting (I2), and whether TLS is required (I3).
Swapping SecurityPolicy for V2Policy is meant to be the *entire*
difference between the baseline and v2 servers -- no other file
should need an `if policy == "v2"` branch. See spec section 7.

I3 (TLS on the control/data channel) is NOT implemented yet. Wiring
it up means wrapping the listening socket (or upgrading the control
connection with loop.start_tls after an AUTH TLS command, per
RFC 4217) in ftp_server.py / session.py. `requires_tls` below is a
flag for that future work; nothing currently enforces it.
"""
import time
from dataclasses import dataclass
from typing import Optional, Tuple


class SecurityPolicy:
    """RFC 959, literally: no additional protections.

    This intentionally allows the FTP bounce vector (E3) and places
    no limit on login attempts (E2), because the baseline server's
    job is to faithfully implement the legacy protocol, not to guess
    at protections the spec never required.
    """

    requires_tls = False

    def validate_port_target(self, control_peer_ip: str, requested_ip: str,
                              requested_port: int) -> Tuple[bool, Optional[str]]:
        return True, None

    def check_login_allowed(self, peer_ip: str, username: str) -> Tuple[bool, float]:
        """Return (allowed, retry_after_seconds)."""
        return True, 0.0

    def record_login_attempt(self, peer_ip: str, username: str, success: bool) -> None:
        pass


@dataclass
class _AttemptState:
    failures: int = 0
    locked_until: float = 0.0


class V2Policy(SecurityPolicy):
    """Design-level mitigations for I1 (PORT restriction) and I2
    (login rate limiting). See spec section 7.

    TODO (I3): set requires_tls = True only once TLS is actually
    wired up end to end; until then this stays False so the server
    doesn't advertise a protection it doesn't provide.
    """

    requires_tls = False
    BASE_BACKOFF_SECONDS = 2.0
    MAX_BACKOFF_SECONDS = 120.0
    MIN_PORT = 1024

    def __init__(self) -> None:
        self._attempts = {}  # (peer_ip, username) -> _AttemptState

    def validate_port_target(self, control_peer_ip, requested_ip, requested_port):
        if requested_ip != control_peer_ip:
            return False, "PORT target must match the control connection's address"
        if requested_port < self.MIN_PORT:
            return False, "PORT target must use a non-privileged port"
        return True, None

    def check_login_allowed(self, peer_ip, username):
        state = self._attempts.get((peer_ip, username))
        if state is None:
            return True, 0.0
        now = time.monotonic()
        if now < state.locked_until:
            return False, state.locked_until - now
        return True, 0.0

    def record_login_attempt(self, peer_ip, username, success):
        key = (peer_ip, username)
        state = self._attempts.setdefault(key, _AttemptState())
        if success:
            state.failures = 0
            state.locked_until = 0.0
            return
        state.failures += 1
        backoff = min(
            self.BASE_BACKOFF_SECONDS * (2 ** (state.failures - 1)),
            self.MAX_BACKOFF_SECONDS,
        )
        state.locked_until = time.monotonic() + backoff


def make_policy(name: str) -> SecurityPolicy:
    if name == "baseline":
        return SecurityPolicy()
    if name == "v2":
        return V2Policy()
    raise ValueError(f"unknown policy: {name}")
