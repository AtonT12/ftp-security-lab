"""Security policy: baseline (RFC 959 literal) vs v2 (I1/I2/I3).

Session/handler code is identical for both; only this policy object
(plus TLS wiring gated on policy.allows_tls) differs. Spec section 7.
"""
import ssl
import time
from dataclasses import dataclass


class SecurityPolicy:
    """Baseline: no added protections (bounce E3 / brute-force E2 by design)."""

    allows_tls = False

    def __init__(self, *, require_tls_for_login=False, require_prot_p=False,
                 tls_available=False):
        # Baseline never enforces TLS login / PROT requirements.
        self.require_tls_for_login = False
        self.require_prot_p = False
        self.requires_tls = False
        self.tls_available = bool(tls_available)

    def validate_port_target(self, control_peer_ip, requested_ip, requested_port):
        return True, None

    def validate_pasv_peer(self, control_peer_ip, data_peer_ip):
        return True

    def check_login_allowed(self, peer_ip, username):
        return True, 0.0

    def record_login_attempt(self, peer_ip, username, success):
        pass


@dataclass
class _AttemptState:
    failures: int = 0
    locked_until: float = 0.0


class V2Policy(SecurityPolicy):
    """I1 PORT/PASV peer restriction, I2 exponential-backoff login lock,
    I3 TLS (AUTH TLS/PBSZ/PROT) when the handler has an SSLContext."""

    allows_tls = True
    BASE_BACKOFF_SECONDS = 2.0
    MAX_BACKOFF_SECONDS = 120.0
    MIN_PORT = 1024

    def __init__(self, clock=None, *, require_tls_for_login=False,
                 require_prot_p=False, tls_available=False,
                 base_backoff_seconds=None, max_backoff_seconds=None, **kw):
        # Accept common aliases for the injectable clock.
        if clock is None:
            clock = kw.pop("now_fn", None) or kw.pop("time_fn", None) or kw.pop("monotonic", None)
        if kw:
            raise TypeError(f"unknown V2Policy args: {sorted(kw)}")
        self._clock = clock if clock is not None else time.monotonic
        self.clock = self._clock
        self.require_tls_for_login = bool(require_tls_for_login)
        self.require_prot_p = bool(require_prot_p)
        self.requires_tls = self.require_tls_for_login
        self.tls_available = bool(tls_available)
        self.base_backoff_seconds = (
            self.BASE_BACKOFF_SECONDS if base_backoff_seconds is None else float(base_backoff_seconds))
        self.max_backoff_seconds = (
            self.MAX_BACKOFF_SECONDS if max_backoff_seconds is None else float(max_backoff_seconds))
        self._attempts = {}  # (peer_ip, username) -> _AttemptState

    # -- I1 ---------------------------------------------------------------
    def validate_port_target(self, control_peer_ip, requested_ip, requested_port):
        if requested_ip != control_peer_ip:
            return False, "PORT target must match the control connection's address"
        if requested_port < self.MIN_PORT:
            return False, "PORT target must use a non-privileged port"
        return True, None

    def validate_pasv_peer(self, control_peer_ip, data_peer_ip):
        return data_peer_ip == control_peer_ip

    # -- I2 ---------------------------------------------------------------
    def check_login_allowed(self, peer_ip, username):
        state = self._attempts.get((peer_ip, username))
        if state is None:
            return True, 0.0
        now = self._clock()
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
            self.base_backoff_seconds * (2 ** (state.failures - 1)),
            self.max_backoff_seconds,
        )
        state.locked_until = self._clock() + backoff


def build_ssl_context(tls_config):
    """Server SSLContext from TlsConfig, or None if cert/key not configured."""
    if tls_config is None:
        return None
    certfile = getattr(tls_config, "certfile", None)
    keyfile = getattr(tls_config, "keyfile", None)
    if not certfile or not keyfile:
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
    ctx.num_tickets = 0  # lftp closes small PROT P uploads without close_notify; tickets race its FIN into an RST
    return ctx


def make_policy(name, tls_config=None, **kw):
    tls_available = bool(
        tls_config is not None
        and getattr(tls_config, "certfile", None)
        and getattr(tls_config, "keyfile", None))
    req_login = bool(getattr(tls_config, "require_tls_for_login", False))
    req_prot = bool(getattr(tls_config, "require_prot_p", False))
    kind = str(name).lower()
    if kind == "baseline":
        return SecurityPolicy(tls_available=tls_available)
    if kind == "v2":
        return V2Policy(require_tls_for_login=req_login, require_prot_p=req_prot,
                        tls_available=tls_available, **kw)
    raise ValueError(f"unknown policy: {name}")


def build_policy(cfg):
    """Policy factory from a ServerConfig (or any object with .policy/.tls)."""
    return make_policy(getattr(cfg, "policy", "baseline"), getattr(cfg, "tls", None))
