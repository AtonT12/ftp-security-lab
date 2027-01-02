"""Security policy: baseline (RFC 959 literal) & v2 revision (I1/I2/I3).

Session/handler code is identical for both; only this policy object
(plus TLS wiring gated on policy.allows_tls) differs. Spec section 7.
"""

class SecurityPolicy:
    # Baseline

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


def build_policy(config):
    return SecurityPolicy()