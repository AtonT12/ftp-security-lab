"""Refuse to run against anything outside the lab network (spec section 8).

Every attack script in attacks/ imports this and calls
assert_in_lab(target_ip) before sending a single packet. Keep
LAB_NETWORKS in sync with lab/docker-compose.yml's subnet; loopback
is allowed for safe self-tests on the developer machine.

Only IP literals are accepted: hostnames are refused outright, because
resolving a name here and letting the later connect() resolve it again
is a DNS TOCTOU/rebinding hole that could bypass the whitelist.
"""

from __future__ import annotations

import ipaddress
import sys

LAB_NETWORKS = [
    ipaddress.ip_network("172.28.0.0/24"),
    ipaddress.ip_network("127.0.0.0/8"),
]


def is_in_lab(ip: str) -> bool:
    # IP literals only; hostnames return False (no DNS resolution here).
    try:
        addr = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return any(addr in net for net in LAB_NETWORKS)


def assert_in_lab(ip: str) -> bool:
    if not is_in_lab(ip):
        print(
            f"REFUSING: {ip} is outside the lab network "
            f"({', '.join(str(n) for n in LAB_NETWORKS)}). "
            f"This tool only runs against this project's own lab containers.",
            file=sys.stderr,
        )
        sys.exit(1)
    return True
