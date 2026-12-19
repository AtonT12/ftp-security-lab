"""Refuse to run against anything outside the lab network.

Every attack script in attacks/ imports this and calls
assert_in_lab(target_ip) before sending a single packet (spec
section 8). This exists so the experiments in this repo cannot
accidentally -- or deliberately -- be pointed at a real host.

Keep LAB_NETWORKS in sync with lab/docker-compose.yml's subnet.
"""
import ipaddress
import sys

LAB_NETWORKS = [
    ipaddress.ip_network("172.28.0.0/24"),
]


def assert_in_lab(ip: str) -> None:
    addr = ipaddress.ip_address(ip)
    if not any(addr in net for net in LAB_NETWORKS):
        print(
            f"REFUSING: {ip} is outside the lab network "
            f"({', '.join(str(n) for n in LAB_NETWORKS)}). "
            f"This tool only runs against this project's own lab containers.",
            file=sys.stderr,
        )
        sys.exit(1)
