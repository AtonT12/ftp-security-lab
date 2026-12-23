#!/usr/bin/env bash
# E1: capture FTP traffic on the lab network (spec section 6).
# Run inside the `tap` sidecar, which shares the server's network
# namespace (network_mode: service:server in docker-compose.yml).
# Usage: capture.sh IFACE OUT PCAP_PORT
set -euo pipefail

IFACE="${1:-eth0}"
OUT="${2:-/app/results/e1_capture.pcap}"
PORT="${3:-2121}"

mkdir -p "$(dirname "$OUT")"
echo "Capturing on $IFACE -> $OUT (control port $PORT + ephemeral data ports)"
echo "Now run a login + LIST/RETR with the client, then Ctrl+C to stop."
exec tcpdump -i "$IFACE" -U -w "$OUT" "tcp port $PORT or (tcp portrange 1024-65535)"
