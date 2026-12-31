#!/bin/sh
# No egress for the container (design: Containment and safety). Docker forwards container traffic
# through its own chains, so deploy/nftables.conf on the host output hook does not see it; DOCKER-USER
# does. Inbound connections to published ports are not NEW from the container's subnet, so they pass.
# Re-run after Docker restarts (it keeps DOCKER-USER, but a reboot clears it unless saved).
set -eu
SUBNET=${SUBNET:-172.30.53.0/24}
iptables -C DOCKER-USER -s "$SUBNET" -m conntrack --ctstate NEW -j DROP 2>/dev/null ||
  iptables -I DOCKER-USER -s "$SUBNET" -m conntrack --ctstate NEW -j DROP
# The container's own connections to the host (its bridge address, any host service) go through
# INPUT, not DOCKER-USER: drop those too. Replies to published ports are not NEW, so they pass.
iptables -C INPUT -s "$SUBNET" -m conntrack --ctstate NEW -j DROP 2>/dev/null ||
  iptables -I INPUT -s "$SUBNET" -m conntrack --ctstate NEW -j DROP
# Allowed destinations (telemetry collector, model gateway, OTX for the 0-Day check), one line each,
# inserted above the drop:
# iptables -I DOCKER-USER -s "$SUBNET" -d <collector-ip> -p tcp --dport 443 -j ACCEPT
