#!/bin/sh
# Install what the lab needs on a throwaway Debian 13 (or Ubuntu 24.04) VM. Run as root.
set -e
apt-get update
# Debian 13 has bird3, which is what the routers run; older releases only have bird2.
if apt-cache show bird3 >/dev/null 2>&1; then bird=bird3; else bird=bird2; fi
apt-get install -y "$bird" ansible-core python3 python3-jinja2 iproute2 nftables kmod procps
# The lab starts its own BIRD processes inside namespaces.
systemctl disable --now bird 2>/dev/null || true
echo "ready: sudo lab/bgplab.py run"
