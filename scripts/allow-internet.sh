#!/usr/bin/env bash
# allow-internet.sh - allow the STB to reach the internet (runtime)
#
# What it does:
#   - NAT masquerade via WAN_IFACE
#   - allow forward IFACE <-> WAN_IFACE
#   - REDIRECT of 80/443/53 from setup-no-internet.sh stays in place
#
# Usage:
#   IFACE=enp2s0 WAN_IFACE=wlan0 sudo -E ./allow-internet.sh
set -euo pipefail

IFACE="${IFACE:-enp2s0}"
WAN_IFACE="${WAN_IFACE:-wlan0}"

[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)"; exit 1; }

echo "[*] 1/3 WAN=$WAN_IFACE"
ip link show "$WAN_IFACE" >/dev/null 2>&1 || echo "  !! no $WAN_IFACE"
ip route | grep "default .* dev $WAN_IFACE" || echo "  !! default not via $WAN_IFACE"
sysctl -qw net.ipv4.ip_forward=1

echo "[*] 2/3 NAT masquerade"
nft delete table ip nat 2>/dev/null || true
nft add table ip nat
nft add chain ip nat postrouting '{ type nat hook postrouting priority 100; }'
nft add rule ip nat postrouting oifname "$WAN_IFACE" masquerade

echo "[*] 3/3 allow forward"
nft list table ip filter >/dev/null 2>&1 || { nft add table ip filter; nft add chain ip filter forward '{ type filter hook forward priority 0; policy accept; }'; }
nft insert rule ip filter forward iifname "$IFACE" oifname "$WAN_IFACE" accept
nft insert rule ip filter forward iifname "$WAN_IFACE" oifname "$IFACE" ct state established,related accept

echo
echo "[OK] internet allowed: $IFACE -> $WAN_IFACE (NAT), redirect 80/443/53 still in place"
nft list table ip nat
nft list table ip filter
