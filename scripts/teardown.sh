#!/usr/bin/env bash
# teardown.sh - full rollback of the test bench
#
# What it does:
#   - deletes nftables tables (mangle/nat/filter)
#   - stops and disables dnsmasq
#   - rolls back conf-dir in /etc/dnsmasq.conf
#   - returns IFACE to NetworkManager control
#   - removes persistent files from previous attempts
#
# Usage:
#   IFACE=enp2s0 sudo -E ./teardown.sh
#
# mitmweb is not touched. Stop it manually if needed: pkill mitmweb
set -euo pipefail

IFACE="${IFACE:-enp2s0}"

[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)"; exit 1; }

echo "[*] 1/5 nft"
nft delete table ip mangle 2>/dev/null || true
nft delete table ip nat    2>/dev/null || true
nft delete table ip filter 2>/dev/null || true

echo "[*] 2/5 dnsmasq: stop + disable"
systemctl stop dnsmasq 2>/dev/null || true
systemctl disable dnsmasq 2>/dev/null || true
systemctl is-active dnsmasq 2>/dev/null && echo "  !! still active" || echo "  dnsmasq stopped"

echo "[*] 3/5 remove configs + rollback conf-dir in /etc/dnsmasq.conf"
rm -f "/etc/dnsmasq.d/${IFACE}-mitm.conf"
rm -f /etc/dnsmasq.d/gbox.conf
rm -rf /etc/systemd/system/dnsmasq.service.d
rm -rf /run/systemd/system/dnsmasq.service.d

# rollback conf-dir: if it was our line, comment it back
if grep -qE '^conf-dir=/etc/dnsmasq\.d/,\*\.conf' /etc/dnsmasq.conf; then
    sed -i 's|^conf-dir=/etc/dnsmasq\.d/,\*\.conf|#conf-dir=/etc/dnsmasq.d/,*.conf|' /etc/dnsmasq.conf
fi
grep -n 'conf-dir' /etc/dnsmasq.conf || true
systemctl daemon-reload

echo "[*] 4/5 forward=0, flush IPs, restore NM"
sysctl -qw net.ipv4.ip_forward=0
ip addr flush dev "$IFACE" 2>/dev/null || true
ip link set "$IFACE" down 2>/dev/null || true
nmcli device set "$IFACE" managed yes 2>/dev/null || true

echo "[*] 5/5 remove persistent files from previous attempts"
rm -f "/etc/NetworkManager/conf.d/99-${IFACE}-unmanaged.conf"
rm -f /etc/sysctl.d/99-forward.conf
rm -f /etc/modules-load.d/nft_redir.conf
systemctl reload NetworkManager 2>/dev/null || true

echo
echo "[OK] rollback done (mitmweb untouched, stop it manually)"
nft list ruleset 2>/dev/null | head -5 || true
pgrep -a dnsmasq || echo "  dnsmasq: not running"
ip -br a show "$IFACE" || true
ls /etc/dnsmasq.d/ 2>/dev/null || true
