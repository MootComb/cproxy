#!/usr/bin/env bash
# setup-no-internet.sh - "no internet" mode on a systemd desktop
#
# What it does:
#   1. dnsmasq serves DHCP (192.168.50.10-100) and DNS (192.168.50.1) on IFACE
#   2. nftables REDIRECTs 80/443 -> MITM_PORT (mitmweb) and 53 -> :53
#   3. forward policy is DROP, so the STB can only reach the MITM
#
# Usage:
#   IFACE=enp2s0 GW_IP=192.168.50.1 MITM_PORT=8080 sudo -E ./setup-no-internet.sh
#
# NOTE: GW_IP defaults to 192.168.50.1. If your LAN IP is different, pass
#       GW_IP=... (see README, section "IP address configuration").
set -euo pipefail

IFACE="${IFACE:-enp2s0}"
GW_IP="${GW_IP:-192.168.50.1}"
DHCP_START="${DHCP_START:-192.168.50.10}"
DHCP_END="${DHCP_END:-192.168.50.100}"
MITM_PORT="${MITM_PORT:-8080}"
CONF="/etc/dnsmasq.d/${IFACE}-mitm.conf"

[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)"; exit 1; }
ip link show "$IFACE" >/dev/null 2>&1 || { echo "no iface $IFACE"; exit 1; }

echo "[*] 1/6 checks"
modprobe nft_redir 2>/dev/null || true
ss -lntp 2>/dev/null | grep ":$MITM_PORT" || echo "  !! mitmweb not on :$MITM_PORT"
ss -lunp 2>/dev/null | grep ":53"      || echo "  !! nobody listening on :53"

echo "[*] 2/6 NM unmanaged + IP (runtime)"
nmcli device set "$IFACE" managed no 2>/dev/null || true
ip link set "$IFACE" up
ip addr flush dev "$IFACE" 2>/dev/null || true
ip addr add "$GW_IP/24" dev "$IFACE"
sysctl -qw net.ipv4.ip_forward=1

echo "[*] 3/6 dnsmasq conf + conf-dir fix"
mkdir -p /etc/dnsmasq.d
cat > "$CONF" <<EOF
interface=${IFACE}
bind-interfaces
except-interface=lo
dhcp-range=${DHCP_START},${DHCP_END},12h
dhcp-option=3,${GW_IP}
dhcp-option=6,${GW_IP}
port=0
log-dhcp
EOF

if ! grep -qE '^conf-dir=/etc/dnsmasq\.d/,?\*?\.?c?o?n?f?' /etc/dnsmasq.conf 2>/dev/null; then
    if grep -qE '^#\s*conf-dir=/etc/dnsmasq\.d/,\*\.conf' /etc/dnsmasq.conf; then
        sed -i 's|^#\s*conf-dir=/etc/dnsmasq\.d/,\*\.conf|conf-dir=/etc/dnsmasq.d/,*.conf|' /etc/dnsmasq.conf
    elif grep -qE '^#\s*conf-dir=/etc/dnsmasq\.d' /etc/dnsmasq.conf; then
        sed -i 's|^#\s*conf-dir=/etc/dnsmasq\.d.*|conf-dir=/etc/dnsmasq.d/,*.conf|' /etc/dnsmasq.conf
    else
        echo 'conf-dir=/etc/dnsmasq.d/,*.conf' >> /etc/dnsmasq.conf
    fi
fi
grep -n '^conf-dir' /etc/dnsmasq.conf || echo "  !! conf-dir still not active"

dnsmasq --test

echo "[*] 4/6 dnsmasq via systemd"
systemctl reset-failed dnsmasq 2>/dev/null || true
systemctl restart dnsmasq
sleep 1
systemctl is-active dnsmasq && echo "  dnsmasq active" || { echo "  !! dnsmasq not active"; journalctl -u dnsmasq -n20 --no-pager; }

echo "[*] 5/6 nft mangle: redirect 80/443/53 -> mitm (type nat)"
nft delete table ip mangle 2>/dev/null || true
nft add table ip mangle
nft add chain ip mangle prerouting '{ type nat hook prerouting priority -150; }'
nft add rule ip mangle prerouting iifname "$IFACE" tcp dport 80  redirect to :"$MITM_PORT"
nft add rule ip mangle prerouting iifname "$IFACE" tcp dport 443 redirect to :"$MITM_PORT"
nft add rule ip mangle prerouting iifname "$IFACE" udp dport 53  redirect to :53
nft add rule ip mangle prerouting iifname "$IFACE" tcp dport 53  redirect to :53
nft list table ip mangle

echo "[*] 6/6 nft filter: forward drop"
nft delete table ip filter 2>/dev/null || true
nft add table ip filter
nft add chain ip filter forward '{ type filter hook forward priority 0; policy drop; }'
nft add rule ip filter forward ct state established,related accept
nft list table ip filter

echo
echo "[OK] no internet | DHCP $DHCP_START-$DHCP_END | gw/dns $GW_IP | 80/443->$MITM_PORT | dns->53 | forward drop"
systemctl status dnsmasq --no-pager -l | head -10
