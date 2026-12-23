#!/usr/bin/env bash
# Post-boot IPv6 interface lock (runs after network-online.target so cloud-init/Netplan IPv4 boots cleanly).
# Installed to /usr/local/libexec/cc-ipv6-lock (root:root 0755).
set -euo pipefail

sysctl -w \
  net.ipv6.conf.all.disable_ipv6=1 \
  net.ipv6.conf.default.disable_ipv6=1 \
  net.ipv6.conf.lo.disable_ipv6=1 >/dev/null 2>&1 || true

while IFS= read -r raw_iface; do
  iface="${raw_iface%%@*}"
  [[ -n "$iface" && "$iface" != "lo" ]] || continue
  # sysctl treats '.' as path separator; VLAN names like eth0.100 require '/'
  sysctl_iface="${iface//./\/}"
  sysctl -w "net.ipv6.conf.${sysctl_iface}.disable_ipv6=1" >/dev/null 2>&1 || true
  ip -6 addr flush dev "$iface" scope global 2>/dev/null || true
done < <(ip -o link show 2>/dev/null | awk -F': ' '{print $2}')

ip -6 route flush default 2>/dev/null || true
