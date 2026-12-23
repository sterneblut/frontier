#!/usr/bin/env bash
# Post-boot IPv6 & ISP-DNS lock (runs after network-online.target & systemd-resolved.service).
# Installed to /usr/local/libexec/cc-ipv6-lock (root:root 0755).
# Persists systemd-networkd drop-ins and dhclient hooks so DHCPv4 renewals / resolved restarts
# never re-inject provider ISP DNS or search domains (e.g. cloud provider resolvers / openstacklocal).
set -euo pipefail

sysctl -w \
  net.ipv6.conf.all.disable_ipv6=1 \
  net.ipv6.conf.default.disable_ipv6=1 \
  net.ipv6.conf.lo.disable_ipv6=1 \
  net.ipv6.conf.all.accept_ra=0 \
  net.ipv6.conf.default.accept_ra=0 >/dev/null 2>&1 || true

# 1. Persist systemd-networkd drop-ins for all cloud-init/Netplan .network units so DHCP lease renewals
#    cannot push ISP DNS or search domains back into systemd-resolved.
DROPIN_CONTENT='[Network]
DNS=
Domains=
DNSDefaultRoute=false
IPv6AcceptRA=no
LinkLocalAddressing=ipv4

[DHCPv4]
UseDNS=false
UseDomains=false
UseNTP=false

[DHCP]
UseDNS=false
UseDomains=false
UseNTP=false

[DHCPv6]
UseDNS=false
UseDomains=false

[IPv6AcceptRA]
UseDNS=false
'
NETWORKD_RUN_DIR="${CC_IPV6_LOCK_NETWORKD_RUN:-/run/systemd/network}"
NETWORKD_ETC_DIR="${CC_IPV6_LOCK_NETWORKD_ETC:-/etc/systemd/network}"
NETWORKD_CHANGED=0
if [[ "$(id -u)" == "0" || -n "${CC_IPV6_LOCK_NETWORKD_ETC:-}" ]]; then
  shopt -s nullglob
  for net_unit in "${NETWORKD_RUN_DIR}"/*.network "${NETWORKD_ETC_DIR}"/*.network; do
    unit_base="$(basename "$net_unit")"
    [[ "$unit_base" == "zzzz-dracut-default.network" ]] && continue
    dropin_dir="${NETWORKD_ETC_DIR}/${unit_base}.d"
    dropin_file="${dropin_dir}/99-frontier-no-isp-dns.conf"
    mkdir -p "$dropin_dir"
    if [[ ! -f "$dropin_file" ]] || [[ "$(cat "$dropin_file" 2>/dev/null || true)" != "$DROPIN_CONTENT" ]]; then
      printf '%s' "$DROPIN_CONTENT" > "$dropin_file"
      chmod 644 "$dropin_file"
      NETWORKD_CHANGED=1
    fi
  done
  shopt -u nullglob
fi

if [[ "$(id -u)" == "0" ]]; then
  # 2. Debian 12 dhclient guard: prevent dhclient from overwriting /etc/resolv.conf on lease renewal
  if [[ -d /etc/dhcp/dhclient-enter-hooks.d ]]; then
    cat > /etc/dhcp/dhclient-enter-hooks.d/99-frontier-nodns <<'DHHOOK'
# Managed by Frontier: keep /etc/resolv.conf pinned to systemd-resolved stub
make_resolv_conf() { :; }
DHHOOK
    chmod 755 /etc/dhcp/dhclient-enter-hooks.d/99-frontier-nodns
  fi

  # 3. Ensure /etc/resolv.conf stays pinned to systemd-resolved stub resolver
  if [[ -f /run/systemd/resolve/stub-resolv.conf ]]; then
    if [[ "$(readlink -f /etc/resolv.conf 2>/dev/null || true)" != "/run/systemd/resolve/stub-resolv.conf" ]]; then
      ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
    fi
  fi
fi

if (( NETWORKD_CHANGED == 1 )) && command -v networkctl >/dev/null 2>&1; then
  networkctl reload >/dev/null 2>&1 || true
fi

RESOLVED_ACTIVE=0
if command -v resolvectl >/dev/null 2>&1 && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet systemd-resolved 2>/dev/null; then
  RESOLVED_ACTIVE=1
fi

while IFS= read -r raw_iface; do
  iface="${raw_iface%%@*}"
  [[ -n "$iface" && "$iface" != "lo" ]] || continue
  # sysctl treats '.' as path separator; VLAN names like eth0.100 require '/'
  sysctl_iface="${iface//./\/}"
  sysctl -w "net.ipv6.conf.${sysctl_iface}.disable_ipv6=1" >/dev/null 2>&1 || true
  sysctl -w "net.ipv6.conf.${sysctl_iface}.accept_ra=0" >/dev/null 2>&1 || true
  ip -6 addr flush dev "$iface" scope global 2>/dev/null || true
  if (( RESOLVED_ACTIVE == 1 )); then
    # Clear any runtime per-link ISP DNS & search domains so 100% of queries use Global DoT (99-frontier.conf)
    resolvectl dns "$iface" "" >/dev/null 2>&1 || true
    resolvectl domain "$iface" "" >/dev/null 2>&1 || true
    resolvectl default-route "$iface" no >/dev/null 2>&1 || true
  fi
done < <(ip -o link show 2>/dev/null | awk -F': ' '{print $2}')

ip -6 route flush default 2>/dev/null || true
if (( RESOLVED_ACTIVE == 1 )); then
  resolvectl flush-caches >/dev/null 2>&1 || true
fi
