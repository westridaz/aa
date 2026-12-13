#!/usr/bin/env bash
# TEST-DNS when it is NOT enrolled with an agent: hold the VIPs on lo the way the
# agent's ipvs_backend role would (docs/load-balancing.md). Run as root on TEST-DNS.
#   dns-vip-lo.sh up | down | status | persist | unpersist
# up      adds VIP4/32 and VIP6/128 on lo, sets arp_ignore=1 and arp_announce=2 (saving old values)
# down    removes both and restores the saved sysctl values
# persist installs /etc/systemd/system/aa-test-vip.service (needed for the reboot test)
set -eu
. "$(dirname "$0")/env.sh" 2>/dev/null || true
: "${VIP4:?}" "${VIP6:?}"
SAVE=/var/lib/aa-test/sysctl.prev
IFDEF=$(ip -4 route show default | awk '{for(i=1;i<=NF;i++) if($1=="default" && $i=="dev"){print $(i+1); exit}}')
KEYS="net.ipv4.conf.all.arp_ignore net.ipv4.conf.all.arp_announce net.ipv4.conf.${IFDEF}.arp_ignore net.ipv4.conf.${IFDEF}.arp_announce"
case "${1:-status}" in
up)
  mkdir -p "$(dirname "$SAVE")"
  [ -f "$SAVE" ] || for k in $KEYS; do echo "$k=$(sysctl -n "$k")"; done > "$SAVE"
  sysctl -qw net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2 \
    "net.ipv4.conf.${IFDEF}.arp_ignore=1" "net.ipv4.conf.${IFDEF}.arp_announce=2"
  ip addr show dev lo | grep -q " $VIP4/32 " || ip addr add "$VIP4/32" dev lo
  ip -6 addr show dev lo | grep -q "$VIP6/128" || ip -6 addr add "$VIP6/128" dev lo nodad
  echo "VIPs on lo"; ;;
down)
  ip addr del "$VIP4/32" dev lo 2>/dev/null || true; ip -6 addr del "$VIP6/128" dev lo 2>/dev/null || true
  [ -f "$SAVE" ] && while IFS== read -r k v; do sysctl -qw "$k=$v"; done < "$SAVE" && rm -f "$SAVE"
  echo "VIPs removed, sysctls restored"; ;;
status) ip -br addr show dev lo; sysctl $KEYS; ;;
persist)
  install -d /opt/aa-test; install -m 0755 "$0" /opt/aa-test/dns-vip-lo.sh; cp "$(dirname "$0")/env.sh" /opt/aa-test/env.sh
  cat > /etc/systemd/system/aa-test-vip.service <<'U'
[Unit]
Description=aa-test: hold the test VIPs on lo (TEST-DNS backend)
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/opt/aa-test/dns-vip-lo.sh up
ExecStop=/opt/aa-test/dns-vip-lo.sh down
[Install]
WantedBy=multi-user.target
U
  systemctl daemon-reload; systemctl enable aa-test-vip.service; echo persisted; ;;
unpersist) systemctl disable --now aa-test-vip.service 2>/dev/null || true; rm -f /etc/systemd/system/aa-test-vip.service; systemctl daemon-reload; echo removed; ;;
*) sed -n '2,8p' "$0"; exit 2; ;;
esac
