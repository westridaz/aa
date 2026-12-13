#!/usr/bin/env bash
# Back up everything the Phase 4B test can change on a TEST host. Read-only on the host
# (it only writes the archive). Run as root on TEST-LB and on TEST-DNS.
#   ./host-backup.sh <dest-dir> [extra path ...]
# Extra paths: on TEST-DNS add the AdGuard Home config directory (find it with
#   docker inspect <adguard> --format '{{json .Mounts}}'   or   ls /opt/AdGuardHome/conf).
# The archive holds the agent's private key, so it is mode 0600; keep it off the shared share.
set -eu
DEST=${1:?destination directory}; shift || true
H=$(hostname -s); TS=$(date +%Y%m%dT%H%M%S); W=$(mktemp -d)
mkdir -p "$DEST"; umask 077
# Paths that may exist; absent ones are recorded so a restore removes what a test added.
CAND=(/usr/local/bin/adguard-admin-agent /etc/adguard-admin-agent /var/lib/adguard-admin-agent
  /etc/systemd/system/adguard-admin-agent.service /etc/systemd/system/adguard-admin-agent.service.d
  /etc/keepalived /etc/modules-load.d/adguard-admin-ipvs.conf /etc/sysctl.d/91-adguard-admin-ipvs-director.conf
  /etc/systemd/system/keepalived.service.d /etc/systemd/system/aa-test-vip.service /opt/aa-test "$@")
PRESENT=(); : > "$W/absent.txt"
for p in "${CAND[@]}"; do if [ -e "$p" ]; then PRESENT+=("$p"); else echo "$p" >> "$W/absent.txt"; fi; done
{
  echo "host=$H time=$(date -u +%FT%TZ) arch=$(uname -m) kernel=$(uname -r)"
  echo "agent: $(/usr/local/bin/adguard-admin-agent version 2>&1 || echo none)"
  echo "agent unit: $(systemctl is-enabled adguard-admin-agent 2>&1) / $(systemctl is-active adguard-admin-agent 2>&1)"
  echo "keepalived: $(keepalived --version 2>&1 | head -1) / $(systemctl is-active keepalived 2>&1)"
  echo "sha256 agent binary: $(sha256sum /usr/local/bin/adguard-admin-agent 2>&1 | cut -d' ' -f1)"
  dpkg -l keepalived ipvsadm 2>&1 | tail -3
  echo "--- lsmod ip_vs"; { lsmod | grep "^ip_vs"; } || true
  echo "--- sysctl"; sysctl net.ipv4.vs.backup_only net.ipv4.conf.all.arp_ignore net.ipv4.conf.all.arp_announce 2>&1 || true
  echo "--- addresses"; ip -br addr || true; ip -6 route show default || true
} > "$W/manifest.txt"
ipvsadm-save > "$W/ipvsadm-save.txt" 2>&1 || true
ip addr show > "$W/ip-addr.txt" 2>&1 || true
OUT="$DEST/$H-$TS-pre-test.tar.gz"
tar -C / --numeric-owner -czpf "$OUT" -C "$W" manifest.txt absent.txt ipvsadm-save.txt ip-addr.txt -C / "${PRESENT[@]#/}"
chmod 600 "$OUT"; ( cd "$DEST" && sha256sum "$(basename "$OUT")" | tee "$(basename "$OUT").sha256" )
echo "--- archive listing (first 40):"; tar -tzf "$OUT" | head -40
echo "--- not present on this host (a restore removes these if a test created them):"; cat "$W/absent.txt"
rm -rf "$W"
