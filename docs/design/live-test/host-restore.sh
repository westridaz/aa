#!/usr/bin/env bash
# Return a TEST host to the state captured by host-backup.sh. Dry run unless --apply.
#   ./host-restore.sh <archive.tar.gz> [--apply]
# It does NOT restart keepalived or reload it for you: it tells you whether the
# restored keepalived.conf differs from what is running, because that decides
# whether the next step interrupts DNS. VIPs stay up if you only reload.
set -eu
AR=${1:?archive}; APPLY=${2:-}
[ -f "$AR" ] || { echo "no such archive" >&2; exit 1; }
[ -f "$AR.sha256" ] && ( cd "$(dirname "$AR")" && sha256sum -c "$(basename "$AR").sha256" )
W=$(mktemp -d); tar -xzf "$AR" -C "$W" manifest.txt absent.txt
echo "=== manifest"; cat "$W/manifest.txt"; echo "=== will remove (absent when backed up, present now):"
while read -r p; do [ -e "$p" ] && echo "  $p"; done < "$W/absent.txt" || true
[ "$APPLY" = "--apply" ] || { echo "dry run. re-run with --apply"; exit 0; }
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
TS=$(date +%Y%m%dT%H%M%S); KEEP=/root/aa-test-before-restore-$TS; mkdir -p "$KEEP"
systemctl stop adguard-admin-agent 2>/dev/null || true       # a stopped agent cannot be updated or reconfigured
for p in /usr/local/bin/adguard-admin-agent /etc/adguard-admin-agent /var/lib/adguard-admin-agent \
         /etc/systemd/system/adguard-admin-agent.service.d /etc/keepalived/keepalived.conf /opt/aa-test \
         /etc/systemd/system/keepalived.service.d; do
  [ -e "$p" ] && { mkdir -p "$KEEP$(dirname "$p")"; cp -a "$p" "$KEEP$(dirname "$p")/"; }   # keep what the test left
done
while read -r p; do [ -e "$p" ] && rm -rf "$p"; done < "$W/absent.txt" || true
tar -xzpf "$AR" -C / --numeric-owner --exclude=manifest.txt --exclude=absent.txt --exclude=ipvsadm-save.txt --exclude=ip-addr.txt
systemctl daemon-reload
echo "restored. test leftovers saved in $KEEP"
echo "=== keepalived: running config vs restored file"
if command -v keepalived >/dev/null; then keepalived --use-file=/etc/keepalived/keepalived.conf --config-test && echo "restored file validates"; fi
echo "Next: if the running keepalived already matches the restored file, do nothing."
echo "      if not:  systemctl reload keepalived   (service-only difference)  or  systemctl restart keepalived (INTERRUPTS the VIP)."
echo "Then:        systemctl start adguard-admin-agent   (it will talk to the manager that owns the restored certificate)"
rm -rf "$W"
