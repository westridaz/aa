#!/usr/bin/env bash
# Return selected parts of a TEST host to a host-backup.sh state. Dry run unless --apply. Run as root.
#   ./host-restore.sh <archive.tar.gz.gpg|.tar.gz> [--paths "p1 p2 ..."] [--apply]
# DEFAULT PATHS are the agent-related ones only (agent binary, identity, persisted state, unit, keepalived and
# its drop-ins, IPVS boot files, /opt/aa-test). AdGuard Home, Unbound, certificates, the certificate receiver and the
# SSH/sudo files are NEVER restored unless you name them in --paths: overwriting a working DNS server by accident is
# worse than leaving a test change in place. Restoring /opt/AdGuardHome or /etc/unbound means stopping those services.
# What it does not do: restart or reload keepalived, AdGuard Home or Unbound. It tells you what to do next.
set -eu
AR=${1:?archive}; shift || true; PATHS=""; APPLY=""
while [ $# -gt 0 ]; do case "$1" in --paths) PATHS=$2; shift 2;; --apply) APPLY=1; shift;; *) echo "unknown $1" >&2; exit 2;; esac; done
[ -f "$AR" ] || { echo "no such archive" >&2; exit 1; }
[ -f "$AR.sha256" ] && ( cd "$(dirname "$AR")" && sha256sum -c "$(basename "$AR").sha256" )
umask 077; W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
case "$AR" in *.gpg) if [ -n "${AA_BACKUP_PASSFILE:-}" ]; then gpg --batch --pinentry-mode loopback --passphrase-file "$AA_BACKUP_PASSFILE" --decrypt -o "$W/a.tar.gz" "$AR"; else gpg --decrypt -o "$W/a.tar.gz" "$AR"; fi ;; *) cp "$AR" "$W/a.tar.gz" ;; esac
tar -xzf "$W/a.tar.gz" -C "$W" manifest.txt absent.txt present.txt
DEFAULTS="/usr/local/bin/adguard-admin-agent /etc/adguard-admin-agent /var/lib/adguard-admin-agent /etc/systemd/system/adguard-admin-agent.service /etc/systemd/system/adguard-admin-agent.service.d /etc/sysctl.d/90-adguard-admin-ipvs.conf /etc/keepalived /etc/modules-load.d/adguard-admin-ipvs.conf /etc/sysctl.d/91-adguard-admin-ipvs-director.conf /etc/systemd/system/keepalived.service.d /opt/aa-test"
SEL=${PATHS:-$DEFAULTS}
echo "=== manifest"; cat "$W/manifest.txt" | head -20
echo "=== selected paths (restored from the archive when it has them; removed when it did not have them):"
TORESTORE=(); TOREMOVE=()
for p in $SEL; do
  if grep -qxF "$p" "$W/present.txt"; then TORESTORE+=("$p"); echo "  restore $p"
  elif grep -qxF "$p" "$W/absent.txt"; then [ -e "$p" ] && { TOREMOVE+=("$p"); echo "  remove  $p  (did not exist at backup time)"; }
  else echo "  skip    $p  (not part of this archive)"; fi
done
[ -n "$APPLY" ] || { echo "dry run. re-run with --apply"; exit 0; }
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
KEEP=/root/aa-test-before-restore-$(date +%Y%m%dT%H%M%S); mkdir -p "$KEEP"; chmod 700 "$KEEP"
systemctl stop adguard-admin-agent 2>/dev/null || true            # a stopped agent cannot be updated or reconfigured
for p in "${TORESTORE[@]}" "${TOREMOVE[@]}"; do [ -e "$p" ] && { mkdir -p "$KEEP$(dirname "$p")"; mv "$p" "$KEEP$(dirname "$p")/"; }; done   # move aside, never delete
[ ${#TORESTORE[@]} -gt 0 ] && tar -xzpf "$W/a.tar.gz" -C / --numeric-owner "${TORESTORE[@]#/}"
systemctl daemon-reload
echo "restored. what was there before is in $KEEP (contains keys: delete it when you are done)."
command -v keepalived >/dev/null && [ -f /etc/keepalived/keepalived.conf ] && { keepalived --use-file=/etc/keepalived/keepalived.conf --config-test && echo "restored keepalived.conf validates"; }
echo "Next (nothing was restarted for you):"
echo "  keepalived: running config already equals the restored file -> nothing; only virtual_server blocks differ -> systemctl reload keepalived;"
echo "              VRRP/global differs -> systemctl restart keepalived   [INTERRUPTS the VIP]"
echo "  agent:      systemctl start adguard-admin-agent   (it talks to whichever manager issued the restored certificate)"
