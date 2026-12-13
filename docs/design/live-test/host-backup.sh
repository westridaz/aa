#!/usr/bin/env bash
# Back up everything the Phase 4B test can touch on a TEST host. Run as root.
#   PROFILE=lb  ./host-backup.sh <dest-dir>     TEST-LB   (agent, keepalived, IPVS boot files)
#   PROFILE=dns ./host-backup.sh <dest-dir>     TEST-DNS  (agent + AdGuard Home install, certificates,
#                                               certificate receiver, Unbound, units, restricted SSH authorization)
#   AA_EXTRA="/some/path /other" adds paths.   AA_AGH_DATA=0 leaves /opt/AdGuardHome/data (query log, stats) out.
#
# The archive contains private keys and credentials (agent.key, privkey.pem, AdGuardHome.yaml with the password
# hash, and the agent's persisted specs, which hold the AdGuard admin password in clear text). So:
#   - it is created with umask 077 in a 0700 directory and is ENCRYPTED (gpg AES-256, symmetric) before the script
#     ends; the plaintext archive is shredded. Set AA_BACKUP_PASSFILE=<mode 0600 file> for a non-interactive
#     passphrase, otherwise gpg asks (twice). Without gpg the script refuses unless AA_ALLOW_PLAINTEXT=1.
#   - the passphrase goes in your password manager, never next to the archive and never on either TEST host.
#   - only the .sha256 and the *.hashes.txt (SHA-256 of key files, no contents) and *.manifest.txt are readable.
set -eu
PROFILE=${PROFILE:-lb}; DEST=${1:?destination directory}
H=$(hostname -s); TS=$(date +%Y%m%dT%H%M%S); umask 077
mkdir -p "$DEST"; chmod 700 "$DEST"
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
OUT="$DEST/$H-$PROFILE-$TS-pre-test"

CAND=(/usr/local/bin/adguard-admin-agent /etc/adguard-admin-agent /var/lib/adguard-admin-agent
  /etc/systemd/system/adguard-admin-agent.service /etc/systemd/system/adguard-admin-agent.service.d
  /etc/sysctl.d/90-adguard-admin-ipvs.conf /opt/aa-test)
case "$PROFILE" in
lb)  CAND+=(/etc/keepalived /etc/modules-load.d/adguard-admin-ipvs.conf /etc/sysctl.d/91-adguard-admin-ipvs-director.conf
            /etc/systemd/system/keepalived.service.d) ;;
dns) AGH=/opt/AdGuardHome
     if [ "${AA_AGH_DATA:-1}" = 0 ]; then CAND+=("$AGH/AdGuardHome" "$AGH/AdGuardHome.yaml"); else CAND+=("$AGH"); fi
     CAND+=(/etc/adguardhome /usr/local/sbin/adguard-cert-deploy /etc/unbound /etc/default/unbound
            /etc/systemd/system/AdGuardHome.service /etc/systemd/system/AdGuardHome.service.d
            /etc/systemd/system/unbound.service.d /etc/modules-load.d/adguard-admin-ipvs.conf)
     # restricted SSH authorization for the certificate receiver, wherever it lives (public keys + forced command only)
     while IFS= read -r f; do CAND+=("$f"); done < <(grep -rIl 'adguard-cert-deploy' /root/.ssh /home/*/.ssh /etc/ssh /etc/sudoers /etc/sudoers.d /etc/systemd/system /etc/cron.d /var/spool/cron 2>/dev/null | sort -u)
     ;;
*) echo "PROFILE must be lb or dns" >&2; exit 2 ;;
esac
# shellcheck disable=SC2206
CAND+=(${AA_EXTRA:-})

PRESENT=(); : > "$W/absent.txt"
for p in "${CAND[@]}"; do if [ -e "$p" ]; then PRESENT+=("$p"); else echo "$p" >> "$W/absent.txt"; fi; done
printf '%s\n' "${PRESENT[@]}" > "$W/present.txt"
{
  echo "host=$H profile=$PROFILE time=$(date -u +%FT%TZ) arch=$(uname -m) kernel=$(uname -r)"
  echo "agent: $(/usr/local/bin/adguard-admin-agent version 2>&1 || echo none)"
  echo "agent sha256: $(sha256sum /usr/local/bin/adguard-admin-agent 2>/dev/null | cut -d' ' -f1)"
  echo "units: agent=$(systemctl is-active adguard-admin-agent 2>&1) keepalived=$(systemctl is-active keepalived 2>&1) AdGuardHome=$(systemctl is-active AdGuardHome 2>&1) unbound=$(systemctl is-active unbound 2>&1)"
  for u in AdGuardHome unbound keepalived adguard-admin-agent; do echo "$u: $(systemctl show "$u" -p MainPID -p ActiveEnterTimestamp 2>&1 | tr '\n' ' ')"; done
  echo "keepalived: $(keepalived --version 2>&1 | head -1)"; dpkg -l keepalived ipvsadm unbound 2>&1 | tail -4
  echo "--- lsmod"; { lsmod | grep -E '^ip_vs'; } || true
  echo "--- sysctl"; sysctl net.ipv4.vs.backup_only net.ipv4.conf.all.arp_ignore net.ipv4.conf.all.arp_announce 2>&1 || true
  echo "--- addresses (lo carries the VIPs on a backend)"; ip -br addr 2>&1 || true
  echo "--- listeners"; ss -H -lntup 2>&1 | awk '{print $1,$5,$7}' | sort | head -60 || true
  echo "--- ssh/sudo/cron files that mention adguard-cert-deploy (modes only)"; for f in "${PRESENT[@]}"; do case "$f" in */authorized_keys*|/etc/sudoers*|/etc/ssh/*|*/cron*) stat -c '%a %U:%G %n' "$f";; esac; done
} > "$OUT.manifest.txt" 2>&1
# hashes of the files that must NOT change during a re-enrolment (no contents)
for f in "${PRESENT[@]}"; do find "$f" -type f \( -name '*.yaml' -o -name '*.pem' -o -name '*.conf' -o -name 'adguard-cert-deploy' -o -name 'cert-deploy-hostname' -o -name 'authorized_keys*' -o -name 'AdGuardHome' -o -name '*.service' -o -name '*.json' -o -name 'keepalived.conf' \) -not -path '*/data/*' -print0 2>/dev/null; done | sort -z -u | xargs -0 -r sha256sum > "$OUT.hashes.txt" 2>/dev/null || true
ipvsadm-save > "$W/ipvsadm-save.txt" 2>&1 || true; ip addr show > "$W/ip-addr.txt" 2>&1 || true
[ "$PROFILE" = dns ] && { unbound-checkconf > "$W/unbound-checkconf.txt" 2>&1 || true; }
cp "$OUT.manifest.txt" "$W/manifest.txt"

TAR="$OUT.tar.gz"
set +e
tar --numeric-owner -czpf "$TAR" -C "$W" manifest.txt absent.txt present.txt ipvsadm-save.txt ip-addr.txt $( [ "$PROFILE" = dns ] && echo unbound-checkconf.txt ) -C / "${PRESENT[@]#/}"
rc=$?; set -e
[ $rc -le 1 ] || { echo "tar failed ($rc)" >&2; exit 1; }       # 1 = "file changed as we read it" (live AdGuard data): accepted, noted
[ $rc = 1 ] && echo "note: tar reported files changing while read (live data); the config files are stable" >&2
chmod 600 "$TAR"
if command -v gpg >/dev/null 2>&1; then
  G=(gpg --batch --yes --symmetric --cipher-algo AES256 --compress-algo none -o "$TAR.gpg")
  if [ -n "${AA_BACKUP_PASSFILE:-}" ]; then "${G[@]}" --pinentry-mode loopback --passphrase-file "$AA_BACKUP_PASSFILE" "$TAR"
  else gpg --yes --symmetric --cipher-algo AES256 --compress-algo none -o "$TAR.gpg" "$TAR"; fi
  shred -u "$TAR" 2>/dev/null || rm -f "$TAR"; chmod 600 "$TAR.gpg"; FINAL="$TAR.gpg"
elif [ "${AA_ALLOW_PLAINTEXT:-0}" = 1 ]; then FINAL="$TAR"; echo "WARNING: plaintext archive with private keys; move it off this host now and delete it" >&2
else shred -u "$TAR" 2>/dev/null || rm -f "$TAR"; echo "gpg is not installed: refusing to leave an unencrypted archive (AA_ALLOW_PLAINTEXT=1 overrides)" >&2; exit 1; fi
( cd "$DEST" && sha256sum "$(basename "$FINAL")" | tee "$(basename "$FINAL").sha256" )
echo "--- present: $(wc -l < "$W/present.txt") paths; absent: $(wc -l < "$W/absent.txt")"; echo "--- absent (a restore removes these if a test created them):"; cat "$W/absent.txt"
echo "--- files written:"; ls -l "$OUT".*
echo "Copy $(basename "$FINAL"), its .sha256, .manifest.txt and .hashes.txt off this host over an encrypted channel; keep the passphrase elsewhere."
