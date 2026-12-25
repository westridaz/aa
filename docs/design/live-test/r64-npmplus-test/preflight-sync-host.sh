#!/bin/bash
# Reads only. Prints no key and no FourNine setting. Usage: sudo preflight-sync-host.sh FULLCHAIN PRIVKEY MANAGER_IP PORT
set -u
C=${1:?full chain file} K=${2:?private key file} IP=${3:?manager IP} PORT=${4:?port}; bad=0
ok() { printf 'ok    %s\n' "$*"; }; no() { printf 'STOP  %s\n' "$*"; bad=1; }; note() { printf 'note  %s\n' "$*"; }
v=$(systemctl --version 2>/dev/null | awk 'NR==1{print int($2)}'); [ "${v:-0}" -ge 249 ] && ok "systemd $v" || no "systemd ${v:-not found}; 249 or newer is needed"
note "$(. /etc/os-release; echo "$PRETTY_NAME"), $(uname -m), virtualisation: $(systemd-detect-virt 2>/dev/null || true)"
[ -x /usr/lib/systemd/systemd-socket-proxyd ] || [ -x /lib/systemd/systemd-socket-proxyd ] && ok "systemd-socket-proxyd is there" || no "systemd-socket-proxyd is missing"
systemd-detect-virt -cq && note "this is a container: the importer may refuse to run (not_confined)"
[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = yes ] && ok "the clock is synchronised" || note "the clock is not reported as synchronised"
for f in "$C" "$K"; do
  case $f in /*) ;; *) no "not an absolute path: $f";; esac
  if [ -r "$f" ]; then ok "$f -> $(readlink -f "$f"), $(stat -Lc '%A %U:%G' "$f")"; else no "cannot read $f"; fi
done
if [ $bad = 0 ]; then
  a=$(openssl x509 -in "$C" -noout -pubkey 2>/dev/null | sha256sum); b=$(openssl pkey -in "$K" -pubout 2>/dev/null </dev/null | sha256sum)
  [ "$a" = "$b" ] && ok "the key belongs to the certificate" || no "the key does not belong to the certificate"
  echo "      names:   $(openssl x509 -in "$C" -noout -ext subjectAltName | tail -n +2 | xargs)"
  echo "      issuer:  $(openssl x509 -in "$C" -noout -issuer | cut -d= -f2-)"
  echo "      valid:   $(openssl x509 -in "$C" -noout -startdate -enddate | cut -d= -f2 | paste -sd'|' | sed 's/|/  to  /')"
  echo "      sha256:  $(openssl x509 -in "$C" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr A-F a-f)"
  openssl verify -untrusted "$C" "$C" >/dev/null 2>&1 && ok "the chain reaches a public CA this host knows" || no "the chain does not verify with this host's CAs"
fi
timeout 5 bash -c "exec 3<>/dev/tcp/$IP/$PORT" 2>/dev/null && ok "$IP port $PORT answers" || no "$IP port $PORT cannot be reached from here"
[ -e /etc/adguard-admin-cert-importer ] && note "an importer is or was installed here already"
[ $bad = 0 ] && echo "READY" || { echo "NOT READY: nothing was changed; stop here"; exit 1; }
