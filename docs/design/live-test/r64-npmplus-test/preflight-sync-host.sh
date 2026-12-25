#!/bin/bash
# For 10.0.10.115. Reads only; prints no key and no FourNine setting.   sudo bash preflight-sync-host.sh
set -u
D=${TEST_LIVE_DIR:-/opt/npmplus/tls/certbot/live/npm-1}; C=$D/fullchain.pem K=$D/privkey.pem IP=${TEST_IP:-10.0.10.30} PORT=${TEST_PORT:-8084} bad=0
WANT="DNS:*.fournine.cloud DNS:fournine.cloud"
ok() { printf 'ok    %s\n' "$*"; }; no() { printf 'STOP  %s\n' "$*"; bad=1; }; note() { printf 'note  %s\n' "$*"; }
[ "$(id -u)" = 0 ] || { echo "run it with sudo"; exit 1; }
v=$(systemctl --version 2>/dev/null | awk 'NR==1{print int($2)}'); [ "${v:-0}" -ge 249 ] && ok "systemd $v" || no "systemd ${v:-not found}; 249 or newer is needed"
note "$(. /etc/os-release; echo "$PRETTY_NAME"), $(uname -m)"
if [ -x /usr/lib/systemd/systemd-socket-proxyd ]; then ok "systemd-socket-proxyd is there"; else no "/usr/lib/systemd/systemd-socket-proxyd is missing"; fi
systemd-detect-virt -cq && note "this is a container: the importer may refuse to run (not_confined)"
[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = yes ] && ok "the clock is synchronised" || note "the clock is not reported as synchronised"
for f in "$C" "$K"; do
  if [ -r "$f" ]; then ok "$f"; echo "      link to $(readlink "$f" || echo 'nothing: it is a file'), now $(readlink -f "$f"), $(stat -Lc '%A %U:%G' "$f")"; else no "cannot read $f (a link that only works inside the NPMplus container?)"; fi
done
if [ $bad = 0 ]; then
  a=$(openssl x509 -in "$C" -noout -pubkey 2>/dev/null | sha256sum); b=$(openssl pkey -in "$K" -pubout 2>/dev/null </dev/null | sha256sum)
  [ "$a" = "$b" ] && ok "the key belongs to the certificate" || no "the key does not belong to the certificate"
  n=$(openssl x509 -in "$C" -noout -ext subjectAltName | grep -o 'DNS:[^, ]*' | sort | xargs)
  [ "$n" = "$(tr ' ' '\n' <<<"$WANT" | sort | xargs)" ] && ok "names: $n" || no "names: $n; expected: $WANT"
  echo "      issuer  $(openssl x509 -in "$C" -noout -issuer | cut -d= -f2-)"
  echo "      from    $(openssl x509 -in "$C" -noout -startdate | cut -d= -f2)"
  echo "      until   $(openssl x509 -in "$C" -noout -enddate | cut -d= -f2)"
  echo "      sha256  $(openssl x509 -in "$C" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr A-F a-f)"
  openssl verify -untrusted "$C" "$C" >/dev/null 2>&1 && ok "the chain reaches a public CA this host knows" || no "the chain does not verify with this host's CAs"
fi
ip -4 -o addr show 2>/dev/null | grep -q "10\.0\.10\.115/" && ok "this is 10.0.10.115" || no "this host does not have the address 10.0.10.115"
s=$(ip -4 route get "$IP" 2>/dev/null | grep -o 'src [0-9.]*' | cut -d' ' -f2); [ "$s" = 10.0.10.115 ] && ok "it reaches the manager from 10.0.10.115" || no "it reaches the manager from ${s:-nowhere}; the source allows 10.0.10.115 only"
timeout 5 bash -c "exec 3<>/dev/tcp/$IP/$PORT" 2>/dev/null && ok "$IP port $PORT answers" || no "$IP port $PORT cannot be reached from here"
[ -e /etc/adguard-admin-cert-importer ] && note "an importer is or was installed here already"
[ $bad = 0 ] && echo READY || { echo "NOT READY: nothing was changed; stop here"; exit 1; }
