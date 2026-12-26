#!/bin/bash
# On the new AA-DNS, before anything is installed. Reads only.   sudo bash preflight-aa-dns.sh ca.pem
set -u
CA=${1:?ca.pem of the manager} V4=${AA_V4:-10.0.1.205} V6=${AA_V6-2a02:a469:614a:1001::205} HOST=${AA_HOST:-10.0.20.100} PORT=${AA_PORT:-8084} bad=0
ok() { printf 'ok    %s\n' "$*"; }; no() { printf 'STOP  %s\n' "$*"; bad=1; }; note() { printf 'note  %s\n' "$*"; }
[ "$(id -u)" = 0 ] || { echo "run it with sudo"; exit 1; }
. /etc/os-release; a=$(uname -m); m=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo); d=$(df -Pm / | awk 'NR==2{print $4}')
case "$ID $VERSION_ID" in "ubuntu 24.04") ok "$PRETTY_NAME, the qualified one";; "ubuntu 22.04"|"ubuntu 26.04"|"debian 12"|"debian 13") note "$PRETTY_NAME: supported, but the live evidence is from Ubuntu 24.04";; *) no "$PRETTY_NAME is not supported for managed Unbound";; esac
[ "$a" = x86_64 ] && ok "$a" || no "$a: managed Unbound needs amd64"
[ "$m" -ge 900 ] && ok "$m MiB memory" || no "$m MiB memory; give it 1 GiB at least"
[ "$d" -ge 2000 ] && ok "$d MiB free on /" || no "$d MiB free on /; 2000 are needed"
systemd-detect-virt -cq && no "this is a container, not a VM"
for x in "$V4" $V6; do
  l=$(ip -o addr show | grep " $x/" || true)
  if [ -z "$l" ]; then no "the address $x is missing"; elif grep -qE 'dynamic|temporary|deprecated|tentative' <<<"$l"; then no "$x is there, but not as a static address: $(grep -oE 'dynamic|temporary|deprecated|tentative' <<<"$l" | xargs)"; else ok "$x, static"; fi
done
o=$(ip -o addr show scope global | awk '{print $4}' | grep -vE "^($V4|${V6:-x})/" | xargs); [ -z "$o" ] || note "other addresses: $o. AdGuard Home would answer there too"
for u in AdGuardHome unbound bind9 named dnsmasq adguard-admin-agent docker; do systemctl cat $u.service >/dev/null 2>&1 && no "the service $u exists already: this is not a clean host"; done
[ ! -e /opt/AdGuardHome ] && [ ! -e /etc/adguard-admin-agent ] && [ ! -e /var/lib/adguard-admin-agent ] && ok "nothing of AdGuard is here" || no "files of AdGuard Home or an agent are here already"
s=$(ss -H -lntu '( sport = :53 or sport = :853 or sport = :3000 or sport = :5335 or sport = :8443 )' | awk '{print $1" "$5}' | sort -u | xargs)
if [ -z "$s" ]; then ok "ports 53, 853, 3000, 5335 and 8443 are free"; else no "in use: $s"; case "$s" in *127.0.0.5[34]*) note "that is Ubuntu's own resolver; step C2 of the runbook takes it off port 53";; esac; fi
[ -s /etc/resolv.conf ] && ! grep -q '^nameserver 127\.0\.0\.5[34]' /etc/resolv.conf && getent hosts github.com >/dev/null || [ -n "${AA_NO_INTERNET:-}" ] && ok "this host can look up names" || no "this host cannot look up names; see /etc/resolv.conf"
[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = yes ] && ok "the clock is synchronised (DNSSEC needs it)" || no "the clock is not synchronised"
command -v curl >/dev/null && ok curl || no "curl is missing: sudo apt install curl"
if [ -r "$CA" ]; then curl -fsS -m 10 --cacert "$CA" "https://$HOST:$PORT/api/health" >/dev/null 2>&1 && ok "the manager $HOST:$PORT answers, certificate verified" || no "the manager $HOST:$PORT cannot be reached from here, or its certificate does not fit"; else no "cannot read $CA"; fi
if [ -z "${AA_NO_INTERNET:-}" ]; then
  curl -fsSI -m 15 https://github.com >/dev/null 2>&1 && ok "github.com answers" || no "github.com does not answer (AdGuard Home comes from there)"
  # Unbound asks the root servers itself. A router that catches DNS and answers in their place breaks that.
  python3 - <<'P' && ok "a root server answers over UDP and TCP, with its own authority" || no "the root servers cannot be asked directly from here: outgoing port 53 is blocked or redirected"
import socket, struct, sys
q = struct.pack(">HHHHHH", 9, 0, 1, 0, 0, 0) + b"\0" + struct.pack(">HH", 6, 1)
try:
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(5); u.sendto(q, ("198.41.0.4", 53)); r = u.recv(4096)
    t = socket.create_connection(("199.9.14.201", 53), 5); t.sendall(struct.pack(">H", len(q)) + q); n = t.recv(2); s = t.recv(4096)
    sys.exit(not (r[2] & 4 and not r[3] & 128 and s[2] & 4 and not s[3] & 128))      # authoritative, and no recursion offered
except OSError:
    sys.exit(1)
P
fi
[ $bad = 0 ] && echo READY || { echo "NOT READY: nothing was changed; stop here"; exit 1; }
