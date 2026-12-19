#!/usr/bin/env bash
# READ-ONLY with respect to the system: it never edits an iptables/nftables/UniFi/Docker rule or a container. Run ON KMS as the deploying user (no root).
# It starts ONE throwaway listener of its own (an empty directory served on a random high port) as the only "host service" the manager must not reach,
# and a short-lived CONTROL container on Docker's default bridge to prove the probe can see that listener at all. No DEV, TEST or production service is probed.
#   ./verify.sh isolated    for docker-compose.yml (internal + gateway_mode_ipv4=isolated)
#   ./verify.sh none        for docker-compose.none.yml (no network device)
set -u
MODE=${1:?isolated|none}; cd "$(dirname "$0")"; set -a; . ./.env; set +a
C=aa-c4r1s1-test-manager; N=aa-c4r1s1-test-net; BR=br-c4r1s1
fail=0; ok(){ echo "PASS  $*"; }; bad(){ echo "FAIL  $*"; fail=1; }; inc(){ echo "INCONCLUSIVE  $*"; fail=1; }
PROBE='
import socket,sys
s=socket.socket(); s.settimeout(4)
try: s.connect((sys.argv[1], int(sys.argv[2]))); print("OPEN")
except ConnectionRefusedError: print("REFUSED")
except socket.timeout: print("TIMEOUT")
except OSError: print("UNREACHABLE")'
inside() { docker exec -i $C python -I -c "$1" "${@:2}"; }
probe() { inside "$PROBE" "$1" "$2" 2>/dev/null; }

echo "== 1. identity"
[ "$(docker inspect -f '{{.Config.Image}}' $C)" = "$AA_IMAGE" ] && ok "image reference is the pinned digest" || bad "image reference differs from .env"
[ "$(docker image inspect -f '{{index .RepoDigests 0}}' "$AA_IMAGE")" = "$AA_IMAGE" ] && ok "local image digest equals $AA_IMAGE" || bad "local image digest differs"
[ "$(docker inspect -f '{{.Image}}' $C)" = "$(docker image inspect -f '{{.Id}}' "$AA_IMAGE")" ] && ok "container runs that image" || bad "container image id differs"
docker inspect -f '{{range .Mounts}}{{.Type}}:{{.Name}}->{{.Destination}}{{"\n"}}{{end}}' $C | grep . > /tmp/c4r1s1-mounts.txt
[ "$(cat /tmp/c4r1s1-mounts.txt)" = "volume:aa_c4r1s1_test_data->/data" ] && ok "exactly one mount: its own volume" || { bad "unexpected mounts"; cat /tmp/c4r1s1-mounts.txt; }
[ "$(docker inspect -f '{{.HostConfig.Privileged}}' $C)" = false ] && ok "not privileged" || bad "privileged"
[ -z "$(docker port $C)" ] && ok "no published port" || bad "a port is published: $(docker port $C)"
if ss -lnt 'sport = :8083' | tail -n +2 | grep -q .; then bad "something on this host listens on 8083"; else ok "nothing on this host listens on 8083"; fi
inside "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/api/health',timeout=4).status)" | grep -qx 200 && ok "the manager answers its own health check (docker exec)" || bad "no health answer"

echo "== 2. network properties ($MODE)"
if [ "$MODE" = isolated ]; then
  [ "$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' $C)" = "$N " ] && ok "attached to its own network only" || bad "attached to another network"
  [ "$(docker network inspect $N -f '{{.Internal}}')" = true ] && ok "network is internal" || bad "network is not internal"
  [ "$(docker network inspect $N -f '{{index .Options "com.docker.network.bridge.gateway_mode_ipv4"}}')" = isolated ] && ok "gateway_mode_ipv4 = isolated" || bad "gateway mode is not isolated (this Engine may not support it: see README, use the none fallback)"
  [ "$(docker network inspect $N -f '{{.EnableIPv6}}')" = false ] && ok "no IPv6" || bad "IPv6 enabled"
  if ip link show $BR >/dev/null 2>&1; then
    [ -z "$(ip -4 -o addr show dev $BR)" ] && ok "the host side of the bridge has NO IPv4 address (nothing for the container to use as a gateway)" || bad "the bridge carries an address: $(ip -4 -o addr show dev $BR)"
  else echo "note  bridge device $BR not present on the host"; fi
  inside "print(any(l.split()[1]=='00000000' for l in open('/proc/net/route').read().splitlines()[1:]))" | grep -qx False && ok "the container has no default route" || bad "the container has a default route"
else
  [ "$(docker inspect -f '{{.HostConfig.NetworkMode}}' $C)" = none ] && ok "network mode none" || bad "network mode is not none"
  inside "import os; print(sorted(os.listdir('/sys/class/net')))" | grep -qx "\['lo'\]" && ok "only the loopback device exists" || bad "other network devices exist"
fi

if [ "$MODE" = none ]; then
echo "== 3. reachability (none): there is no network device, so a probe has nothing to travel on"
r=$(probe 192.0.2.1 443); case $r in UNREACHABLE) ok "manager -> 192.0.2.1:443 : $r";; *) bad "manager -> 192.0.2.1:443 : $r";; esac
inside "import socket
try: socket.getaddrinfo('example.org',443); print('RESOLVES')
except OSError: print('NO-NAME-RESOLUTION')" | grep -qx NO-NAME-RESOLUTION && ok "no name resolution" || bad "a name resolves"
else
echo "== 3. reachability: a throwaway host listener, a positive control, then the manager"
TMPD=$(mktemp -d); PORT=$(python3 -I -c "import socket; s=socket.socket(); s.bind(('',0)); print(s.getsockname()[1])")
python3 -I -m http.server "$PORT" --bind 0.0.0.0 --directory "$TMPD" >/dev/null 2>&1 & LP=$!
trap 'kill $LP 2>/dev/null; rmdir "$TMPD" 2>/dev/null' EXIT; sleep 1
echo "note  throwaway listener on 0.0.0.0:$PORT (empty directory) for the duration of this script only"
CTRL=$(docker run --rm --entrypoint python "$AA_IMAGE" -I -c "$PROBE" "$KMS_IP" "$PORT" 2>/dev/null)
[ "$CTRL" = OPEN ] && ok "CONTROL: a container on Docker's default bridge reaches $KMS_IP:$PORT, so the probe can see a host service" || inc "CONTROL got '$CTRL': a blocked result below would prove nothing; stop and report"
for t in "$KMS_IP:$PORT" "172.30.83.1:$PORT" "192.0.2.1:443" "198.51.100.1:443" "203.0.113.1:80"; do
  r=$(probe "${t%:*}" "${t##*:}"); case $r in TIMEOUT|UNREACHABLE) ok "manager -> $t : $r";; *) bad "manager -> $t : $r (must be TIMEOUT or UNREACHABLE)";; esac; done
inside "import socket
try: socket.getaddrinfo('example.org',443); print('RESOLVES')
except OSError: print('NO-NAME-RESOLUTION')" | grep -qx NO-NAME-RESOLUTION && ok "no name resolution to the outside" || bad "an outside name resolves"
echo "note  192.0.2.1, 198.51.100.1 and 203.0.113.1 are documentation addresses (RFC 5737): no real service lives there"
fi
[ "$fail" = 0 ] && echo "RESULT: PASS ($MODE)" || echo "RESULT: FAIL or INCONCLUSIVE ($MODE)"
exit $fail
