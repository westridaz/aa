#!/usr/bin/env bash
# R6.3 C2: a REAL local signed-zone DNSSEC harness for a disposable host.
#
# NSD serves two zones on 127.0.0.1:5300: sec.zonetest (validly signed) and bad.zonetest (signed with signatures that expired in 2020).
# Unbound gets stub-zones for both and the trust anchor of each, in a TEST fragment (60-c2-test-zones.conf). Expected: sec.zonetest
# answers with the AD flag; bad.zonetest returns SERVFAIL and answers only with checking disabled. No external network is needed.
set -euo pipefail
d=/tmp/c2zones; rm -rf "$d"; mkdir -p "$d"; cd "$d"
export DEBIAN_FRONTEND=noninteractive
apt-get install -y --no-install-recommends nsd ldnsutils >/dev/null
systemctl stop nsd 2>/dev/null || true
mk() {  # name, extra ldns-signzone args
  local z=$1; shift
  cat > $z.zone <<EOF
\$ORIGIN $z.
\$TTL 300
@ IN SOA ns.$z. hostmaster.$z. 1 3600 600 86400 300
@ IN NS ns.$z.
ns IN A 127.0.0.1
@ IN A 192.0.2.1
EOF
  ksk=$(ldns-keygen -a ECDSAP256SHA256 -k $z); zsk=$(ldns-keygen -a ECDSAP256SHA256 $z)
  ldns-signzone "$@" $z.zone $ksk $zsk
  ldns-key2ds -n -2 $z.zone.signed | head -1 > $z.ds
}
mk sec.zonetest
mk bad.zonetest -e 20200102000000 -i 20190102000000
cat > /etc/nsd/nsd.conf <<EOF
server:
  ip-address: 127.0.0.1@5300
  port: 5300
  username: ""
  zonesdir: "$d"
  pidfile: "$d/nsd.pid"
zone:
  name: sec.zonetest
  zonefile: sec.zonetest.zone.signed
zone:
  name: bad.zonetest
  zonefile: bad.zonetest.zone.signed
EOF
nsd-checkconf /etc/nsd/nsd.conf
nsd -c /etc/nsd/nsd.conf -d >"$d/nsd.log" 2>&1 &
echo $! > "$d/nsd.pid.sh"
sleep 1
{
  echo "server:"
  echo "    do-not-query-localhost: no"
  echo "    trust-anchor: \"$(cat sec.zonetest.ds)\""
  echo "    trust-anchor: \"$(cat bad.zonetest.ds)\""
  for z in sec bad; do printf 'stub-zone:\n    name: "%s.zonetest"\n    stub-addr: 127.0.0.1@5300\n' $z; done
} > /etc/unbound/unbound.conf.d/60-c2-test-zones.conf
unbound-checkconf
systemctl restart unbound
sleep 2
echo "signed-zone harness ready"
