#!/usr/bin/env bash
# Compare IPVS service counters between two lb-snap.sh snapshots.
#   ./lb-counters-check.sh <before-dir> <after-dir>
# PASS: every virtual service present before is present after and its Conns and
# InPkts did not decrease. A decrease or a missing service means the service
# was deleted and re-created (counters reset), which is a finding.
set -u
B=${1:?before}/ipvsadm-stats.txt; A=${2:?after}/ipvsadm-stats.txt
tab() { awk '$1 ~ /^(TCP|UDP|FWM)$/ {print $1" "$2" "$3" "$4}' "$1" | sort; }
rc=0
while read -r proto addr conns pkts; do
  line=$(tab "$A" | awk -v p="$proto" -v a="$addr" '$1==p && $2==a')
  if [ -z "$line" ]; then echo "FAIL  $proto $addr: service missing after"; rc=1; continue; fi
  set -- $line; ac=$3; ap=$4
  if [ "$ac" -lt "$conns" ] || [ "$ap" -lt "$pkts" ]; then
    echo "FAIL  $proto $addr: Conns $conns -> $ac, InPkts $pkts -> $ap (decreased: counters were reset)"; rc=1
  else echo "ok    $proto $addr: Conns $conns -> $ac, InPkts $pkts -> $ap"; fi
done < <(tab "$B")
[ "$rc" = 0 ] && echo "RESULT: counters preserved" || echo "RESULT: counters NOT preserved"
exit $rc
