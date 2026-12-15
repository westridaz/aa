#!/usr/bin/env bash
# R6.2: run the SHIPPED agent binary's `verify-services` (what keepalived's chk_services runs) as its own
# process, against a fake ipvsadm and a persisted authorization store, and check it decides the way the
# release requires. Usage: standalone_gate.sh <path to adguard-admin-agent-linux-amd64>
# It proves the shipped executable's decision logic, not the behaviour of a live director.
set -uo pipefail
BIN=${1:?path to the agent binary}
chmod +x "$BIN"
W=$(mktemp -d); mkdir -p "$W/bin" "$W/state"
fail=0
ok()  { echo "ok    $*"; }
bad() { echo "FAIL  $*"; fail=1; }

conf_dot() { cat <<'C'
# adguard-admin-requires: ipvs.services.v1 ipvs.dot-probe.v1
virtual_server 10.0.1.165 853 {
  lvs_sched rr
  lvs_method DR
  protocol TCP
  real_server 10.0.1.175 853 {
    weight 1
  }
}
virtual_server 2a02:a469:614a:1001::165 853 {
  lvs_sched rr
  lvs_method DR
  protocol TCP
  real_server 2a02:a469:614a:1001::175 853 {
    weight 1
  }
}
C
}
conf_plain() { cat <<'C'
# adguard-admin-requires: ipvs.services.v1
virtual_server 10.0.1.165 53 {
  lvs_sched rr
  lvs_method DR
  protocol UDP
  real_server 10.0.1.175 53 {
    weight 1
  }
}
C
}
table() { cat <<'T'
IP Virtual Server version 1.2.1 (size=4096)
Prot LocalAddress:Port Scheduler Flags
  -> RemoteAddress:Port           Forward Weight ActiveConn InActConn
TCP  10.0.1.165:853 rr
  -> 10.0.1.175:853               Route   1      0          0
TCP  [2a02:a469:614a:1001::165]:853 rr
  -> [2a02:a469:614a:1001::175]:853 Route   1      0          0
UDP  10.0.1.165:53 rr
  -> 10.0.1.175:53                Route   1      0          0
T
}
printf '#!/bin/sh\ncat <<'"'"'EOF'"'"'\n%s\nEOF\n' "$(table)" > "$W/bin/ipvsadm"; chmod +x "$W/bin/ipvsadm"

run() { # <conf-function> -> exit code, output in $W/out
  "$1" > "$W/k.conf"
  PATH="$W/bin:/usr/bin:/bin" "$BIN" verify-services --conf "$W/k.conf" --state-dir "$W/state" > "$W/out" 2>&1
}
grant() { # <kind> <expiry-offset>
  printf '[{"kind":"%s","scope":"test","id":"ci-%s","expires":"%s"}]' "$1" "$1" "$(date -u -d "$2" +%Y-%m-%dT%H:%M:%SZ)" > "$W/state/activation.json"
  chmod 600 "$W/state/activation.json"
}

rm -f "$W/state/activation.json"
run conf_dot && bad "no authorization store: must fail closed" || { grep -q "ipvs.dot-probe.v1" "$W/out" && ok "missing store fails closed and names the capability" || bad "reason: $(cat "$W/out")"; }

grant dot "+1 hour"
run conf_dot && ok "a persisted, unexpired DoT authorization passes in a fresh process" || bad "authorized DoT failed: $(cat "$W/out")"

grant doh "+1 hour"
run conf_dot && bad "a DoH grant must not open DoT" || ok "protocols are authorized independently"

grant dot "-1 minute"
run conf_dot && bad "an expired authorization must fail" || ok "expired authorization fails closed"

printf '[]' > "$W/state/activation.json"; chmod 600 "$W/state/activation.json"
run conf_dot && bad "a revoked (empty) store must fail" || ok "revoked authorization fails closed"

printf '{not json' > "$W/state/activation.json"; chmod 600 "$W/state/activation.json"
run conf_dot && bad "a corrupt store must fail" || { grep -q "cannot be trusted" "$W/out" && ok "corrupt store fails closed and says why" || bad "reason: $(cat "$W/out")"; }
run conf_plain && ok "plain DNS is never affected by the authorization store" || bad "plain DNS failed on a corrupt store: $(cat "$W/out")"

grant dot "+1 hour"; chmod 666 "$W/state/activation.json"
run conf_dot && bad "a world-writable store must be refused" || ok "a store others can write is refused"
chmod 600 "$W/state/activation.json"

printf '#!/bin/sh\nsleep 30\n' > "$W/bin/ipvsadm"
start=$(date +%s); run conf_dot && bad "a hung ipvsadm must fail" || { took=$(( $(date +%s) - start )); [ "$took" -le 8 ] && ok "a hung ipvsadm fails within keepalived's script timeout (${took}s)" || bad "took ${took}s"; }

rm -rf "$W"
[ "$fail" = 0 ] && echo "standalone gate: all checks passed" || { echo "standalone gate: FAILED"; exit 1; }
