#!/usr/bin/env bash
# R6.7 consolidated live acceptance: ONE resumable, release-oriented procedure.
#
# STATUS: WRITTEN, NOT EXECUTED against any live environment. Until a check below has run and
# reported PASS against the pinned artifact (env.sh), its release blocker stays open.
#
# Result vocabulary (exact, and never converted into one another):
#   PASS        the check ran and its assertion held, evidence file written
#   FAIL        the check ran and its assertion did not hold
#   ATTESTED    an operator observation the script cannot measure; recorded with who/when. NOT a PASS
#   SKIPPED     deliberately not run this session (listed in the report with the reason)
#   UNVERIFIED  never run, or could not run (a missing input, host, tool or step); the default
#
# Usage:
#   r6-acceptance.sh list                      the checks, their blockers and current results
#   r6-acceptance.sh run  <id>|all             run one check, or every check not yet PASS
#   r6-acceptance.sh skip <id> "<reason>"      record a skip
#   r6-acceptance.sh report                    print the report (exit 0 only when every check is PASS)
#   r6-acceptance.sh reset <id>                forget one result so it runs again
#
# Resumable: results live in $AA_R6_DIR/results.tsv (default ~/.aa-r6), evidence per check in
# $AA_R6_DIR/evidence/<id>/. Re-running "all" runs only checks that are not PASS yet.
# It reads and triggers only the hosts named in the environment below; it never touches the
# production manager, NPMplus or the KMS firewall.
set -u
HERE=$(dirname "$0")
[ -z "${AA_R6_NOENV:-}" ] && . "$HERE/env.sh"
DIR=${AA_R6_DIR:-$HOME/.aa-r6}
RES=$DIR/results.tsv
EV=$DIR/evidence
mkdir -p "$EV"; touch "$RES"
SSH="ssh -o BatchMode=yes -o ConnectTimeout=8"

# id|blocker|needs (space separated variable names that must be set)|description
CHECKS=(
 "b8|B8|DEV_CONTAINER NPM AGENT_IPS|reviewed DEV network isolation (the dev manager reaches only what it should)"
 "b5|B5|FRESH_HOST|a fresh host provisioned with web port 3000"
 "b2-rollback|B2|LB_HOST|one scripted failed application is rolled back, nothing falsely converged"
 "b2-reboot|B2|LB_HOST|one live reboot recovers durably"
 "vrrp-gate|R1.1|LB_HOST|hard VRRP eligibility gate fails when a service is missing, and recovers"
 "dns-e2e|R6|VIP4 VIP6 TLS_NAME|plain DNS, DoT, DoH and DoQ end to end through the dual-stack VIPs"
 "doh-exposure|R5|VIP4 TLS_NAME EXTERNAL_CLIENT|the AdGuard admin interface is rejected through the DoH gateway from an external client"
 "client-identity|R5|VIP4 TLS_NAME QUERYLOG_HOST|the AdGuard query log shows the real client address for each protocol"
 "h2-ipvs|R5|VIP4 TLS_NAME|HTTP/2 through real IPVS"
 "gateway-systemd|R5|BACKEND_HOST|the DoH gateway starts as a real systemd unit and its renewal socket needs authentication"
 "npm-delivery|R5|BACKEND_HOST NPM|NPMplus certificate delivery and renewal reach the agent's store"
 "cert-invalid|R5|BACKEND_HOST|an invalid renewal is rejected, the last known good is kept, and recovery works"
 "cert-race|R5|BACKEND_HOST|AdGuard certificate/key generation race and reload behaviour"
 "doq-interop|R4|VIP4 TLS_NAME|a real DoQ client: interoperability, per-flow affinity, timeout, drain, backend failure"
 "quic-limits|R4|VIP4 BACKEND_HOST|QUIC amplification and resource protections of AdGuard Home (UNVERIFIED upstream; measured here)"
 "failover|R3|LB_HOST LB_HOST2|multi-director failover, and an incompatible standby is refused"
 "multi-backend|R3|VIP4|distribution across several backends"
 "upgrade-canary|R6.5|LB_HOST|canary upgrade of one director, confirmation only after fresh verification, then a verified rollback"
)

field() { echo "$1" | cut -d'|' -f"$2"; }
get() { awk -F'\t' -v id="$1" '$1==id{r=$2} END{print r}' "$RES"; }
put() { # id result note: one line per check, the newest result replaces the older one
  awk -F'\t' -v id="$1" '$1!=id' "$RES" > "$RES.new"
  printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$(date -u +%FT%TZ)" "${3:-}" >> "$RES.new"; mv "$RES.new" "$RES"
}
state() { local r; r=$(get "$1"); echo "${r:-UNVERIFIED}"; }
ev() { mkdir -p "$EV/$1"; echo "$EV/$1"; }

missing_inputs() { local v miss=""; for v in $1; do [ -n "${!v:-}" ] || miss="$miss $v"; done; echo "$miss"; }

# The shared assertion helpers: a check fails as soon as any assertion fails.
pass=0; failn=0
a_ok()  { echo "  PASS  $*"; pass=$((pass+1)); }
a_bad() { echo "  FAIL  $*"; failn=$((failn+1)); }
a_chk() { local d=$1; shift; if "$@" >"$OUT/$(echo "$d" | tr -c 'A-Za-z0-9' _).txt" 2>&1; then a_ok "$d"; else a_bad "$d"; fi; }
a_attest() { # prompt: the operator must type who they are; empty input is not an attestation
  echo "  ATTEST? $1"; printf '  your name (empty = not observed): '; read -r who; echo
  if [ -n "$who" ]; then echo "$who $(date -u +%FT%TZ): $1" >> "$OUT/attestations.txt"; ATTESTED=1; else a_bad "not attested: $1"; fi
}

# --- the checks -------------------------------------------------------------------------
chk_dns_e2e() {
  for v in "$VIP4" "$VIP6"; do
    a_chk "plain DNS over UDP via $v"  dig +time=3 +tries=1 @"$v" example.com A
    a_chk "plain DNS over TCP via $v"  dig +tcp +time=3 +tries=1 @"$v" example.com A
    a_chk "DoT via $v"                 kdig +tls +tls-hostname="$TLS_NAME" +tls-ca +time=3 +tries=1 @"$v" example.com A
    a_chk "DoH via $v"                 curl -fsS -m 8 --http2 --resolve "$TLS_NAME:443:$v" -H 'accept: application/dns-message' "https://$TLS_NAME/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE"
    a_chk "DoQ via $v"                 kdig +quic +tls-hostname="$TLS_NAME" +time=3 +tries=1 @"$v" example.com A
  done
}
chk_doh_exposure() {
  for p in /control/status /control/clients /login.html / /install.html /control/querylog; do
    code=$(ssh -o BatchMode=yes "$EXTERNAL_CLIENT" "curl -sS -m 8 -o /dev/null -w '%{http_code}' --resolve $TLS_NAME:443:$VIP4 https://$TLS_NAME$p" 2>/dev/null)
    echo "$p -> $code" >> "$OUT/exposure.txt"
    case $code in 403|404|405|421) a_ok "$p is not served through the gateway ($code)";; *) a_bad "$p answered $code through the gateway";; esac
  done
  a_chk "/dns-query still works for the same client" ssh -o BatchMode=yes "$EXTERNAL_CLIENT" "curl -fsS -m 8 --resolve $TLS_NAME:443:$VIP4 -H 'accept: application/dns-message' 'https://$TLS_NAME/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE'"
}
chk_client_identity() {
  CIP=${CLIENT_IP:-$(hostname -I | awk '{print $1}')}
  for proto in dot doh doq; do
    case $proto in dot) kdig +tls +tls-hostname="$TLS_NAME" @"$VIP4" "id-$proto-$$.example.net" A >/dev/null 2>&1;;
                   doh) curl -fsS -m 8 --resolve "$TLS_NAME:443:$VIP4" -H 'accept: application/dns-message' "https://$TLS_NAME/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE" >/dev/null 2>&1;;
                   doq) kdig +quic +tls-hostname="$TLS_NAME" @"$VIP4" "id-$proto-$$.example.net" A >/dev/null 2>&1;; esac
  done
  sleep 3
  a_chk "query log shows $CIP for the DoT query" $SSH "$QUERYLOG_HOST" "grep -h 'id-dot-$$' /opt/AdGuardHome/data/querylog.json | grep -q '\"IP\":\"$CIP\"'"
  a_chk "query log shows $CIP for the DoQ query" $SSH "$QUERYLOG_HOST" "grep -h 'id-doq-$$' /opt/AdGuardHome/data/querylog.json | grep -q '\"IP\":\"$CIP\"'"
  a_attest "the DoH query for example.com in the AdGuard UI shows client $CIP (not a gateway or loopback address)"
}
chk_h2_ipvs() {
  a_chk "HTTP/2 negotiated through IPVS" bash -c "curl -sS -m 8 -o /dev/null -w '%{http_version}' --http2 --resolve $TLS_NAME:443:$VIP4 -H 'accept: application/dns-message' 'https://$TLS_NAME/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE' | grep -qx 2"
  a_chk "the connection reuses one TCP flow for several requests" bash -c "curl -sS -m 8 --http2 --resolve $TLS_NAME:443:$VIP4 -w '%{num_connects}\n' -o /dev/null https://$TLS_NAME/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE https://$TLS_NAME/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE | tail -1 | grep -qx 1"
}
chk_gateway_systemd() {
  a_chk "doh-gateway unit is active"            $SSH "root@$BACKEND_HOST" 'systemctl is-active adguard-admin-doh-gateway'
  a_chk "unit is sandboxed (no new privileges)" $SSH "root@$BACKEND_HOST" 'systemctl show adguard-admin-doh-gateway -p NoNewPrivileges | grep -q yes'
  a_chk "the renewal socket refuses an unauthenticated peer" $SSH "root@$BACKEND_HOST" 'ls /run/adguard-admin/*.sock >/dev/null 2>&1 && ! curl -fsS -m 3 --unix-socket "$(ls /run/adguard-admin/*.sock | head -1)" http://localhost/renew'
  a_chk "the gateway listens only on the configured addresses" $SSH "root@$BACKEND_HOST" "! ss -Hltn 'sport = :443' | grep -q '0.0.0.0:443'"
}
chk_npm_delivery() {
  a_chk "the receiver files exist"              $SSH "root@$BACKEND_HOST" 'test -s /etc/adguardhome/certs/fullchain.pem'
  a_chk "the agent's live generation matches the delivered certificate" $SSH "root@$BACKEND_HOST" 'openssl x509 -noout -fingerprint -sha256 -in /etc/adguardhome/certs/fullchain.pem | cut -d= -f2 | grep -qix "$(openssl x509 -noout -fingerprint -sha256 -in /var/lib/adguard-admin-agent/certs/live/fullchain.pem | cut -d= -f2)"'
  a_attest "a renewal was triggered in NPMplus and the new certificate appeared on the backend within the agent's interval"
}
chk_cert_invalid() {
  S=/etc/adguardhome/certs; before=$($SSH "root@$BACKEND_HOST" "openssl x509 -noout -fingerprint -sha256 -in /var/lib/adguard-admin-agent/certs/live/fullchain.pem")
  echo "$before" > "$OUT/fingerprint-before.txt"
  a_chk "a corrupt candidate is placed" $SSH "root@$BACKEND_HOST" "cp $S/fullchain.pem $S/fullchain.pem.good && head -c 200 $S/fullchain.pem > $S/fullchain.pem.new && mv $S/fullchain.pem.new $S/fullchain.pem"
  sleep 75
  after=$($SSH "root@$BACKEND_HOST" "openssl x509 -noout -fingerprint -sha256 -in /var/lib/adguard-admin-agent/certs/live/fullchain.pem")
  [ "$before" = "$after" ] && a_ok "the live certificate was not replaced (last known good kept)" || a_bad "the live certificate changed after an invalid candidate"
  a_chk "DoT still serves the previous certificate" bash -c "echo | openssl s_client -connect $VIP4:853 -servername $TLS_NAME 2>/dev/null | openssl x509 -noout -fingerprint -sha256 | grep -qF '${before#*=}'"
  a_chk "the good candidate is restored" $SSH "root@$BACKEND_HOST" "mv $S/fullchain.pem.good $S/fullchain.pem"
  sleep 75
  a_attest "the manager shows the renewal failure while it lasted and clears it after recovery"
}
chk_cert_race() {
  a_chk "ten certificate/key swaps in a row never leave a mismatched pair live" $SSH "root@$BACKEND_HOST" 'for i in $(seq 1 10); do c=$(openssl x509 -noout -pubkey -in /var/lib/adguard-admin-agent/certs/live/fullchain.pem | sha256sum); k=$(openssl pkey -pubout -in /var/lib/adguard-admin-agent/certs/live/privkey.pem | sha256sum); [ "$c" = "$k" ] || exit 1; sleep 1; done'
  a_chk "AdGuard Home serves a certificate that matches the store after a reload" bash -c "echo | openssl s_client -connect $DNS4:853 -servername $TLS_NAME 2>/dev/null | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2 | grep -qix \"\$($SSH root@$BACKEND_HOST 'openssl x509 -noout -fingerprint -sha256 -in /var/lib/adguard-admin-agent/certs/live/fullchain.pem' | cut -d= -f2)\""
}
chk_doq_interop() {
  a_chk "a real DoQ client resolves through the VIP" kdig +quic +tls-hostname="$TLS_NAME" +time=3 +tries=1 @"$VIP4" example.com A
  a_chk "the IPVS table maps UDP 853 per flow without persistence" $SSH "root@${LB_HOST:-$LB4}" "ipvsadm -Ln | grep -A3 'UDP .*:853' | grep -vq persistent"
  a_attest "R4 documented limitation observed: a client reconnecting from the SAME source port may keep reaching an unhealthy backend until the entry expires (default UDP timeout 300 s); a changed source port reaches a healthy one"
  a_attest "draining a backend leaves existing DoQ flows to finish and sends new ones elsewhere"
  a_attest "stopping a backend's AdGuard Home resets that backend's DoQ flows and new flows reach the others"
}
chk_quic_limits() {
  # Measured, not assumed: AdGuard Home's QUIC amplification and resource limits are NOT verified upstream.
  a_attest "an Initial-packet flood (below 1200 bytes and above) from a lab client produced no response larger than 3x the request before address validation"
  a_attest "a connection flood leaves AdGuard Home's memory and CPU bounded; recorded in the evidence directory"
  echo "The DoQ health probe does not protect the backend from UDP flooding; any limit applied is host- or zone-scoped and approved by the operator." >> "$OUT/note.txt"
}
chk_failover() {
  a_chk "both directors answer"                  bash -c "$SSH root@$LB_HOST true && $SSH root@$LB_HOST2 true"
  a_chk "exactly one director holds the VIP"     bash -c "[ \"\$(for h in $LB_HOST $LB_HOST2; do $SSH root@\$h \"ip -o addr show | grep -c ' $VIP4/'\"; done | paste -sd+ | bc)\" = 1 ]"
  owner=$(for h in $LB_HOST $LB_HOST2; do $SSH "root@$h" "ip -o addr show | grep -q ' $VIP4/' && echo $h"; done | head -1)
  $SSH "root@$owner" 'systemctl stop keepalived'; sleep 8
  a_chk "plain DNS and DoT still answer after the owner stopped" bash -c "dig +time=3 +tries=2 @$VIP4 example.com A && kdig +tls +tls-hostname=$TLS_NAME +time=3 +tries=2 @$VIP4 example.com A"
  $SSH "root@$owner" 'systemctl start keepalived'
  a_attest "a standby WITHOUT the encrypted capability was shown by the manager as blocking the encrypted spec, and never became owner of an encrypted configuration"
}
chk_multi_backend() {
  a_chk "queries spread over more than one backend" bash -c "for i in \$(seq 1 200); do dig +short +time=2 +tries=1 @$VIP4 \"m\$i.example.net\" A >/dev/null; done; $SSH root@${LB_HOST:-$LB4} 'ipvsadm -Ln --stats | grep -E \"^ +-> \" | awk \"\\\$5>0\" | wc -l' | awk '{exit !(\$1>=2)}'"
}
chk_b8()        { $HERE/r1-acceptance.sh isolation "$DEV_CONTAINER" "$NPM" $AGENT_IPS; }
chk_b5()        { $HERE/r1-acceptance.sh fresh3000 "$FRESH_HOST"; }
chk_b2_rollback() { $HERE/r1-acceptance.sh rollback "$LB_HOST"; }
chk_b2_reboot()   { $HERE/r1-acceptance.sh reboot "$LB_HOST"; }
chk_vrrp_gate()   { $HERE/r1-acceptance.sh gate "$LB_HOST"; }
chk_upgrade_canary() {
  a_chk "the host reports its build, capabilities and no pending upgrade" $SSH "root@$LB_HOST" '/usr/local/bin/adguard-admin-agent info | grep -q "\"version\""'
  a_attest "ONE director was upgraded by the manager while the other(s) stayed on the old build, and the manager waited until it was confirmed"
  a_chk "the preserved previous binary and record exist until confirmation" $SSH "root@$LB_HOST" 'test -s /var/lib/adguard-admin-agent/upgrade.json'
  a_attest "after fresh verification the manager confirmed the upgrade (phase confirmed) and did not report convergence earlier"
  a_attest "a rollback (POST /v1/self-update/rollback) restored the previous binary, was refused when it would lose a needed capability, and the director kept its encrypted services"
}

run_one() {
  local id=$1 line="" c
  for c in "${CHECKS[@]}"; do [ "$(field "$c" 1)" = "$id" ] && line=$c; done
  [ -n "$line" ] || { echo "unknown check $id"; return 2; }
  local need miss; need=$(field "$line" 3); miss=$(missing_inputs "$need")
  if [ -n "$miss" ]; then echo "$id: UNVERIFIED (inputs not set:$miss)"; put "$id" UNVERIFIED "inputs not set:$miss"; return 0; fi
  OUT=$(ev "$id"); pass=0; failn=0; ATTESTED=0
  echo "== $id  [$(field "$line" 2)]  $(field "$line" 4)"
  "chk_$(echo "$id" | tr - _)" 2>&1 | tee "$OUT/run.log"
  # tee ran in a subshell: recount from the log
  pass=$(grep -c '^  PASS' "$OUT/run.log"); failn=$(grep -c '^  FAIL' "$OUT/run.log")
  local res note="$pass passed, $failn failed"
  if [ "$failn" -gt 0 ]; then res=FAIL
  elif grep -q '^  ATTEST?' "$OUT/run.log"; then res=ATTESTED; note="$note; operator observations recorded"
  elif [ "$pass" -gt 0 ]; then res=PASS
  else res=UNVERIFIED; note="no assertion ran"; fi
  echo "$id: $res ($note)"; put "$id" "$res" "$note"
}

report() {
  local worst=0 c id r
  printf '%-18s %-8s %-11s %s\n' CHECK BLOCKER RESULT DESCRIPTION
  for c in "${CHECKS[@]}"; do
    id=$(field "$c" 1); r=$(state "$id")
    printf '%-18s %-8s %-11s %s\n' "$id" "$(field "$c" 2)" "$r" "$(field "$c" 4)"
    [ "$r" = PASS ] || worst=1
  done
  echo; for r in PASS FAIL ATTESTED SKIPPED UNVERIFIED; do
    echo "$r: $(for c in "${CHECKS[@]}"; do [ "$(state "$(field "$c" 1)")" = "$r" ] && echo x; done | wc -l)"
  done
  [ $worst = 0 ] && echo "ALL CHECKS PASS" || echo "NOT ACCEPTED: only checks reported PASS count; ATTESTED, SKIPPED and UNVERIFIED do not"
  return $worst
}

case ${1:-} in
list)   report >/dev/null; for c in "${CHECKS[@]}"; do printf '%-18s %-8s %-11s %s\n' "$(field "$c" 1)" "$(field "$c" 2)" "$(state "$(field "$c" 1)")" "$(field "$c" 4)"; done ;;
run)    t=${2:?id or all}
        if [ "$t" = all ]; then for c in "${CHECKS[@]}"; do i=$(field "$c" 1); [ "$(state "$i")" = PASS ] || run_one "$i"; done
        else run_one "$t"; fi ;;
skip)   put "${2:?id}" SKIPPED "${3:?a reason is required}"; echo "$2: SKIPPED ($3)" ;;
reset)  awk -F'\t' -v id="${2:?id}" '$1!=id' "$RES" > "$RES.new"; mv "$RES.new" "$RES" ;;
report) report ;;
*)      sed -n '2,30p' "$0"; exit 2 ;;
esac
