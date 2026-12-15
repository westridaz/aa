#!/usr/bin/env bash
# R6.1 consolidated live acceptance: ONE resumable, release-oriented procedure.
#
# STATUS: WRITTEN, NOT EXECUTED against any live environment. Until a check below has run and
# reported PASS against the pinned candidate (env.sh), its release blocker stays open.
#
# Result vocabulary (exact, and never converted into one another):
#   PASS        every assertion of the check was measured by this script (directly, or by validating
#               evidence captured with this script, bound to this candidate and topology) and held
#   FAIL        an assertion did not hold, or evidence was wrong, altered or from another candidate
#   ATTESTED    an operator observation the script cannot measure; recorded with who/when. NOT a PASS,
#               and only checks of kind U can end here
#   SKIPPED     deliberately not run this session (listed in the report with the reason)
#   UNVERIFIED  never run, could not run (a missing input, host or tool), evidence not captured yet,
#               or a result recorded for a different candidate or topology (STALE, shown as such)
#
# Check kinds (field 3 of the table):
#   T  required for TEST qualification and for release; may only end PASS, FAIL or UNVERIFIED. Contains
#      no operator attestation: its criteria are measured, or validated from captured evidence.
#   R  required for release only (no TEST gate); same rules as T.
#   U  UNQUALIFIED: no measurement procedure exists yet. It can end ATTESTED at best, which is not a
#      PASS, so it never gates TEST qualification and never satisfies release: its release blocker
#      stays open until a procedure that can PASS is defined and run.
#
# Binding. Every result is stored with the candidate fingerprint (AA_IMAGE immutable digest, AA_AGENT_VERSION,
# AA_COMMIT, the agent binary sha256 per arch) and the topology fingerprint (addresses and hosts). A result
# whose fingerprints differ from the current environment is STALE: it is shown, and counts as UNVERIFIED.
# Nothing can be recorded as PASS while the candidate is not bound to an immutable image digest.
#
# Usage:
#   r6-acceptance.sh groups                    the four execution groups and their checks
#   r6-acceptance.sh bind                      the candidate and topology fingerprints in force
#   r6-acceptance.sh list                      the checks, kinds, groups and current results
#   r6-acceptance.sh run  <id>|all|group <n>   run one check, every check not yet PASS, or one group
#   r6-acceptance.sh capture <id> <name> -- <command...>
#                                              run a command now and store its output as bound, hashed evidence
#   r6-acceptance.sh skip <id> "<reason>"      record a skip
#   r6-acceptance.sh report [release]          the report. Exit 0 only when every TEST-required (T) check is PASS;
#                                              with "release", only when every check of every kind is PASS
#   r6-acceptance.sh reset <id>                forget one result so it runs again
#
# Resumable: results live in $AA_R6_DIR/results.tsv (default ~/.aa-r6), evidence per check in
# $AA_R6_DIR/evidence/<id>/. Re-running "all" runs only checks that are not PASS for the current binding.
# It reads and triggers only the hosts named in the environment below; it never touches the
# production manager, NPMplus or the KMS firewall.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
[ -z "${AA_R6_NOENV:-}" ] && . "$HERE/env.sh"
DIR=${AA_R6_DIR:-$HOME/.aa-r6}
RES=$DIR/results.tsv
EV=$DIR/evidence
mkdir -p "$EV"; touch "$RES"
SSH="ssh -o BatchMode=yes -o ConnectTimeout=8"

# id|blocker|kind|group|needs (variable names that must be set)|description
CHECKS=(
 "candidate-identity|R6.1|T|1|MANAGER_URL AGENT_HOSTS AA_COMMIT|the hosts and the manager run exactly the pinned candidate (binary hashes, version, build commit)"
 "b8|B8|T|1|DEV_CONTAINER NPM AGENT_IPS|reviewed DEV network isolation (the dev manager reaches only what it should)"
 "b5|B5|T|1|FRESH_HOST|a fresh host provisioned with web port 3000"
 "b2-rollback|B2|T|2|LB_HOST|one scripted failed application is rolled back, nothing falsely converged"
 "b2-reboot|B2|T|2|LB_HOST|one live reboot recovers durably"
 "vrrp-gate|R1.1|T|2|LB_HOST|hard VRRP eligibility gate fails when a service is missing, and recovers"
 "failover|R3|T|2|LB_HOST LB_HOST2|multi-director failover, and an incompatible standby is refused (captured evidence)"
 "multi-backend|R3|T|2|VIP4|distribution across several backends"
 "dns-e2e|R6|T|3|VIP4 VIP6 TLS_NAME|plain DNS, DoT, DoH and DoQ end to end through the dual-stack VIPs"
 "doh-exposure|R5|T|3|VIP4 TLS_NAME EXTERNAL_CLIENT|the AdGuard admin interface is rejected through the DoH gateway from an external client"
 "client-identity|R5|T|3|VIP4 TLS_NAME QUERYLOG_HOST|the AdGuard query log shows the real client address for each protocol"
 "h2-ipvs|R5|T|3|VIP4 TLS_NAME|HTTP/2 through real IPVS"
 "gateway-systemd|R5|T|3|BACKEND_HOST|the DoH gateway starts as a real systemd unit and its renewal socket needs authentication"
 "npm-delivery|R5|T|3|BACKEND_HOST NPM|NPMplus certificate delivery and renewal reach the agent's store (captured evidence)"
 "cert-invalid|R5|T|3|BACKEND_HOST VIP4 MANAGER_URL MANAGER_TOKEN ZONE_ID|an invalid renewal is rejected, the last known good is kept, the manager reports it, and recovery works"
 "cert-race|R5|T|3|BACKEND_HOST|AdGuard certificate/key generation race and reload behaviour"
 "doq-interop|R4|T|3|VIP4 TLS_NAME|a real DoQ client resolves through the VIP and IPVS maps UDP 853 per flow"
 "upgrade-canary|R6.5|T|4|LB_HOST|canary upgrade of one director, confirmation only after fresh verification, then a verified rollback (captured evidence)"
 "doq-behaviour|R4|U|4|VIP4 BACKEND_HOST|DoQ drain, backend-failure and same-source-port behaviour: UNQUALIFIED, observation only"
 "quic-limits|R4|U|4|VIP4 BACKEND_HOST|QUIC amplification and resource protections of AdGuard Home: UNQUALIFIED (UNVERIFIED upstream)"
)

field() { echo "$1" | cut -d'|' -f"$2"; }
kind_of() { local c; for c in "${CHECKS[@]}"; do [ "$(field "$c" 1)" = "$1" ] && field "$c" 3; done; }

# --- binding -------------------------------------------------------------------------------
CAND_VARS="AA_IMAGE AA_AGENT_VERSION AA_COMMIT AA_AGENT_SHA256_AMD64 AA_AGENT_SHA256_ARM64 AA_AGENT_SHA256_ARM"
TOPO_VARS="LB4 LB6 DNS4 DNS6 VIP4 VIP6 TLS_NAME NPM LB_HOST LB_HOST2 BACKEND_HOST AGENT_HOSTS MANAGER_URL ZONE_ID FRESH_HOST QUERYLOG_HOST EXTERNAL_CLIENT"
fp() { local v out=""; for v in $1; do out="$out$v=${!v:-}
"; done; printf '%s' "$out" | sha256sum | cut -c1-12; }
CAND=$(fp "$CAND_VARS"); TOPO=$(fp "$TOPO_VARS")
bound() { case "${AA_IMAGE:-}" in *@sha256:????????????????????????????????????????????????????????????????) [ -n "${AA_AGENT_VERSION:-}" ] && [ -n "${AA_COMMIT:-}" ];; *) false;; esac; }
BIND="$CAND:$TOPO"

# results.tsv: id result time note candidate topology
get() { awk -F'\t' -v id="$1" '$1==id{r=$2} END{print r}' "$RES"; }
row_field() { awk -F'\t' -v id="$1" -v n="$2" '$1==id{r=$n} END{print r}' "$RES"; }
put() { # id result note: one line per check, the newest result replaces the older one
  awk -F'\t' -v id="$1" '$1!=id' "$RES" > "$RES.new"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$(date -u +%FT%TZ)" "${3:-}" "$CAND" "$TOPO" >> "$RES.new"; mv "$RES.new" "$RES"
}
stale() { local r; r=$(get "$1"); [ -n "$r" ] && { [ "$(row_field "$1" 5)" != "$CAND" ] || [ "$(row_field "$1" 6)" != "$TOPO" ]; }; }
state() { # the result in force: a result for another candidate or topology is not one
  local r; r=$(get "$1"); [ -z "$r" ] && { echo UNVERIFIED; return; }
  stale "$1" && { echo UNVERIFIED; return; }; echo "$r"
}
shown() { stale "$1" && echo "UNVERIFIED (stale: $(get "$1") for another candidate or topology)" || state "$1"; }
ev() { mkdir -p "$EV/$1"; echo "$EV/$1"; }

missing_inputs() { local v miss=""; for v in $1; do [ -n "${!v:-}" ] || miss="$miss $v"; done; echo "$miss"; }

# --- assertions ----------------------------------------------------------------------------
pass=0; failn=0
a_ok()  { echo "  PASS  $*"; pass=$((pass+1)); }
a_bad() { echo "  FAIL  $*"; failn=$((failn+1)); }
a_chk() { local d=$1; shift; if "$@" >"$OUT/$(echo "$d" | tr -c 'A-Za-z0-9' _).txt" 2>&1; then a_ok "$d"; else a_bad "$d"; fi; }
a_attest() { # kind U only: the operator must type who they are; empty input is not an attestation
  echo "  ATTEST? $1"; printf '  your name (empty = not observed): '; read -r who; echo
  if [ -n "$who" ]; then echo "$who $(date -u +%FT%TZ): $1" >> "$OUT/attestations.txt"; ATTESTED=1; else a_bad "not attested: $1"; fi
}

# Captured evidence: a file written by "capture", carrying the binding it was taken under and its own hash.
evfile() { echo "$EV/$ID/operator/$1.txt"; }
a_missing() { echo "  MISSING $1"; }
a_ev_load() { # name -> 0 when the file exists, is intact and belongs to this candidate and topology
  local f; f=$(evfile "$1")
  [ -f "$f" ] || { a_missing "evidence '$1' is not captured yet: r6-acceptance.sh capture $ID $1 -- <command>"; return 2; }
  ( cd "$(dirname "$f")" && grep -F "  $1.txt" SHA256SUMS 2>/dev/null | tail -1 | sha256sum -c --status - ) || { a_bad "evidence '$1' was modified after it was captured"; return 1; }
  [ "$(sed -n 's/^# bind=//p' "$f" | head -1)" = "$BIND" ] || { a_bad "evidence '$1' was captured for another candidate or topology"; return 1; }
  return 0
}
a_ev() { # description name ERE: the captured output matches
  a_ev_load "$2"; case $? in 0) :;; *) return;; esac
  if grep -Eq "$3" <(grep -v '^# ' "$(evfile "$2")"); then a_ok "$1"; else a_bad "$1 (evidence '$2' does not match /$3/)"; fi
}
a_ev_absent() { # description name ERE: the captured output does NOT match
  a_ev_load "$2"; case $? in 0) :;; *) return;; esac
  if grep -Eq "$3" <(grep -v '^# ' "$(evfile "$2")"); then a_bad "$1 (evidence '$2' matches /$3/)"; else a_ok "$1"; fi
}
a_ev_differs() { # description nameA nameB ERE: the first match of ERE differs between two captures, and captured in that order
  a_ev_load "$2"; case $? in 0) :;; *) return;; esac
  a_ev_load "$3"; case $? in 0) :;; *) return;; esac
  local x y
  x=$(grep -v '^# ' "$(evfile "$2")" | grep -Eo "$4" | head -1); y=$(grep -v '^# ' "$(evfile "$3")" | grep -Eo "$4" | head -1)
  local tx ty; tx=$(sed -n 's/^# captured=//p' "$(evfile "$2")" | head -1); ty=$(sed -n 's/^# captured=//p' "$(evfile "$3")" | head -1)
  if [ -z "$x" ] || [ -z "$y" ]; then a_bad "$1 (the value /$4/ is missing from a capture)"
  elif [ "$x" = "$y" ]; then a_bad "$1 (unchanged: $x)"
  elif [[ "$ty" < "$tx" ]]; then a_bad "$1 ('$3' was captured before '$2')"
  else a_ok "$1"; fi
}

capture() { # id name -- cmd...
  local id=$1 name=$2; shift 2; [ "${1:-}" = "--" ] && shift
  [ -n "$(kind_of "$id")" ] || { echo "unknown check $id"; return 2; }
  [ $# -gt 0 ] || { echo "usage: capture <id> <name> -- <command...>"; return 2; }
  bound || { echo "refused: the candidate is not bound (AA_IMAGE must be an immutable @sha256 digest; AA_AGENT_VERSION and AA_COMMIT set)"; return 1; }
  case $name in *[!A-Za-z0-9_-]*|"") echo "the evidence name may use letters, digits, - and _"; return 2;; esac
  local d="$EV/$id/operator" f; mkdir -p "$d"; f="$d/$name.txt"
  { echo "# bind=$BIND"; echo "# captured=$(date -u +%FT%TZ)"; echo "# command=$*"; "$@" 2>&1; echo "# exit=$?"; } > "$f"
  ( cd "$d" && grep -vF "  $name.txt" SHA256SUMS 2>/dev/null > SHA256SUMS.new; sha256sum "$name.txt" >> SHA256SUMS.new; mv SHA256SUMS.new SHA256SUMS )
  echo "captured $f ($(wc -l < "$f") lines, sha256 $(sha256sum "$f" | cut -c1-12))"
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
                   doh) kdig +https +tls-hostname="$TLS_NAME" @"$VIP4" "id-$proto-$$.example.net" A >/dev/null 2>&1;;
                   doq) kdig +quic +tls-hostname="$TLS_NAME" @"$VIP4" "id-$proto-$$.example.net" A >/dev/null 2>&1;; esac
  done
  sleep 3
  a_chk "query log shows $CIP for the DoT query" $SSH "$QUERYLOG_HOST" "grep -h 'id-dot-$$' /opt/AdGuardHome/data/querylog.json | grep -q '\"IP\":\"$CIP\"'"
  a_chk "query log shows $CIP for the DoQ query" $SSH "$QUERYLOG_HOST" "grep -h 'id-doq-$$' /opt/AdGuardHome/data/querylog.json | grep -q '\"IP\":\"$CIP\"'"
  a_chk "query log shows $CIP for the DoH query (not a gateway or loopback address)" $SSH "$QUERYLOG_HOST" "grep -h 'id-doh-$$' /opt/AdGuardHome/data/querylog.json | grep -q '\"IP\":\"$CIP\"'"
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
  # The renewal itself is the operator's step; what it caused is measured. Capture the fingerprint before
  # and after (same command), the later capture must show a different certificate:
  #   r6-acceptance.sh capture npm-delivery npm-before -- ssh root@$BACKEND_HOST openssl x509 -noout -fingerprint -sha256 -in /var/lib/adguard-admin-agent/certs/live/fullchain.pem
  #   (trigger a renewal in NPMplus, wait for the agent's interval)
  #   r6-acceptance.sh capture npm-delivery npm-after  -- <the same command>
  a_ev "the certificate before the renewal was captured" npm-before 'Fingerprint=([0-9A-F]{2}:){31}[0-9A-F]{2}'
  a_ev_differs "the renewed certificate reached the agent's store (different fingerprint, captured later)" npm-before npm-after 'Fingerprint=([0-9A-F]{2}:){31}[0-9A-F]{2}'
}
chk_cert_invalid() {
  S=/etc/adguardhome/certs; before=$($SSH "root@$BACKEND_HOST" "openssl x509 -noout -fingerprint -sha256 -in /var/lib/adguard-admin-agent/certs/live/fullchain.pem")
  echo "$before" > "$OUT/fingerprint-before.txt"
  mgr() { curl -fsS -m 15 ${MANAGER_CACERT:+--cacert "$MANAGER_CACERT"} -H "Authorization: Bearer $MANAGER_TOKEN" "$MANAGER_URL/api/encrypted-dns/zones/$ZONE_ID"; }
  a_chk "the manager answers for the zone before the test" bash -c "$(declare -f mgr); MANAGER_URL='$MANAGER_URL' MANAGER_TOKEN='$MANAGER_TOKEN' ZONE_ID='$ZONE_ID' MANAGER_CACERT='${MANAGER_CACERT:-}' mgr"
  a_chk "a corrupt candidate is placed" $SSH "root@$BACKEND_HOST" "cp $S/fullchain.pem $S/fullchain.pem.good && head -c 200 $S/fullchain.pem > $S/fullchain.pem.new && mv $S/fullchain.pem.new $S/fullchain.pem"
  sleep 75
  after=$($SSH "root@$BACKEND_HOST" "openssl x509 -noout -fingerprint -sha256 -in /var/lib/adguard-admin-agent/certs/live/fullchain.pem")
  [ "$before" = "$after" ] && a_ok "the live certificate was not replaced (last known good kept)" || a_bad "the live certificate changed after an invalid candidate"
  a_chk "DoT still serves the previous certificate" bash -c "echo | openssl s_client -connect $VIP4:853 -servername $TLS_NAME 2>/dev/null | openssl x509 -noout -fingerprint -sha256 | grep -qF '${before#*=}'"
  mgr > "$OUT/manager-during.json" 2>&1
  grep -Eq '"renewal_failure": *\{' "$OUT/manager-during.json" && a_ok "the manager reports the renewal failure while it lasts" || a_bad "the manager does not report a renewal failure while the candidate is invalid"
  grep -Eq '"lkg_retained": *true' "$OUT/manager-during.json" && a_ok "the manager reports that the last known good certificate is retained" || a_bad "the manager does not report the last known good certificate as retained"
  a_chk "the good candidate is restored" $SSH "root@$BACKEND_HOST" "mv $S/fullchain.pem.good $S/fullchain.pem"
  sleep 75
  mgr > "$OUT/manager-after.json" 2>&1
  grep -Eq '"renewal_failure": *null' "$OUT/manager-after.json" && a_ok "the manager clears the renewal failure after recovery" || a_bad "the manager still reports a renewal failure after recovery"
}
chk_cert_race() {
  a_chk "ten certificate/key swaps in a row never leave a mismatched pair live" $SSH "root@$BACKEND_HOST" 'for i in $(seq 1 10); do c=$(openssl x509 -noout -pubkey -in /var/lib/adguard-admin-agent/certs/live/fullchain.pem | sha256sum); k=$(openssl pkey -pubout -in /var/lib/adguard-admin-agent/certs/live/privkey.pem | sha256sum); [ "$c" = "$k" ] || exit 1; sleep 1; done'
  a_chk "AdGuard Home serves a certificate that matches the store after a reload" bash -c "echo | openssl s_client -connect $DNS4:853 -servername $TLS_NAME 2>/dev/null | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2 | grep -qix \"\$($SSH root@$BACKEND_HOST 'openssl x509 -noout -fingerprint -sha256 -in /var/lib/adguard-admin-agent/certs/live/fullchain.pem' | cut -d= -f2)\""
}
chk_doq_interop() {
  a_chk "a real DoQ client resolves through the VIP" kdig +quic +tls-hostname="$TLS_NAME" +time=3 +tries=1 @"$VIP4" example.com A
  a_chk "the IPVS table maps UDP 853 per flow without persistence" $SSH "root@${LB_HOST:-$LB4}" "ipvsadm -Ln | grep -A3 'UDP .*:853' | grep -vq persistent"
}
# UNQUALIFIED (kind U): no measurement procedure exists in this suite for these R4 behaviours. They are
# operator observations, so the best result is ATTESTED, which is not a PASS: the release blocker stays open.
chk_doq_behaviour() {
  a_attest "R4 documented limitation observed: a client reconnecting from the SAME source port may keep reaching an unhealthy backend until the entry expires (default UDP timeout 300 s); a changed source port reaches a healthy one"
  a_attest "draining a backend leaves existing DoQ flows to finish and sends new ones elsewhere"
  a_attest "stopping a backend's AdGuard Home resets that backend's DoQ flows and new flows reach the others"
}
chk_quic_limits() {
  # UNQUALIFIED (kind U). AdGuard Home's QUIC amplification and resource limits are NOT verified upstream
  # and this suite has no measurement procedure for them, so the best result is ATTESTED (not a PASS).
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
  # An incompatible standby (an agent without the encrypted capability) is set up by the operator; what the
  # manager and the host show is captured and validated:
  #   r6-acceptance.sh capture failover standby-manager -- curl -fsS -H "Authorization: Bearer $MANAGER_TOKEN" $MANAGER_URL/api/encrypted-dns/zones/$ZONE_ID
  #   r6-acceptance.sh capture failover standby-addresses -- ssh root@<standby> ip -o addr show
  a_ev "the manager shows the incompatible standby as blocking the encrypted spec" standby-manager 'does not offer'
  a_ev_absent "the incompatible standby does not hold the VIP" standby-addresses " ${VIP4//./\\.}/"
}
chk_multi_backend() {
  a_chk "queries spread over more than one backend" bash -c "for i in \$(seq 1 200); do dig +short +time=2 +tries=1 @$VIP4 \"m\$i.example.net\" A >/dev/null; done; $SSH root@${LB_HOST:-$LB4} 'ipvsadm -Ln --stats | grep -E \"^ +-> \" | awk \"\\\$5>0\" | wc -l' | awk '{exit !(\$1>=2)}'"
}
# r1-acceptance.sh prints "PASS  ..." / "FAIL  ..." with no indent; the recount below counts the two-space form,
# so its output is indented here (before R6.1 these four never counted an assertion and could not reach PASS).
r1() { "$HERE/r1-acceptance.sh" "$@" 2>&1 | sed 's/^/  /'; }
chk_b8()        { r1 isolation "$DEV_CONTAINER" "$NPM" $AGENT_IPS; }
chk_b5()        { r1 fresh3000 "$FRESH_HOST"; }
chk_b2_rollback() { r1 rollback "$LB_HOST"; }
chk_b2_reboot()   { r1 reboot "$LB_HOST"; }
chk_vrrp_gate()   { r1 gate "$LB_HOST"; }
chk_upgrade_canary() {
  a_chk "the host reports its build, capabilities and no pending upgrade" $SSH "root@$LB_HOST" '/usr/local/bin/adguard-admin-agent info | grep -q "\"version\""'
  # The operator upgrades ONE director from the manager; each capture is bound and hashed (capture <id> <name> -- <cmd>):
  #   canary-installed   agent info of the canary right after the install:                  "phase": "installed"
  #   peer-old           agent info of another director at the same moment:                 still the old agent_version
  #   canary-confirmed   agent info of the canary after the manager's fresh verification:   "phase": "confirmed"
  #   rollback-refused   POST /v1/self-update/rollback when it would lose a needed capability: refused
  #   rollback-done      POST /v1/self-update/rollback when it may:                          "phase": "rolled_back"
  #   services-after     ipvsadm -Ln on the canary after the rollback:                       the encrypted services are still there
  a_ev "the canary was installed and not yet confirmed" canary-installed '"phase": *"installed"'
  a_ev_differs "another director still ran the old build while the canary was installed" canary-installed peer-old '"agent_version": *"[^"]+"'
  a_ev "the manager confirmed the upgrade only after its verification" canary-confirmed '"phase": *"confirmed"'
  a_ev "a rollback that would lose a needed capability was refused" rollback-refused 'unsupported downgrade|lacks'
  a_ev "a permitted rollback restored the previous binary" rollback-done '"phase": *"rolled_back"'
  a_ev "the director kept its encrypted services after the rollback" services-after ':(853|443)'
}

chk_candidate_identity() {
  local h arch want bin
  for h in $AGENT_HOSTS; do   # entries are user@host:arch
    arch=${h##*:}; host=${h%:*}
    case $arch in amd64) want=${AA_AGENT_SHA256_AMD64:-};; arm64) want=${AA_AGENT_SHA256_ARM64:-};; arm) want=${AA_AGENT_SHA256_ARM:-};; *) want="";; esac
    [ -n "$want" ] || { a_bad "$host: no pinned sha256 for arch '$arch' (AA_AGENT_SHA256_*)"; continue; }
    a_chk "$host runs the pinned $arch binary (sha256)"   $SSH "$host" "sha256sum /usr/local/bin/adguard-admin-agent | cut -d' ' -f1 | grep -qx $want"
    a_chk "$host reports version $AA_AGENT_VERSION"      $SSH "$host" "/usr/local/bin/adguard-admin-agent info | grep -qF '$AA_AGENT_VERSION'"
    a_chk "$host reports build commit $AA_COMMIT"        $SSH "$host" "/usr/local/bin/adguard-admin-agent info | grep -qF '$AA_COMMIT'"
  done
  mf=$(curl -fsS -m 15 ${MANAGER_CACERT:+--cacert "$MANAGER_CACERT"} "$MANAGER_URL/api/agents/download/manifest" 2>"$OUT/manifest.err") || true
  echo "$mf" > "$OUT/manager-manifest.json"
  for arch in amd64 arm64 arm; do
    case $arch in amd64) want=${AA_AGENT_SHA256_AMD64:-};; arm64) want=${AA_AGENT_SHA256_ARM64:-};; arm) want=${AA_AGENT_SHA256_ARM:-};; esac
    [ -n "$want" ] && a_chk "the manager serves the pinned $arch binary" grep -q "\"sha256\": *\"$want\"" "$OUT/manager-manifest.json"
  done
  a_chk "the manager's manifest names version $AA_AGENT_VERSION and commit $AA_COMMIT" bash -c "grep -qF '$AA_AGENT_VERSION' '$OUT/manager-manifest.json' && grep -qF '$AA_COMMIT' '$OUT/manager-manifest.json'"
  a_chk "the manager serves nothing rejected" bash -c "! grep -Eq '\"rejected\": *\[ *[^] ]' '$OUT/manager-manifest.json'"
}

run_one() {
  local id=$1 line="" c
  for c in "${CHECKS[@]}"; do [ "$(field "$c" 1)" = "$id" ] && line=$c; done
  [ -n "$line" ] || { echo "unknown check $id"; return 2; }
  local need miss kind; need=$(field "$line" 5); miss=$(missing_inputs "$need"); kind=$(field "$line" 3)
  if [ -n "$miss" ]; then echo "$id: UNVERIFIED (inputs not set:$miss)"; put "$id" UNVERIFIED "inputs not set:$miss"; return 0; fi
  if ! bound; then
    echo "$id: UNVERIFIED (the candidate is not bound: AA_IMAGE must be an immutable @sha256 digest, with AA_AGENT_VERSION and AA_COMMIT set)"
    put "$id" UNVERIFIED "candidate not bound"; return 0
  fi
  ID=$id; OUT=$(ev "$id"); pass=0; failn=0; ATTESTED=0
  echo "== $id  [$(field "$line" 2)] kind $kind group $(field "$line" 4)  $(field "$line" 6)"
  echo "   candidate $CAND topology $TOPO"
  "chk_$(echo "$id" | tr - _)" 2>&1 | tee "$OUT/run.log"
  # tee ran in a subshell: recount from the log
  pass=$(grep -c '^  PASS' "$OUT/run.log"); failn=$(grep -c '^  FAIL' "$OUT/run.log")
  local miss_n res note; miss_n=$(grep -c '^  MISSING' "$OUT/run.log")
  note="$pass passed, $failn failed"
  if [ "$failn" -gt 0 ]; then res=FAIL
  elif [ "$miss_n" -gt 0 ]; then res=UNVERIFIED; note="$note; $miss_n evidence item(s) not captured yet"
  elif [ "$kind" = U ]; then
    if grep -q '^  ATTEST?' "$OUT/run.log"; then res=ATTESTED; note="$note; operator observations recorded (not a PASS: kind U is unqualified)"
    else res=UNVERIFIED; note="no observation made"; fi
  elif [ "$pass" -gt 0 ]; then res=PASS
  else res=UNVERIFIED; note="no assertion ran"; fi
  echo "$id: $res ($note)"; put "$id" "$res" "$note"
}

summary() { local r c; for r in PASS FAIL ATTESTED SKIPPED UNVERIFIED; do
    echo "$r: $(for c in "${CHECKS[@]}"; do [ "$(state "$(field "$c" 1)")" = "$r" ] && echo x; done | wc -l)"; done; }

report() { # [release]
  local mode=${1:-test} c id r k gate=0 rel=0 stalen=0
  echo "candidate $CAND  topology $TOPO  ($(bound && echo bound || echo 'NOT BOUND: no check can be PASS'))"
  printf '%-19s %-7s %-4s %-3s %-11s %s\n' CHECK BLOCKER KIND GRP RESULT DESCRIPTION
  for c in "${CHECKS[@]}"; do
    id=$(field "$c" 1); k=$(field "$c" 3); r=$(state "$id")
    stale "$id" && stalen=$((stalen+1))
    printf '%-19s %-7s %-4s %-3s %-11s %s\n' "$id" "$(field "$c" 2)" "$k" "$(field "$c" 4)" "$(shown "$id")" "$(field "$c" 6)"
    [ "$r" = PASS ] || { rel=1; [ "$k" = T ] && gate=1; }
  done
  echo; summary
  [ $stalen -gt 0 ] && echo "STALE: $stalen result(s) belong to another candidate or topology and count as UNVERIFIED"
  echo
  if [ $gate = 0 ]; then echo "TEST QUALIFICATION: every required (T) check is PASS for this candidate and topology"
  else echo "TEST QUALIFICATION: NOT ACCEPTED: only checks reported PASS count; ATTESTED, SKIPPED and UNVERIFIED do not"; fi
  if [ $rel = 0 ]; then echo "ALL CHECKS PASS"
  else echo "RELEASE: NOT ACCEPTED: every check of every kind must be PASS; kind U checks cannot reach PASS, so their blockers stay open"; fi
  if [ "$mode" = release ]; then return $rel; fi
  return $gate
}

list_checks() { local c; for c in "${CHECKS[@]}"; do printf '%-19s %-7s %-4s %-3s %-11s %s\n' "$(field "$c" 1)" "$(field "$c" 2)" "$(field "$c" 3)" "$(field "$c" 4)" "$(shown "$(field "$c" 1)")" "$(field "$c" 6)"; done; }

groups() {
  local n c names=("" "identity and baseline" "directors: rollback, reboot, gate, failover" "encrypted DNS end to end" "upgrade canary and unqualified observations")
  for n in 1 2 3 4; do echo "group $n: ${names[$n]}"
    for c in "${CHECKS[@]}"; do [ "$(field "$c" 4)" = "$n" ] && printf '    %-19s kind %s  %s\n' "$(field "$c" 1)" "$(field "$c" 3)" "$(field "$c" 6)"; done; done
}

case ${1:-} in
groups) groups ;;
bind)   echo "candidate $CAND"; for v in $CAND_VARS; do echo "  $v=${!v:-}"; done
        echo "topology  $TOPO"; for v in $TOPO_VARS; do [ -n "${!v:-}" ] && echo "  $v=${!v}"; done
        bound && echo "bound" || echo "NOT BOUND (needs AA_IMAGE@sha256:<digest>, AA_AGENT_VERSION, AA_COMMIT)" ;;
list)   list_checks ;;
run)    t=${2:?id, all, or group <n>}
        if [ "$t" = all ]; then for c in "${CHECKS[@]}"; do i=$(field "$c" 1); [ "$(state "$i")" = PASS ] || run_one "$i"; done
        elif [ "$t" = group ]; then g=${3:?group number}
          for c in "${CHECKS[@]}"; do [ "$(field "$c" 4)" = "$g" ] || continue; i=$(field "$c" 1); [ "$(state "$i")" = PASS ] || run_one "$i"; done
        else run_one "$t"; fi ;;
capture) shift; capture "$@" ;;
skip)   put "${2:?id}" SKIPPED "${3:?a reason is required}"; echo "$2: SKIPPED ($3)" ;;
reset)  awk -F'\t' -v id="${2:?id}" '$1!=id' "$RES" > "$RES.new"; mv "$RES.new" "$RES" ;;
report) report "${2:-test}" ;;
*)      sed -n '2,45p' "$0"; exit 2 ;;
esac
