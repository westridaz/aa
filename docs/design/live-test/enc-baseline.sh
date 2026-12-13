#!/usr/bin/env bash
# [KMS] Read-only: record that DoT, DoH and DoQ on TEST-DNS answer, before and after the manager migration.
#   ./enc-baseline.sh <label> [outdir]      e.g.  ./enc-baseline.sh before-migration
# Talks to TEST-DNS directly (10.0.1.175 and its IPv6 address), never to the VIP, never to the LB. Sends two ordinary
# queries per transport (example.com A). Output: one line per check "PASS|FAIL|SKIP <check> <detail>", plus a file
# <outdir>/<label>.txt. Exit status is the number of FAILs; SKIP (a missing client tool) is not a pass: install the tool
# or record why. Compare two runs with:  diff <(cut -d' ' -f1,2 before.txt) <(cut -d' ' -f1,2 after.txt)
set -u
LABEL=${1:?label}; OUT=${2:-$HOME/aa-evidence/enc}; mkdir -p "$OUT"
NAME=${AA_TLS_NAME:-dns-test.fournine.cloud}
V4=${AA_DNS_V4:-10.0.1.175}; V6=${AA_DNS_V6:-2a02:a469:614a:1001::175}
DOT_PORT=${AA_DOT_PORT:-853}; DOH_PORT=${AA_DOH_PORT:-443}; DOQ_PORT=${AA_DOQ_PORT:-853}
Q='AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE'      # RFC 8484 GET query: example.com A, id 0 (base64url, no padding)
F="$OUT/$LABEL.txt"; : > "$F"; FAILS=0
say() { echo "$*" | tee -a "$F"; case "$1" in FAIL) FAILS=$((FAILS+1));; esac; }

for ip in "$V4" "$V6"; do
  fam=v4; [ "$ip" = "$V6" ] && fam=v6; hp="$ip"; [ "$fam" = v6 ] && hp="[$ip]"
  # --- DoT: the TLS handshake must verify against the system trust store for $NAME
  r=$(echo | timeout 10 openssl s_client -connect "$hp:$DOT_PORT" -servername "$NAME" -verify_hostname "$NAME" -verify_return_error 2>&1)
  if echo "$r" | grep -q 'Verify return code: 0 (ok)'; then say PASS "dot-tls-$fam" "$(echo "$r" | grep -m1 'Protocol  *:' | tr -s ' ')"
  else say FAIL "dot-tls-$fam" "$(echo "$r" | grep -m1 -E 'Verify return code|errno|Connection refused|unable' )"; fi
  if command -v kdig >/dev/null; then
    a=$(kdig +tls +tls-hostname="$NAME" +tls-ca +short @"$ip" -p "$DOT_PORT" example.com A 2>&1); [ -n "$a" ] && ! echo "$a" | grep -qi 'error' \
      && say PASS "dot-query-$fam" "$(echo "$a" | head -1)" || say FAIL "dot-query-$fam" "$(echo "$a" | head -1)"
  else say SKIP "dot-query-$fam" "kdig (knot-dnsutils) not installed; TLS handshake above is the only DoT evidence"; fi
  # --- DoH: GET /dns-query with the name pinned to this address (system trust store, hostname verified)
  c=$(curl -sS --max-time 10 --resolve "$NAME:$DOH_PORT:$ip" -H 'accept: application/dns-message' -o "$OUT/.doh.bin" -w '%{http_code} %{ssl_verify_result} %{content_type}' "https://$NAME:$DOH_PORT/dns-query?dns=$Q" 2>&1)
  if echo "$c" | grep -q '^200 0 application/dns-message' && [ "$(wc -c < "$OUT/.doh.bin")" -gt 12 ]; then say PASS "doh-$fam" "$c, $(wc -c < "$OUT/.doh.bin") bytes"
  else say FAIL "doh-$fam" "$c"; fi
  rm -f "$OUT/.doh.bin"
  # --- DoQ
  if command -v kdig >/dev/null; then
    a=$(kdig +quic +tls-hostname="$NAME" +short @"$ip" -p "$DOQ_PORT" example.com A 2>&1); [ -n "$a" ] && ! echo "$a" | grep -qi 'error' \
      && say PASS "doq-$fam" "$(echo "$a" | head -1)" || say FAIL "doq-$fam" "$(echo "$a" | head -1)"
  elif command -v q >/dev/null; then
    a=$(q example.com A "quic://$NAME:$DOQ_PORT" --server "$ip" 2>&1 | head -3); echo "$a" | grep -q 'example.com' && say PASS "doq-$fam" "$(echo "$a" | head -1)" || say FAIL "doq-$fam" "$(echo "$a" | head -1)"
  else say SKIP "doq-$fam" "no DoQ client on KMS (kdig with QUIC support, or 'q'): DoQ NOT verified"; fi
done
say INFO "run" "label=$LABEL time=$(date -u +%FT%TZ) name=$NAME v4=$V4 v6=$V6"
exit "$FAILS"
