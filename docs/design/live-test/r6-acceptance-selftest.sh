#!/usr/bin/env bash
# Tests the acceptance framework itself (result vocabulary, resumability, "never convert an
# unexecuted check to a pass"), with command shims instead of hosts. Runs in CI.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export AA_R6_NOENV=1 AA_R6_DIR=$T/state
S=$T/shims; mkdir -p "$S"
for c in dig kdig curl ssh; do printf '#!/bin/sh\nexit ${SHIM_EXIT:-0}\n' > "$S/$c"; chmod +x "$S/$c"; done
export PATH="$S:$PATH"
f=0
expect() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2' want '$3'"; f=1; fi; }
R() { "$HERE/r6-acceptance.sh" "$@"; }
st() { awk -F'\t' -v id="$1" '$1==id{r=$2} END{print r}' "$AA_R6_DIR/results.tsv"; }

# 1. nothing has run: everything is UNVERIFIED and the report refuses to accept
R report >"$T/r1" 2>&1; rc=$?
expect "fresh report is not accepted" "$rc" 1
grep -q "ALL CHECKS PASS" "$T/r1" && { echo "FAIL fresh report claims acceptance"; f=1; } || echo "ok   no acceptance claim"
expect "every check is unverified" "$(R list | grep -c ' UNVERIFIED ')" "$(R list | wc -l)"

# 2. a check whose inputs are missing is UNVERIFIED, never PASS
R run dns-e2e >/dev/null 2>&1
expect "missing inputs -> UNVERIFIED" "$(st dns-e2e)" UNVERIFIED

# 3. with inputs and working tools it passes; with failing tools it fails
export VIP4=192.0.2.53 VIP6=2001:db8::53 TLS_NAME=dns.example.net
R run dns-e2e >/dev/null 2>&1
expect "passing assertions -> PASS" "$(st dns-e2e)" PASS
SHIM_EXIT=1 R run dns-e2e >/dev/null 2>&1
expect "failing assertions -> FAIL" "$(st dns-e2e)" FAIL

# 4. resumable: "run all" does not repeat a PASS
SHIM_EXIT=0 R run dns-e2e >/dev/null 2>&1
before=$(cat "$AA_R6_DIR/results.tsv" | grep '^dns-e2e')
sleep 1; R run all >/dev/null 2>&1 </dev/null
expect "a PASS is not re-run" "$(grep '^dns-e2e' "$AA_R6_DIR/results.tsv")" "$before"

# 5. an observation the script cannot measure is ATTESTED at best, and an empty answer is not one
export QUIC_X=1 BACKEND_HOST=b LB_HOST=l LB_HOST2=l2
echo "" | R run quic-limits >/dev/null 2>&1
expect "no attestation -> FAIL" "$(st quic-limits)" FAIL
echo "alice" | R run quic-limits >/dev/null 2>&1   # first prompt answered, the second reads EOF
expect "a partial attestation is still a FAIL" "$(st quic-limits)" FAIL
printf 'alice\nalice\n' | R run quic-limits >/dev/null 2>&1
expect "attested observations -> ATTESTED, not PASS" "$(st quic-limits)" ATTESTED

# 6. skipping needs a reason and is its own result
R skip b5 >/dev/null 2>&1; expect "skip without a reason is refused (b5 stays unverified)" "$(st b5)" UNVERIFIED
R skip b5 "no spare host" >/dev/null 2>&1; expect "skip with a reason -> SKIPPED" "$(st b5)" SKIPPED

# 7. the final report only accepts when every check is PASS
R report >"$T/r2" 2>&1; rc=$?
expect "mixed results are not accepted" "$rc" 1
grep -q "NOT ACCEPTED" "$T/r2" && echo "ok   report says not accepted" || { echo "FAIL missing NOT ACCEPTED"; f=1; }
R reset quic-limits; expect "reset forgets a result" "$(st quic-limits)" ""
exit $f
