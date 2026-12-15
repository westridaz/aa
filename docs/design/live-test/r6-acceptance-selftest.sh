#!/usr/bin/env bash
# Tests the acceptance framework itself (result vocabulary, resumability, "never convert an
# unexecuted check to a pass"), with command shims instead of hosts. Runs in CI.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export AA_R6_NOENV=1 AA_R6_DIR=$T/state
# a bound candidate: an immutable image digest, version, build commit
export AA_IMAGE=ghcr.io/example/aa@sha256:0000000000000000000000000000000000000000000000000000000000000001
export AA_AGENT_VERSION=0.0.0-selftest AA_COMMIT=1111111111111111111111111111111111111111
export AA_AGENT_SHA256_AMD64=$(printf a | sha256sum | cut -d' ' -f1)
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

# ---- R6.1: binding, staleness, evidence ----------------------------------------------------
# 8. without an immutable image digest nothing can be PASS
SAVED=$AA_IMAGE
export AA_IMAGE=ghcr.io/example/aa:latest
R run dns-e2e >/dev/null 2>&1
expect "a moving tag cannot be bound: no PASS" "$(st dns-e2e)" UNVERIFIED
export AA_IMAGE=$SAVED
R reset dns-e2e; R run dns-e2e >/dev/null 2>&1
expect "bound again -> PASS" "$(st dns-e2e)" PASS

# 9. a PASS for another candidate or another topology is stale and counts as UNVERIFIED
export TLS_NAME=other.example.net
expect "a changed topology invalidates a PASS" "$(R list | awk '$1=="dns-e2e"{print $5}')" UNVERIFIED
R report >"$T/r3" 2>&1; grep -q "stale" "$T/r3" && echo "ok   the report says the result is stale" || { echo "FAIL stale not reported"; f=1; }
export TLS_NAME=dns.example.net
expect "the original topology restores it" "$(R list | awk '$1=="dns-e2e"{print $5}')" PASS
export AA_COMMIT=2222222222222222222222222222222222222222
expect "a changed candidate invalidates a PASS" "$(R list | awk '$1=="dns-e2e"{print $5}')" UNVERIFIED
export AA_COMMIT=1111111111111111111111111111111111111111

# 10. captured evidence: missing -> UNVERIFIED, valid -> PASS, altered -> FAIL, other candidate -> FAIL, unchanged -> FAIL
export NPM=n
FP1='sha256 Fingerprint='$(printf 'AA:%.0s' $(seq 1 31))AA; FP2='sha256 Fingerprint='$(printf 'BB:%.0s' $(seq 1 31))BB
R run npm-delivery >/dev/null 2>&1
expect "evidence not captured yet -> UNVERIFIED, not FAIL" "$(st npm-delivery)" UNVERIFIED
R capture npm-delivery npm-before -- echo "$FP1" >/dev/null; sleep 1; R capture npm-delivery npm-after -- echo "$FP2" >/dev/null
R run npm-delivery >/dev/null 2>&1
expect "validated evidence -> PASS" "$(st npm-delivery)" PASS
E=$AA_R6_DIR/evidence/npm-delivery/operator
echo "tampered" >> "$E/npm-after.txt"
R run npm-delivery >/dev/null 2>&1
expect "evidence changed after capture -> FAIL" "$(st npm-delivery)" FAIL
R capture npm-delivery npm-after -- echo "$FP1" >/dev/null
R run npm-delivery >/dev/null 2>&1
expect "an unchanged value is not a renewal -> FAIL" "$(st npm-delivery)" FAIL
R capture npm-delivery npm-after -- echo "$FP2" >/dev/null
R run npm-delivery >/dev/null 2>&1
expect "evidence valid again -> PASS" "$(st npm-delivery)" PASS
export AA_COMMIT=3333333333333333333333333333333333333333
R run npm-delivery >/dev/null 2>&1
expect "evidence from another candidate -> FAIL" "$(st npm-delivery)" FAIL
export AA_COMMIT=1111111111111111111111111111111111111111
SAVED=$AA_IMAGE; export AA_IMAGE=ghcr.io/example/aa:latest
expect "capture is refused for an unbound candidate" "$(R capture npm-delivery x -- echo hi >/dev/null 2>&1; echo $?)" 1
export AA_IMAGE=$SAVED

# 11. an unqualified (U) check never reaches PASS, and does not gate TEST qualification
expect "kind U is unqualified" "$(R list | awk '$1=="quic-limits"{print $3}')" U
R report release >/dev/null 2>&1; expect "release is never accepted while a U check exists" "$?" 1
expect "the four execution groups exist" "$(R groups | grep -c '^group ')" 4
exit $f
