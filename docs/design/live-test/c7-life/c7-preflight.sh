#!/usr/bin/env bash
# R6.3 C7 harness PREFLIGHT: everything about the live-acceptance harness that can be proven without the disposable runner VM. Run on a disposable machine with
# apt/dpkg and the distribution's Unbound packages available, as root, from the repository root. Exits non-zero at the first failed check; prints only what happened.
set -uo pipefail
repo=$PWD; live=$repo/docs/design/live-test/c7-life; W=${C7_PREFLIGHT_DIR:-$(mktemp -d)}
fail() { echo "PREFLIGHT FAILED: $*"; exit 1; }
echo "== 1. harness unit tests and the whole step list against a simulated host"
( cd "$live" && python3 -m unittest -v test_c7_helpers test_c7_steps_sim test_c7_paths 2>&1 | tail -n 4 ) || fail "unit tests"
( cd "$live" && python3 -m unittest test_c7_helpers test_c7_steps_sim test_c7_paths > /dev/null 2>&1 ) || fail "unit tests"
echo "== 1b. the harness' paths against the directory structure the REAL agent code writes (a scratch copy of the agent; agent/ itself is not touched)"
S=$W/agentcopy; X=$W/state-export; rm -rf "$S" "$X"; mkdir -p "$S" "$X"; cp -r "$repo/agent/." "$S/"
cp "$live/export_state_test.go.txt" "$S/internal/unboundlife/export_state_test.go"
if [ -n "${C7_GO_MOD_STUB:-}" ]; then cp "$C7_GO_MOD_STUB" "$S/go.mod"; rm -f "$S/go.sum"; export GOFLAGS=-mod=mod; fi
( cd "$S" && C7_EXPORT_STATE="$X" go test -count=1 -run TestExportStateStructure ./internal/unboundlife/ 2>&1 | tail -n 3 ) || fail "exporting the real state directory"
( cd "$live" && C7_EXPORT_STATE="$X" C7_REQUIRE_REAL_STATE=1 python3 -m unittest -v test_c7_paths.AgainstTheRealDirectoryStructure 2>&1 | tail -n 8 ) || fail "path tests against the real directory structure"
( cd "$live" && C7_EXPORT_STATE="$X" C7_REQUIRE_REAL_STATE=1 python3 -m unittest test_c7_paths > /dev/null 2>&1 ) || fail "path tests"
echo "== 2. originals from the installed (or candidate) versions, variants built from them"
O=$W/orig; B=$W/built; R=$W/repo
python3 "$live/c7_repo.py" originals "$O" unbound unbound-anchor libunbound8 || fail "originals"
for t in 0 1 2 3 5; do python3 "$live/c7_repo.py" build "$O" "$B" $t || fail "build $t"; done
( cd "$O" && sha256sum --check --quiet <(python3 -c "import json;[print(v['sha256'],'',v['file']) for v in json.load(open('MANIFEST.json')).values()]") ) || fail "originals changed after the build"
[ -z "$(find "$O" -perm /222)" ] || fail "originals are writable (mode bits): $(find "$O" -perm /222 | head -3)"
v=$(dpkg-deb -f "$(ls "$O"/unbound_*.deb | head -1)" Version); echo "original unbound: $v"
for t in 0 1 2 3 5; do echo "variant $t: $(dpkg-deb -f "$(ls "$B"/$t/unbound_*.deb | head -1)" Version)"; done
dpkg-deb -f "$(ls "$B"/3/unbound_*.deb | head -1)" Depends | grep -q c7-extra-package || fail "variant 3 does not depend on the extra package"
ls "$B"/3/c7-extra-package_*.deb > /dev/null || fail "the extra package was not built"
echo "== 3. real apt against a private configuration for each repository the steps use"
apt_cfg() { local d=$W/apt-$1; mkdir -p "$d/lists/partial" "$d/cache/archives/partial" "$d/parts"
  echo "deb [trusted=yes] file:$R ./" > "$d/sources.list"
  echo "-o Dir::Etc::sourcelist=$d/sources.list -o Dir::Etc::sourceparts=$d/parts -o Dir::State::lists=$d/lists -o Dir::Cache=$d/cache -o Debug::NoLocking=1"; }
check_repo() { # name tags originals?
  python3 "$live/c7_repo.py" repo "$R" "$O" "$B" $2 ${3:-} || fail "repo $1"; local c; c=$(apt_cfg $1)
  apt-get $c update -q > /dev/null 2>&1 || fail "apt-get update on repo $1"; echo "$c"; }
c=$(check_repo r12 1,2 --originals | tail -n 1); ( mkdir -p $W/dl && cd $W/dl && apt-get $c download "unbound=$v" > /dev/null 2>&1 ) || fail "with the originals in the repository the previous version must be downloadable (rollback available)"
echo "rollback-available repository: the previous version $v is downloadable: ok"
c=$(check_repo r2 2 - | tail -n 1); l=$(dpkg-deb -f "$(ls "$B"/0/unbound_*.deb | head -1)" Version)
( cd $W/dl && rm -f ./*.deb && apt-get $c download "unbound=$l" > /dev/null 2>&1 ) && fail "the local-only $l must NOT be downloadable from the no-rollback repository"
echo "no-rollback repository: the installed local-only version $l cannot be downloaded: ok"
( cd $W/dl && apt-get $c download "unbound=$(dpkg-deb -f "$(ls "$B"/2/unbound_*.deb | head -1)" Version)" > /dev/null 2>&1 ) || fail "the failing variant must be downloadable"
if [ -n "${C7_RUN_REAL:-}" ]; then   # disposable machine only: the family installed from the originals and the trust anchor present (the real-host test starts here)
  dpkg -i --force-confold "$O"/*.deb > /dev/null 2>&1 || fail "installing the originals"; [ -s /var/lib/unbound/root.key ] || unbound-anchor -a /var/lib/unbound/root.key; fi
c=$(check_repo r3 3 --originals | tail -n 1); v3=$(dpkg-deb -f "$(ls "$B"/3/unbound_*.deb | head -1)" Version)
if dpkg-query -W -f '${db:Status-Abbrev}' unbound 2> /dev/null | grep -q '^ii'; then
  out=$(apt-get $c -s install "unbound=$v3" "unbound-anchor=$v3" "libunbound8=$v3" 2>&1) || fail "apt cannot simulate the update to variant 3: $out"
  echo "$out" | grep -q '^Inst c7-extra-package' || fail "the extra package is not installable with variant 3: $out"
  echo "extra-dependency repository: real apt shows Inst c7-extra-package for the three updated packages: ok"
  apt-get $c -s install "dns-root-data=$v3" > /dev/null 2>&1 && fail "dns-root-data has no variant: naming it must fail (the live run's defect)"
  echo "dns-root-data=$v3 is rejected by apt, so the harness must never name it (regression of the first live run): ok"
else echo "(skipped: the Unbound packages are not installed on this machine)"; fi
echo "== 4. the real lifecycle code against real apt and dpkg (Go test, build tag c7real)"
if [ -n "${C7_RUN_REAL:-}" ]; then
  export C7_REPO_DIR=$R C7_BUILT=$B C7_ORIG=$O
  ( cd "$repo/agent" && ${C7_GO_WRAPPER:-} go test -tags c7real -count=1 -v -run "TestRealHost|TestRealUninstallKeepsDependencies" ./internal/unboundlife/ 2>&1 | grep -E "^(--- |PASS|FAIL|ok)|final states|inventory changes|dpkg status|Kept installed|panic" | cut -c1-300 ) || fail "real-host test"
else echo "(skipped: set C7_RUN_REAL=1 on a disposable machine)"; fi
echo "PREFLIGHT OK ($W)"
