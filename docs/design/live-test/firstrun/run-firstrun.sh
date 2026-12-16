#!/usr/bin/env bash
# R6.3 C2 first-run provisioning: run the real AdGuard Home first-run tests, one test per process on a cleaned host, once per pinned AdGuard Home
# release. Run as root on a DISPOSABLE host (runner VM or guest). Usage: run-firstrun.sh <firstrun.test> <expect-stub 1|0> <agh-bin>...
set -uo pipefail
bin=$1; stub=$2; shift 2
export FIRSTRUN_EXPECT_STUB=$stub
export DEBIAN_FRONTEND=noninteractive
command -v ss >/dev/null || { apt-get update -q >/dev/null 2>&1; apt-get install -y -q iproute2 python3 >/dev/null 2>&1; }
echo "== host: $(. /etc/os-release; echo "$PRETTY_NAME") $(uname -m), kernel $(uname -r), systemd $(systemctl --version | head -1)"
echo "== systemd-resolved: $(systemctl is-active systemd-resolved) resolv.conf -> $(readlink -f /etc/resolv.conf)"
ss -H -lntup | grep -E ':53 ' || true
rc=0; : > /tmp/firstrun-summary.txt
tests="TestFirstRunBesideTheStubOnAStockHost TestFirstRunRecoversTheHostLeftInTheSetupState TestFirstRunRefusesARealPortConflictAndRecovers TestFirstRunBindsTheIPVSVIPsHeldOnLoopback TestFirstRunRecoversWhenAVIPAppearsLate TestFirstRunWithoutTheStubKeepsTheWildcard"
for agh in "$@"; do
  ver=$("$agh" --version | sed 's/.*version //')
  for t in $tests; do
    echo "=================== $t (AdGuard Home $ver)"
    systemctl is-active --quiet systemd-resolved && for i in $(seq 1 20); do ss -H -lntup | grep -q "127.0.0.53.*systemd-resolve" && break; sleep 1; done
    if AGH_BIN=$agh timeout -k 30 900 "$bin" -test.v -test.run "^$t\$" -test.timeout 14m; then echo "PASS $t $ver" >> /tmp/firstrun-summary.txt; else echo "FAIL $t $ver"  >> /tmp/firstrun-summary.txt; rc=1; fi
  done
done
echo "=================== SUMMARY"; cat /tmp/firstrun-summary.txt
exit $rc
