#!/usr/bin/env bash
# R6.3 C3: run the live adoption tests, one process per test, each on a freshly prepared operator host. Run as root on a DISPOSABLE host.
# Usage: run-live.sh <live.test>
set -uo pipefail
bin=$1
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1
timeout -k 20 900 apt-get update -q > /tmp/prep.log 2>&1; tail -n 2 /tmp/prep.log
echo "== host: $(. /etc/os-release; echo "$PRETTY_NAME") $(uname -m), kernel $(uname -r), init $(ps -p 1 -o comm= 2>/dev/null), systemd $(systemctl --version 2>/dev/null | head -1)"
tests="TestLiveAdoptionOfAnOperatorManagedUnbound TestLiveFailedVerificationIsRolledBackOnARealDaemon TestLiveConflictingLaterSettingIsRefusedBeforeAnyWrite TestLiveConfigEveryCatalogOptionIsReloadClassOnARealUnbound TestLiveConfigFailedVerificationRestoresThePreviousVerifiedConfiguration TestLiveConfigAValueUnboundRejectsLeavesEverythingUntouched"   # R6.3 C4 tests are part of the live list
rc=0; : > /tmp/c3-live-summary.txt
for t in $tests; do
  echo "=================== $t"
  if timeout -k 30 1200 "$bin" -test.v -test.run "^$t\$" -test.timeout 15m; then echo "PASS $t" >> /tmp/c3-live-summary.txt; else echo "FAIL $t" >> /tmp/c3-live-summary.txt; rc=1; fi
done
echo "=================== SUMMARY"; cat /tmp/c3-live-summary.txt
exit $rc
