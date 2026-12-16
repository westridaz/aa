#!/usr/bin/env bash
# R6.3 C2: run the live installation tests, one process per test, each on a cleaned host. Run as root on a DISPOSABLE host.
# Usage: run-live.sh <live.test> <signed-zones.sh>
set -uo pipefail
bin=$1; export C2_SIGNED_ZONES=$2
export DEBIAN_FRONTEND=noninteractive
apt-get update -q >/dev/null 2>&1; apt-get -y -q -o Dpkg::Options::=--force-confold upgrade >/dev/null 2>&1  # start from an up-to-date host: the installer refuses to upgrade other packages
apt-get install -y --no-install-recommends python3 iproute2 ca-certificates >/dev/null 2>&1
tests="TestLiveFreshInstallReadyAndQuiet TestLivePolicyRCdIsPreservedAndNothingStartsEarly TestLiveExistingInstallationIsRefusedUntouched TestLivePortConflictIsRefusedBeforeAnyChange TestLivePackageManagerLockIsWaitedFor TestLiveInterruptedInstallationResumes TestLiveInvalidConfigurationIsRejectedAndRolledBack TestLiveFailedStartIsRolledBack TestLiveLocalSignedZoneDNSSEC"
rc=0; : > /tmp/c2-live-summary.txt
echo "== host: $(. /etc/os-release; echo "$PRETTY_NAME") $(uname -m), kernel $(uname -r), init $(ps -p 1 -o comm= 2>/dev/null), systemd $(systemctl --version 2>/dev/null | head -1)"
for t in $tests; do
  echo "=================== $t"
  if "$bin" -test.v -test.run "^$t\$" -test.timeout 25m; then echo "PASS $t" >> /tmp/c2-live-summary.txt; else echo "FAIL $t" >> /tmp/c2-live-summary.txt; rc=1; fi
done
echo "=================== SUMMARY"; cat /tmp/c2-live-summary.txt
exit $rc
