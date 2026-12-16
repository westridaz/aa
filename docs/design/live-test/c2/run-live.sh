#!/usr/bin/env bash
# R6.3 C2: run the live installation tests, one process per test, each on a cleaned host. Run as root on a DISPOSABLE host.
# Usage: run-live.sh <live.test> <signed-zones.sh>
set -uo pipefail
bin=$1; export C2_SIGNED_ZONES=$2
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1
# Every preparation step is bounded and logged: a hang here once left a runner job silent for 40 minutes with no output.
prep() { echo "== prep $(date -u +%T): $*"; timeout -k 20 900 "$@" > /tmp/prep.log 2>&1; local rc=$?; echo "== prep rc=$rc $(date -u +%T)"; tail -n 3 /tmp/prep.log
  if [ "$rc" -ne 0 ]; then echo "== package-manager processes:"; ps -eo pid,etime,stat,args | grep -E "apt|dpkg|needrestart|unattended" | grep -v grep; fi; return 0; }
prep apt-get update -q
prep apt-get -y -q -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confold upgrade  # start from an up-to-date host: the installer refuses to upgrade other packages
prep apt-get install -y -q -o DPkg::Lock::Timeout=300 --no-install-recommends python3 iproute2 ca-certificates
# Evidence for the log: what the package manager says about holds, and bring up to date any package the Unbound closure would otherwise
# have to upgrade (the installer refuses to upgrade anything on its own; a host must be current, or an operator must do it first).
echo "== holds: $(apt-mark showhold | tr '\n' ' ')"
up=$(apt-get -s install --no-install-recommends unbound unbound-anchor dns-root-data 2>/dev/null | awk '/^Inst / && /\[/ {print $2}')
if [ -n "$up" ]; then echo "== host prep: upgrading $up"; prep apt-get -y -q -o DPkg::Lock::Timeout=300 install --only-upgrade $up; apt-cache policy $up | head -12; fi
tests="TestLiveFreshInstallReadyAndQuiet TestLivePolicyRCdIsPreservedAndNothingStartsEarly TestLiveExistingInstallationIsRefusedUntouched TestLivePortConflictIsRefusedBeforeAnyChange TestLivePackageManagerLockIsWaitedFor TestLiveInterruptedInstallationResumes TestLiveInvalidConfigurationIsRejectedAndRolledBack TestLiveFailedStartIsRolledBack TestLiveLocalSignedZoneDNSSEC"
rc=0; : > /tmp/c2-live-summary.txt
echo "== host: $(. /etc/os-release; echo "$PRETTY_NAME") $(uname -m), kernel $(uname -r), init $(ps -p 1 -o comm= 2>/dev/null), systemd $(systemctl --version 2>/dev/null | head -1)"
for t in $tests; do
  echo "=================== $t"
  if timeout -k 30 1800 "$bin" -test.v -test.run "^$t\$" -test.timeout 25m; then echo "PASS $t" >> /tmp/c2-live-summary.txt; else echo "FAIL $t" >> /tmp/c2-live-summary.txt; rc=1; fi
done
echo "=================== SUMMARY"; cat /tmp/c2-live-summary.txt
exit $rc
