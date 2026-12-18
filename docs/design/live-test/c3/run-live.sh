#!/usr/bin/env bash
# R6.3 C3: run the live adoption tests, one process per test, each on a freshly prepared operator host. Run as root on a DISPOSABLE host.
# Usage: run-live.sh <live.test>
set -uo pipefail
bin=$1
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1
timeout -k 20 900 apt-get update -q > /tmp/prep.log 2>&1; tail -n 2 /tmp/prep.log
echo "== host: $(. /etc/os-release; echo "$PRETTY_NAME") $(uname -m), kernel $(uname -r), init $(ps -p 1 -o comm= 2>/dev/null), systemd $(systemctl --version 2>/dev/null | head -1)"
tests="TestLiveAdoptionOfAnOperatorManagedUnbound TestLiveFailedVerificationIsRolledBackOnARealDaemon TestLiveConflictingLaterSettingIsRefusedBeforeAnyWrite TestLiveConfigEveryCatalogOptionIsReloadClassOnARealUnbound TestLiveConfigFailedVerificationRestoresThePreviousVerifiedConfiguration TestLiveConfigAValueUnboundRejectsLeavesEverythingUntouched"   # R6.3 C4 tests are part of the live list
# These disposable hosts have IPv6 addresses but no IPv6 route to the internet (measured, see docs/design/encrypted-dns-r63-c4.md section 15): make that explicit
# (immediate ENETUNREACH instead of a silent black hole) so a resolver does not wait on dead IPv6 authoritative addresses. Loopback ::1 is untouched.
sysctl -qw net.ipv6.conf.all.accept_ra=0 net.ipv6.conf.default.accept_ra=0 2>/dev/null; for i in $(ls /sys/class/net); do sysctl -qw net.ipv6.conf.$i.accept_ra=0 2>/dev/null; done
while ip -6 route del default 2>/dev/null; do :; done; ip -6 route replace unreachable default metric 1 2>/dev/null; echo "== ipv6 default route: $(ip -6 route show default | head -1)"
rc=0; : > /tmp/c3-live-summary.txt
for t in $tests; do
  echo "=================== $t"
  if timeout -k 30 3000 "$bin" -test.v -test.run "^$t\$" -test.timeout 45m; then echo "PASS $t" >> /tmp/c3-live-summary.txt; else echo "FAIL $t" >> /tmp/c3-live-summary.txt; rc=1; fi
done
echo "=================== SUMMARY"; cat /tmp/c3-live-summary.txt
exit $rc
