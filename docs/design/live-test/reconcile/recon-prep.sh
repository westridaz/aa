#!/usr/bin/env bash
# Bring a DISPOSABLE host up to date and install what the harness needs (same preparation as c2/run-live.sh; the installer refuses to upgrade other packages).
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1
# Every preparation step is bounded and logged: a hang here once left a runner job silent for 40 minutes with no output.
prep() { echo "== prep $(date -u +%T): $*"; timeout -k 20 900 "$@" > /tmp/prep.log 2>&1; local rc=$?; echo "== prep rc=$rc $(date -u +%T)"; tail -n 3 /tmp/prep.log
  if [ "$rc" -ne 0 ]; then echo "== package-manager processes:"; ps -eo pid,etime,stat,args | grep -E "apt|dpkg|needrestart|unattended" | grep -v grep; fi; return 0; }
prep apt-get update -q
# R6.3 C3 (adoption): the operator installs Unbound with apt themselves and nothing refuses to upgrade other packages, so no upgrade is needed; a full
# upgrade of a runner VM hung for 15 minutes twice (an environment problem unrelated to the product).
if [ "${RECON_SCENARIO:-install}" = adopt ]; then
  prep apt-get install -y -q -o DPkg::Lock::Timeout=300 --no-install-recommends python3 iproute2 ca-certificates
  exit 0
fi
prep apt-get -y -q -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confold upgrade
# a mirror can serve an index that is a moment ahead of its pool (HTTP 404 on a security package): refresh and upgrade once more
prep apt-get update -q
prep apt-get -y -q -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confold upgrade  # start from an up-to-date host: the installer refuses to upgrade other packages
prep apt-get install -y -q -o DPkg::Lock::Timeout=300 --no-install-recommends python3 iproute2 ca-certificates
# Evidence for the log: what the package manager says about holds, and bring up to date any package the Unbound closure would otherwise
# have to upgrade (the installer refuses to upgrade anything on its own; a host must be current, or an operator must do it first).
echo "== holds: $(apt-mark showhold | tr '\n' ' ')"
up=$(apt-get -s install --no-install-recommends unbound unbound-anchor dns-root-data 2>/dev/null | awk '/^Inst / && /\[/ {print $2}')
if [ -n "$up" ]; then echo "== host prep: upgrading $up"; prep apt-get -y -q -o DPkg::Lock::Timeout=300 install --only-upgrade $up; apt-cache policy $up | head -12; fi
exit 0
