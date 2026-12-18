#!/usr/bin/env bash
# Real manager -> real agent -> real Unbound on a GitHub-hosted runner VM (real systemd). No reboot here (see recon-qemu.sh).
# Usage: recon-native.sh <agent-binary> ; run from the repository root as the runner user (sudo is available).
set -uo pipefail
bin=$(readlink -f "$1"); repo=$PWD
export RECON_DIR=${RUNNER_TEMP:-/tmp}/recon RECON_MODE=local RECON_AGENT_PORT=8443 RECON_ENROLL_HOST=127.0.0.1
sudo RECON_SCENARIO="${RECON_SCENARIO:-install}" bash "$repo/docs/design/live-test/reconcile/recon-prep.sh"
sudo install -m 0755 "$bin" /usr/local/bin/adguard-admin-agent
echo "== host: $(. /etc/os-release; echo "$PRETTY_NAME") $(uname -m), kernel $(uname -r), init $(ps -p 1 -o comm=)"
cd "$repo/backend"; rc=0
phases="setup install reconcile recover agent-restart negative reconcile cfg-managed"   # R6.3 C4: the managed configuration lifecycle runs last, on the installation the earlier phases proved
[ "${RECON_SCENARIO:-install}" = adopt ] && phases="setup adopt-fixture adopt cfg-adopted"   # R6.3 C3: the operator's own Unbound is adopted, nothing is installed by the agent
phases=${RECON_PHASES:-$phases}   # R6.3 C4 corrective: a dispatch may name the phases (measurement runs)
for ph in $phases; do
  echo "=================== $ph"
  timeout -k 30 1500 python3 "$repo/docs/design/live-test/reconcile/recon_live.py" "$ph" || rc=1
  [ "$ph" = setup ] && [ "$rc" = 1 ] && break
done
exit $rc
