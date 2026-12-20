#!/usr/bin/env bash
# R6.3 C7 focused live acceptance on a DISPOSABLE GitHub-hosted runner VM (real kernel, real systemd, real apt/dpkg). PREPARED, NOT RUN.
# Real manager code -> real stamped agent -> real managed Unbound (installed by the agent from the distribution packages) -> real AdGuard Home (pinned release),
# plus a LOCAL apt repository of the distribution's own Unbound packages repackaged under other versions (a fixture of this VM; see c7_repo.py).
# Usage: c7-native.sh <agent-binary> <AdGuardHome-binary> ; from the repository root as the runner user (sudo is available).
set -uo pipefail
bin=$(readlink -f "$1"); agh=$(readlink -f "$2"); repo=$PWD
T=${RUNNER_TEMP:-/tmp}
export C5_AGH_BIN="$agh" RECON_DIR=$T/recon RECON_MODE=local RECON_AGENT_PORT=8443 RECON_ENROLL_HOST=127.0.0.1 C7_DIR=$T/c7
C7=$C7_DIR; mkdir -p "$C7" "$RECON_DIR" "$T/c5"
live=$repo/docs/design/live-test/c7-life; c5live=$repo/docs/design/live-test/c5-upstream; recon=$repo/docs/design/live-test/reconcile
sudo RECON_SCENARIO=install bash "$recon/recon-prep.sh"
sudo install -m 0755 "$bin" /usr/local/bin/adguard-admin-agent
echo "== host: $(. /etc/os-release; echo "$PRETTY_NAME") $(uname -m), kernel $(uname -r), init $(ps -p 1 -o comm=)"
echo "== agent: $(/usr/local/bin/adguard-admin-agent version 2>&1 | head -2 | tr '\n' ' ') sha256 $(sha256sum /usr/local/bin/adguard-admin-agent | cut -c1-64)"
echo "== AdGuard Home: $("$agh" --version 2>&1 | head -1) sha256 $(sha256sum "$agh" | cut -c1-64)"
echo "== before: listeners on 53 5335 8535"; sudo ss -H -lntup | grep -E ':(53|5335|8535|3000) ' || echo "(none)"
echo "== harness self-tests (stdlib only; they must pass before anything touches this VM)"
( cd "$live" && python3 -m unittest -v test_c7_helpers test_c7_steps_sim 2>&1 | tail -n 5 ) || { echo "harness self-tests FAILED: nothing was run"; exit 1; }
sudo apt-get install -y -q --no-install-recommends dpkg-dev bind9-dnsutils openssl > /dev/null 2>&1 || true
python3 "$c5live/agh-start.py" "$agh" "$T/c5/agh" "c5-agh-Passw0rd-123" || exit 1
cd "$repo/backend"; rc=0
for ph in setup install; do
  echo "=================== recon_live $ph"
  timeout -k 30 1500 python3 "$recon/recon_live.py" "$ph" || { rc=1; break; }
done
if [ "$rc" = 0 ]; then
  echo "== operator step on this disposable VM (the same as C5/C6): the distribution's remote-control.conf says control-enable: yes; the product does not change it"
  sudo sed -i 's/^\([[:space:]]*control-enable:\).*/\1 no/' /etc/unbound/unbound.conf.d/remote-control.conf
  sudo systemctl restart unbound; sleep 2
  echo "=================== c7 prepare"; timeout -k 30 300 python3 "$live/c7_live.py" prepare || rc=1
  if [ "${C7_MODE:-full}" = uninstall ]; then
    echo "=================== c7 focused uninstall (mode uninstall: start health, AdGuard Home evidence and withdrawal, the uninstall, the never-touched checks)"
    timeout -k 60 1800 python3 "$live/c7_live.py" uninstall || rc=1
  else
    echo "=================== c7 steps"; timeout -k 60 5400 python3 "$live/c7_live.py" steps || rc=1
  fi
fi
echo "=================== evidence"
sudo journalctl -u adguard-admin-agent --no-pager > "$C7/agent.journal" 2>&1
sudo journalctl -u unbound --no-pager > "$C7/unbound.journal" 2>&1
echo "---- /var/log/apt/history.log (every package transaction of this run, written by apt itself)"; sudo cat /var/log/apt/history.log | cut -c1-400
echo "---- /var/log/dpkg.log (tail)"; sudo tail -n 60 /var/log/dpkg.log | cut -c1-300
echo "---- agent journal (tail)"; tail -n 60 "$C7/agent.journal" | cut -c1-300
echo "---- unbound journal (tail)"; tail -n 25 "$C7/unbound.journal" | cut -c1-300
echo "---- the agent's operation records (names and outcomes; no key material exists on this VM)"
sudo bash -c 'for f in /var/lib/adguard-admin-agent/unbound/lifeops/*.json; do case "$f" in *.inventory.json) continue;; esac; echo "$f"; python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print({k:d.get(k) for k in (\"kind\",\"phase\",\"outcome\",\"detail\",\"backup_dir\",\"record_problem\")})" "$f"; done' 2>&1 | cut -c1-500
echo "---- the agent's state directory (the unbound role keeps its records under /var/lib/adguard-admin-agent/unbound)"
sudo find /var/lib/adguard-admin-agent/unbound -maxdepth 3 -printf '%y %p\n' 2>&1 | head -n 60
exit $rc
