#!/usr/bin/env bash
# R6.3 C6 combined live acceptance on a DISPOSABLE GitHub-hosted runner VM (real kernel, real systemd). PREPARED, NOT RUN.
# Real manager code -> real stamped agent -> real managed Unbound (installed by the agent from the distribution packages) -> real AdGuard Home (pinned release).
# SYNTHETIC certificates only. Usage: c6-native.sh <agent-binary> <AdGuardHome-binary> ; from the repository root as the runner user (sudo is available).
set -uo pipefail
bin=$(readlink -f "$1"); agh=$(readlink -f "$2"); repo=$PWD
T=${RUNNER_TEMP:-/tmp}
export C5_AGH_BIN="$agh" RECON_DIR=$T/recon RECON_MODE=local RECON_AGENT_PORT=8443 RECON_ENROLL_HOST=127.0.0.1 C6_DIR=$T/c6
C6=$C6_DIR; mkdir -p "$C6" "$RECON_DIR" "$T/c5"
live=$repo/docs/design/live-test/c6-dot; c5live=$repo/docs/design/live-test/c5-upstream; recon=$repo/docs/design/live-test/reconcile
sudo RECON_SCENARIO=install bash "$recon/recon-prep.sh"
sudo install -m 0755 "$bin" /usr/local/bin/adguard-admin-agent
echo "== host: $(. /etc/os-release; echo "$PRETTY_NAME") $(uname -m), kernel $(uname -r), init $(ps -p 1 -o comm=)"
echo "== agent: $(/usr/local/bin/adguard-admin-agent version 2>&1 | head -2 | tr '\n' ' ') sha256 $(sha256sum /usr/local/bin/adguard-admin-agent | cut -c1-64)"
echo "== AdGuard Home: $("$agh" --version 2>&1 | head -1) sha256 $(sha256sum "$agh" | cut -c1-64)"
echo "== before: listeners on 53 5335 8535 853 443"; sudo ss -H -lntup | grep -E ':(53|5335|8535|853|443|3000) ' || echo "(none)"

echo "== harness self-tests (stdlib only; they must pass before anything touches this VM)"
( cd "$live" && python3 -m unittest -v test_c6_helpers 2>&1 | tail -n 5 ) || { echo "harness self-tests FAILED: nothing was run"; exit 1; }
echo "== VM SETUP (a test fixture of THIS disposable VM, not product behaviour): synthetic CA in this VM's system trust store, the test name mapped to loopback"
sudo apt-get install -y -q --no-install-recommends bind9-dnsutils openssl > /dev/null 2>&1 || true
python3 "$live/c6_pki.py" init "$C6/pki" || exit 1
sudo install -m 0644 "$C6/pki/ca.pem" /usr/local/share/ca-certificates/c6-synthetic-ca.crt && sudo update-ca-certificates 2>&1 | tail -1
echo "127.0.0.1 unbound.c6.test" | sudo tee -a /etc/hosts > /dev/null
echo '{"mode":"loopback"}' > "$C6/bootstrap.ctl"
nohup python3 "$live/bootstrap_dns.py" unbound.c6.test "$C6/bootstrap.ctl" > "$C6/bootstrap.out" 2>&1 &
# AdGuard Home and the agent read the system trust store when they START, so everything above comes first.
python3 "$c5live/agh-start.py" "$agh" "$T/c5/agh" "c5-agh-Passw0rd-123" || exit 1
cd "$repo/backend"; rc=0
for ph in setup install; do
  echo "=================== recon_live $ph"
  timeout -k 30 1500 python3 "$recon/recon_live.py" "$ph" || { rc=1; break; }
done
if [ "$rc" = 0 ]; then
  echo "== operator step on this disposable VM (the same as C5): the distribution's remote-control.conf says control-enable: yes; the product does not change it"
  sudo sed -i 's/^\([[:space:]]*control-enable:\).*/\1 no/' /etc/unbound/unbound.conf.d/remote-control.conf
  sudo systemctl restart unbound; sleep 2
  sudo grep -rn "control-enable" /etc/unbound/ || true; sudo unbound-checkconf > /dev/null && echo "unbound-checkconf: ok"
  echo "=================== c6 prepare"; timeout -k 30 300 python3 "$live/c6_live.py" prepare || rc=1
  echo "=================== c6 steps 0-15"; timeout -k 60 8400 python3 "$live/c6_live.py" steps || rc=1
fi
echo "=================== evidence"
sudo journalctl -u adguard-admin-agent --no-pager > "$C6/agent.journal" 2>&1
sudo journalctl -u unbound --no-pager > "$C6/unbound.journal" 2>&1
sudo journalctl -u c5-agh --no-pager > "$C6/agh.journal" 2>&1
echo "---- agent journal: every certificate and unbound_dot line of this run"; grep -aE "certificate|unbound_dot|listening on" "$C6/agent.journal" | cut -c1-400
echo "---- agent journal (tail)"; tail -n 40 "$C6/agent.journal" | cut -c1-300
echo "---- unbound journal (tail)"; tail -n 25 "$C6/unbound.journal" | cut -c1-300
echo "---- AdGuard Home journal (tail)"; tail -n 20 "$C6/agh.journal" | cut -c1-300
echo "---- certificate store and drop-in directory (names only; no key is printed)"; sudo ls -la /var/lib/adguard-admin-agent/certs /etc/unbound/unbound.conf.d 2>&1 | head -30
sudo find "$C6/pki" -name 'privkey.pem' -delete; sudo rm -f "$C6/pki/ca.key"        # the synthetic keys never leave the VM and are not kept
exit $rc
