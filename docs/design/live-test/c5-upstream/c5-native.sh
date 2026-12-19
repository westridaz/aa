#!/usr/bin/env bash
# R6.3 C5 / C5-R2 focused live acceptance on a DISPOSABLE GitHub-hosted runner VM (real kernel, real systemd).
# Real manager code -> real stamped agent -> real managed Unbound (installed by the agent from the distribution packages) -> real AdGuard Home (pinned release).
# Usage: c5-native.sh <agent-binary> <AdGuardHome-binary> ; from the repository root as the runner user (sudo is available).
set -uo pipefail
bin=$(readlink -f "$1"); agh=$(readlink -f "$2"); repo=$PWD
T=${RUNNER_TEMP:-/tmp}
export C5_AGH_BIN="$agh" RECON_DIR=$T/recon RECON_MODE=local RECON_AGENT_PORT=8443 RECON_ENROLL_HOST=127.0.0.1
C5=$T/c5; mkdir -p "$C5" "$RECON_DIR"
live=$repo/docs/design/live-test/c5-upstream; recon=$repo/docs/design/live-test/reconcile
sudo RECON_SCENARIO=install bash "$recon/recon-prep.sh"
sudo install -m 0755 "$bin" /usr/local/bin/adguard-admin-agent
echo "== host: $(. /etc/os-release; echo "$PRETTY_NAME") $(uname -m), kernel $(uname -r), init $(ps -p 1 -o comm=)"
echo "== agent: $(/usr/local/bin/adguard-admin-agent version 2>&1 | head -2 | tr '\n' ' ') sha256 $(sha256sum /usr/local/bin/adguard-admin-agent | cut -c1-64)"
echo "== AdGuard Home: $("$agh" --version 2>&1 | head -1) sha256 $(sha256sum "$agh" | cut -c1-64)"
echo "== before: port 53 / 5335 listeners"; sudo ss -H -lntup | grep -E ':(53|5335|3000|3001) ' || echo "(none on 53 5335 3000 3001)"
python3 "$live/agh-start.py" "$agh" "$C5/agh" "c5-agh-Passw0rd-123" || exit 1
echo '{"dns_config":"pass"}' > "$C5/proxy.ctl"; : > "$C5/proxy.log"
nohup python3 "$live/proxy.py" 3001 3000 "$C5/proxy.ctl" "$C5/proxy.log" > "$C5/proxy.out" 2>&1 &
sleep 1
cd "$repo/backend"; rc=0
for ph in setup install; do
  echo "=================== recon_live $ph"
  timeout -k 30 1500 python3 "$recon/recon_live.py" "$ph" || { rc=1; break; }
done
if [ "$rc" = 0 ]; then
  echo "== FINDING (first live run): the distribution's remote-control.conf says control-enable: yes and is read after the managed file, so the agent (correctly) refuses to call the forwarding evidence complete."
  echo "== before the operator step:"; sudo grep -rn "control-enable" /etc/unbound/ || true
  echo "== operator step on this disposable VM: control-enable: no in remote-control.conf, then restart Unbound (the process must be newer than the file)"
  sudo sed -i 's/^\([[:space:]]*control-enable:\).*/\1 no/' /etc/unbound/unbound.conf.d/remote-control.conf
  sudo systemctl restart unbound; sleep 2
  echo "== after:"; sudo grep -rn "control-enable" /etc/unbound/ || true; sudo unbound-checkconf >/dev/null && echo "unbound-checkconf: ok"
  echo "=================== c5 prepare"; timeout -k 30 300 python3 "$live/c5_live.py" prepare || rc=1
  echo "=================== c5 steps 0-12b"; timeout -k 60 2400 python3 "$live/c5_live.py" steps || rc=1
  echo "=================== c5 step 13: a manager that is killed while the write is in flight"
  python3 "$live/c5_live.py" hold-apply > "$C5/hold.log" 2>&1 &
  pid=$!
  for i in $(seq 1 90); do grep -q '"mode": "delay"' "$C5/proxy.log" 2>/dev/null && break; sleep 1; done
  grep '"mode": "delay"' "$C5/proxy.log" | tail -1
  sleep 2
  echo "== killing the manager process (SIGKILL) $(date -u +%T) while its write is waiting for AdGuard Home's answer"
  kill -9 "$pid"; wait "$pid" 2>/dev/null; cat "$C5/hold.log"
  timeout -k 60 900 python3 "$live/c5_live.py" after-restart || rc=1
fi
echo "=================== evidence"
sudo cp "$C5/proxy.log" "$C5/agh/AdGuardHome.yaml" "$T/recon/state.json" "$C5/" 2>/dev/null
sudo journalctl -u adguard-admin-agent --no-pager > "$C5/agent.journal" 2>&1
sudo journalctl -u unbound --no-pager > "$C5/unbound.journal" 2>&1
sudo journalctl -u c5-agh --no-pager > "$C5/agh.journal" 2>&1
echo "---- agent journal (tail)"; tail -n 25 "$C5/agent.journal" | cut -c1-300
echo "---- AdGuard Home journal (tail)"; tail -n 25 "$C5/agh.journal" | cut -c1-300
echo "---- proxy log: every dns_config request (time, mode, relayed, status)"; grep '/control/dns_config' "$C5/proxy.log" | python3 -c "import sys,json;[print(json.dumps({k:d.get(k) for k in ('t','method','mode','relayed','status')})) for d in map(json.loads,sys.stdin)]"
sudo chmod -R a+r "$C5" 2>/dev/null
echo "proxy.log: $(wc -l < "$C5/proxy.log") requests, $(grep -c '/control/dns_config' "$C5/proxy.log") to /control/dns_config"
exit $rc
