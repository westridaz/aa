#!/usr/bin/env bash
# R6.3 C8 combined acceptance (GAP-3, GAP-1, GAP-2). PREPARED, NOT RUN LIVE. Runs on a disposable GitHub-hosted ubuntu-24.04 runner (Docker, QEMU/KVM).
# The managers are the PINNED published images (by digest); the host under test is ONE disposable Ubuntu 24.04 QEMU guest (own kernel, own systemd, real reboot).
# Usage (repository root, runner user with sudo): c8-image.sh <old-image@sha256:...> <new-image@sha256:...> <ubuntu-24.04-cloud-image-url>
set -uo pipefail
OLD=$1; NEW=$2; URL=$3
MODE=${C8_MODE:-combined}; export C8_MODE=$MODE          # combined (default) or gap2-clean: ONLY GAP-2, on a freshly provisioned guest, with the candidate image alone
[ "$MODE" = combined ] || [ "$MODE" = gap2-clean ] || { echo "REFUSED: unknown C8_MODE $MODE"; exit 2; }
repo=$PWD; T=${RUNNER_TEMP:-/tmp}; W=$T/c8; mkdir -p "$W/data" "$W/vm"
live=$repo/docs/design/live-test/c8-image
export C8_DIR=$W C8_DATA=$W/data C8_API=http://127.0.0.1:8000 C8_OLD_IMAGE=$OLD C8_NEW_IMAGE=$NEW
export C8_ADMIN_PW="C8-admin-Passw0rd-$(openssl rand -hex 4)"           # throwaway, local to this runner
rc=0; declare -A PH
passed() { python3 -c "import json,sys;sys.exit(0 if json.load(open('$W/state.json')).get('passed',{}).get(sys.argv[1]) else 1)" "$1" 2>/dev/null; }
red() { python3 "$live/c8_run.py" redact; }        # replaces the enrolment token (kept only in state.json) in anything printed
die() { echo "FAIL (setup, blocking, nothing further was run): $*"; echo "RESULT: FAILED: setup: $*"; exit 1; }
need() { [[ "$1" == *@sha256:* ]] || { echo "REFUSED: image must be pinned by digest: $1"; exit 2; }; }
need "$OLD"; need "$NEW"

echo "== harness self-tests (stdlib only; they must pass before anything runs)"
( cd "$live" && env -u C8_MODE python3 -m unittest -v test_c8_lib test_c8_correction test_c8_flows test_c8_phases_sim 2>&1 | tail -n 4 ) || { echo "harness self-tests FAILED: nothing was run"; exit 1; }

echo "== images (pinned by digest; identities are judged by the verify-images phase, not just printed)"
echo "$GITHUB_TOKEN" | docker login ghcr.io -u "${GITHUB_ACTOR:-runner}" --password-stdin >/dev/null 2>&1 || echo "(no registry login; pulling anonymously; a failed pull below is blocking)"
for k in $([ "$MODE" = gap2-clean ] && echo new || echo old new); do
  [ "$k" = old ] && img=$OLD || img=$NEW
  docker pull -q "$img" >/dev/null || die "cannot pull $img"
  docker image inspect "$img" > "$W/inspect-$k.json" || die "cannot inspect $img"
  echo "image $k $img  id=$(docker image inspect --format '{{.Id}}' "$img")  created=$(docker image inspect --format '{{.Created}}' "$img")"
  cid=$(docker create "$img") || die "cannot create a container from $img"
  docker cp "$cid:/app/agent-bin/manifest.json" "$W/manifest-$k.json" || die "no agent manifest in the $k image"
  docker rm "$cid" >/dev/null
done

# cryptography is installed and VERIFIED before any key is generated (the earlier order generated keys first, with the library possibly missing)
python3 -c "import cryptography.fernet" 2>/dev/null || pip install -q --break-system-packages cryptography >/dev/null 2>&1 || pip install -q cryptography >/dev/null 2>&1
python3 -c "import cryptography.fernet" || die "the cryptography package is not importable (it is needed for the manager's Fernet key)"
python3 - > "$W/keys.env" <<'P' || die "key generation failed"
import os
from cryptography.fernet import Fernet
print("SECRET_KEY=" + os.urandom(32).hex()); print("FERNET_KEY=" + Fernet.generate_key().decode())
P
grep -qE '^SECRET_KEY=[0-9a-f]{64}$' "$W/keys.env" && grep -qE '^FERNET_KEY=.{44}$' "$W/keys.env" || die "keys.env does not hold a SECRET_KEY and a FERNET_KEY"

start_mgr() {   # $1 image
  docker rm -f c8mgr >/dev/null 2>&1
  docker run -d --name c8mgr --network host -v "$W/data:/data" --env-file "$W/keys.env" \
    -e ADMIN_USERNAME=admin -e ADMIN_PASSWORD="$C8_ADMIN_PW" -e PUBLIC_BASE_URL=http://10.0.2.2:8000 -e SYNC_INTERVAL_SECONDS=30 \
    -e AGENT_AUTO_UPDATE=false "$1" >/dev/null   # no automatic agent update (it raced the manual one in run 50650340014); normal background reconciliation stays on
  [ "$(docker exec c8mgr printenv AGENT_AUTO_UPDATE 2>/dev/null)" = false ] || { echo "FAIL: AGENT_AUTO_UPDATE=false is not set in the manager container"; return 1; }
  for i in $(seq 1 60); do curl -fsS http://127.0.0.1:8000/api/health >/dev/null 2>&1 && return 0; sleep 2; done
  echo "FAIL: manager $1 did not become healthy"; docker logs c8mgr 2>&1 | tail -n 30; return 1
}
migrate_db() {   # $1 candidate image. The image's OWN database initialisation and migration (app.database.init_db: create_all, _ensure_columns, _backfill_zone_ids) run against the
                 # disposable database with NO network and BEFORE any manager process, background reconciliation or sync exists; the result is then verified by gap3-verify.
  docker rm -f c8mig >/dev/null 2>&1
  docker run --rm --name c8mig --network none -v "$W/data:/data" --env-file "$W/keys.env" -e ADMIN_USERNAME=admin -e ADMIN_PASSWORD="$C8_ADMIN_PW" \
    -e PUBLIC_BASE_URL=http://10.0.2.2:8000 "$1" python -c "from app.database import init_db; init_db(); print('init_db: migration complete')" 2>&1 | tail -n 5
  local mrc=${PIPESTATUS[0]}
  sudo chown -R "$(id -u):$(id -g)" "$W/data"
  [ "$mrc" = 0 ] || { echo "FAIL: the candidate image's database initialisation exited $mrc"; return 1; }
}
stop_mgr() { docker stop -t 30 c8mgr >/dev/null 2>&1; sudo chown -R "$(id -u):$(id -g)" "$W/data"; }
phase() {       # $1 name; records the result, never aborts the run silently. The python side refuses to run (and changes nothing) unless its prerequisite phases passed.
  echo "=================== phase $1"; timeout -k 30 "${2:-1800}" python3 "$live/c8_run.py" "$1" 2>&1; PH[$1]=$?; [ "${PH[$1]}" = 0 ] || rc=1
}
require() {     # a host or container mutation that sits between phases is SKIPPED loudly, never silently
  for p in "$@"; do passed "$p" || { echo "FAIL: prerequisite phase '$p' did not pass: the following step is not run"; rc=1; return 1; }; done
}

# ----------------------------------------------------------------------------------------------------------------- the guest (same recipe as recon-qemu.sh)
cd "$W/vm"
sudo apt-get update -q >/dev/null || die "apt-get update failed on the runner"
sudo apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils cloud-image-utils openssh-client >/dev/null || die "cannot install the QEMU packages on the runner"
command -v qemu-system-x86_64 >/dev/null && command -v qemu-img >/dev/null && command -v cloud-localds >/dev/null || die "QEMU tools are not present after installation"
if [ -e /dev/kvm ]; then
  echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' | sudo tee /etc/udev/rules.d/99-kvm4all.rules >/dev/null
  sudo udevadm control --reload-rules; sudo udevadm trigger --name-match=kvm || true; accel="-enable-kvm -cpu host"
else accel="-cpu max"; echo "NO KVM: TCG emulation (slow)"; fi
curl -fsSL --retry 3 -o base.img "$URL" || die "cannot download the guest cloud image"
qemu-img create -f qcow2 -F qcow2 -b "$PWD/base.img" disk.qcow2 14G >/dev/null || die "cannot create the guest disk"
ssh-keygen -q -t ed25519 -N '' -f key || die "ssh-keygen failed"
cat > user-data <<UD
#cloud-config
users:
  - name: tester
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys: ["$(cat key.pub)"]
ssh_pwauth: false
UD
echo "instance-id: c8" > meta-data; cloud-localds seed.img user-data meta-data || die "cannot build the cloud-init seed image"
boot() { qemu-system-x86_64 $accel -m 3072 -smp 2 -daemonize -display none -serial file:"$W/vm/console.log" -pidfile "$W/vm/qemu.pid" \
  -drive file=disk.qcow2,if=virtio -drive file=seed.img,format=raw,if=virtio -netdev user,id=n0,hostfwd=tcp::2222-:22,hostfwd=tcp::18443-:18443 -device virtio-net-pci,netdev=n0; }
SSHO="-i $W/vm/key -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR"
ssh_() { ssh $SSHO tester@127.0.0.1 "$@"; }
wait_ssh() { for i in $(seq 1 120); do ssh_ true 2>/dev/null && return 0; sleep 5; done; echo "guest did not come up"; tail -n 50 "$W/vm/console.log"; return 1; }
export C8_SSH="ssh $SSHO tester@127.0.0.1"
boot || die "QEMU did not start"; wait_ssh || die "the guest did not accept ssh"; ssh_ 'cloud-init status --wait >/dev/null 2>&1; cloud-init status | grep -qE "status: (degraded )?done"' || die "cloud-init did not finish cleanly on the guest"
echo "== guest: $(ssh_ '. /etc/os-release; echo $PRETTY_NAME; uname -r; ps -p 1 -o comm=' | tr '\n' ' ')"
ssh_ "sudo RECON_SCENARIO=install bash -s" < "$repo/docs/design/live-test/reconcile/recon-prep.sh" || die "the guest preparation script (recon-prep.sh) failed"
ssh_ "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends bind9-dnsutils curl openssl >/dev/null" || die "cannot install the guest tools (dnsutils, curl, openssl)"
ssh_ 'command -v dig && command -v curl && command -v openssl && command -v systemctl' >/dev/null || die "a guest tool is missing after installation"

# ----------------------------------------------------------------------------------------------------------------- the images are what we think they are, before anything is mutated
phase verify-images 120
if [ "$MODE" = gap2-clean ]; then
# ----------------------------------------------------------------------------------------------------------------- the focused GAP-2 run: a fresh guest that never hosted a managed Unbound, the candidate manager and its stamped agent only
  if require verify-images && start_mgr "$NEW"; then
    phase gap2-seed 300
    if require gap2-seed; then
      tok=$(python3 -c "import json;print(json.load(open('$W/state.json'))['token'])"); echo "::add-mask::$tok"
      echo "== enrol the fresh guest with the candidate manager's own one-line install command (the command and its token are not printed)"
      python3 -c "import json;print(json.load(open('$W/state.json'))['command'])" | ssh_ 'bash -s' > "$W/enrol.log" 2>&1; enrol_rc=$?
      red < "$W/enrol.log" | tail -n 15; rm -f "$W/enrol.log"
      if [ "$enrol_rc" = 0 ]; then phase gap2-provision 3000; else echo "FAIL: the enrolment command failed on the guest (exit $enrol_rc): nothing further is run"; rc=1; fi
    fi
  fi
  if require gap2-provision; then phase gap2-fixture 1800; fi
  if require gap2-fixture; then phase gap2 3600; fi
else
# ----------------------------------------------------------------------------------------------------------------- GAP-3 part 1: the EARLIER release, synthetic data, real provisioning
if require verify-images && start_mgr "$OLD"; then
  phase gap3-seed 300
  if require gap3-seed; then
    tok=$(python3 -c "import json;print(json.load(open('$W/state.json'))['token'])"); echo "::add-mask::$tok"
    echo "== enrol the guest with the earlier manager's own one-line install command (the command and its token are not printed)"
    python3 -c "import json;print(json.load(open('$W/state.json'))['command'])" | ssh_ 'bash -s' > "$W/enrol.log" 2>&1; enrol_rc=$?
    red < "$W/enrol.log" | tail -n 15; rm -f "$W/enrol.log"
    if [ "$enrol_rc" = 0 ]; then phase wait-provisioned 3000; else echo "FAIL: the enrolment command failed on the guest (exit $enrol_rc): nothing further is run"; rc=1; fi
  fi
fi
stop_mgr
if require wait-provisioned; then phase gap3-backup 300; fi
# ----------------------------------------------------------------------------------------------------------------- GAP-3 part 2: the CANDIDATE on the same data
# the candidate's own migration runs first, with no manager running; gap3-verify judges the migrated database; only then is the candidate started normally
if require gap3-backup && migrate_db "$NEW"; then
  phase gap3-verify 300
  if require gap3-verify && start_mgr "$NEW"; then phase gap3-live 1500; fi
fi
# ----------------------------------------------------------------------------------------------------------------- GAP-1: plain DNS lifecycle with the candidate image, background loop, real reboot
# (the unbound remote-control configuration is NOT touched: OR-1 stays outstanding)
if require gap3-verify gap3-live; then
  phase chain-install 2400
  if require chain-install; then phase chain-config-and-stability 1500; fi
  if require chain-config-and-stability; then
    phase mark-reboot 120
    if require mark-reboot; then
      echo "================= reboot the guest for real"; ssh_ "sudo systemctl reboot" || true; sleep 30
      if wait_ssh; then phase chain-after-reboot 3000; else echo "FAIL: the guest did not come back after the reboot"; rc=1; fi
    fi
  fi
  if require chain-after-reboot; then phase chain-uninstall 1800; fi
fi
# ----------------------------------------------------------------------------------------------------------------- GAP-2: separately prepared operator-owned Unbound
if require chain-uninstall; then phase gap2-fixture 1800; fi
if require gap2-fixture; then phase gap2 3600; fi
fi

# ----------------------------------------------------------------------------------------------------------------- evidence (no key material exists on this VM)
echo "=================== evidence (the enrolment token is redacted)"
docker logs c8mgr 2>&1 | red | tail -n 80 | cut -c1-300
ssh_ "sudo journalctl -u adguard-admin-agent --no-pager | tail -n 80" | red | cut -c1-300
echo "=================== evidence: unbound on the guest (journal and process state)"
ssh_ "sudo journalctl -u unbound --no-pager | tail -n 40; systemctl is-active unbound; ls -la /etc/unbound/unbound.conf.d/; ss -H -lntup | grep -i unbound" 2>&1 | cut -c1-300
ssh_ "sudo cat /var/log/apt/history.log" | cut -c1-300 | tail -n 60
stop_mgr; ssh_ "sudo shutdown -h now" || true
echo "=================== phase results"; for p in "${!PH[@]}"; do echo "PHASE $p rc=${PH[$p]}"; done | sort
echo "=================== verdict (every mandatory phase must have passed; a phase that never ran counts as missing)"
python3 "$live/c8_run.py" finalize || rc=1
[ "$rc" = 0 ] || echo "RESULT: FAILED (at least one phase failed, was skipped or is missing)"
exit $rc
