#!/usr/bin/env bash
# R6.3 C8 combined acceptance (GAP-3, GAP-1, GAP-2). PREPARED, NOT RUN LIVE. Runs on a disposable GitHub-hosted ubuntu-24.04 runner (Docker, QEMU/KVM).
# The managers are the PINNED published images (by digest); the host under test is ONE disposable Ubuntu 24.04 QEMU guest (own kernel, own systemd, real reboot).
# Usage (repository root, runner user with sudo): c8-image.sh <old-image@sha256:...> <new-image@sha256:...> <ubuntu-24.04-cloud-image-url>
set -uo pipefail
OLD=$1; NEW=$2; URL=$3
repo=$PWD; T=${RUNNER_TEMP:-/tmp}; W=$T/c8; mkdir -p "$W/data" "$W/vm"
live=$repo/docs/design/live-test/c8-image
export C8_DIR=$W C8_DATA=$W/data C8_API=http://127.0.0.1:8000 C8_OLD_IMAGE=$OLD C8_NEW_IMAGE=$NEW
export C8_ADMIN_PW="C8-admin-Passw0rd-$(openssl rand -hex 4)"           # throwaway, local to this runner
rc=0; declare -A PH
need() { [[ "$1" == *@sha256:* ]] || { echo "REFUSED: image must be pinned by digest: $1"; exit 2; }; }
need "$OLD"; need "$NEW"

echo "== harness self-tests (stdlib only; they must pass before anything runs)"
( cd "$live" && python3 -m unittest -v test_c8_lib 2>&1 | tail -n 4 ) || { echo "harness self-tests FAILED: nothing was run"; exit 1; }

echo "== images (pinned by digest)"
echo "$GITHUB_TOKEN" | docker login ghcr.io -u "${GITHUB_ACTOR:-runner}" --password-stdin >/dev/null 2>&1 || echo "(no registry login; pulling anonymously)"
for img in "$OLD" "$NEW"; do
  docker pull -q "$img" >/dev/null || { echo "FAIL: cannot pull $img"; exit 1; }
  echo "image $img  id=$(docker image inspect --format '{{.Id}}' "$img")  created=$(docker image inspect --format '{{.Created}}' "$img")"
  cid=$(docker create "$img"); docker cp "$cid:/app/agent-bin/manifest.json" "$W/manifest-$(echo "$img" | tail -c 13).json" 2>/dev/null && python3 -c "import json,sys;m=json.load(open(sys.argv[1]));print('  agent manifest:',{k:m.get(k) for k in ('version','commit','tree') if k in m})" "$W/manifest-$(echo "$img" | tail -c 13).json"; docker rm "$cid" >/dev/null
done

python3 - <<'P' > "$W/keys.env"
import os
from cryptography.fernet import Fernet
print("SECRET_KEY=" + os.urandom(32).hex()); print("FERNET_KEY=" + Fernet.generate_key().decode())
P
pip install -q cryptography >/dev/null 2>&1 || true

start_mgr() {   # $1 image
  docker rm -f c8mgr >/dev/null 2>&1
  docker run -d --name c8mgr --network host -v "$W/data:/data" --env-file "$W/keys.env" \
    -e ADMIN_USERNAME=admin -e ADMIN_PASSWORD="$C8_ADMIN_PW" -e PUBLIC_BASE_URL=http://10.0.2.2:8000 -e SYNC_INTERVAL_SECONDS=30 "$1" >/dev/null
  for i in $(seq 1 60); do curl -fsS http://127.0.0.1:8000/api/health >/dev/null 2>&1 && return 0; sleep 2; done
  echo "FAIL: manager $1 did not become healthy"; docker logs c8mgr 2>&1 | tail -n 30; return 1
}
stop_mgr() { docker stop -t 30 c8mgr >/dev/null 2>&1; sudo chown -R "$(id -u):$(id -g)" "$W/data"; }
phase() {       # $1 name; records the result, never aborts the run silently
  echo "=================== phase $1"; timeout -k 30 "${2:-1800}" python3 "$live/c8_run.py" "$1"; PH[$1]=$?; [ "${PH[$1]}" = 0 ] || rc=1
}
require() {     # a dependent phase is SKIPPED loudly (a recorded FAIL), never silently
  for p in "$@"; do [ "${PH[$p]:-9}" = 0 ] || { echo "FAIL: prerequisite phase '$p' did not pass: dependent phases are not run"; rc=1; return 1; }; done
}

# ----------------------------------------------------------------------------------------------------------------- the guest (same recipe as recon-qemu.sh)
cd "$W/vm"
sudo apt-get update -q >/dev/null; sudo apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils cloud-image-utils openssh-client >/dev/null
if [ -e /dev/kvm ]; then
  echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' | sudo tee /etc/udev/rules.d/99-kvm4all.rules >/dev/null
  sudo udevadm control --reload-rules; sudo udevadm trigger --name-match=kvm || true; accel="-enable-kvm -cpu host"
else accel="-cpu max"; echo "NO KVM: TCG emulation (slow)"; fi
curl -fsSL --retry 3 -o base.img "$URL" && qemu-img create -f qcow2 -F qcow2 -b "$PWD/base.img" disk.qcow2 14G >/dev/null || { echo "FAIL: cloud image"; exit 1; }
ssh-keygen -q -t ed25519 -N '' -f key
cat > user-data <<UD
#cloud-config
users:
  - name: tester
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys: ["$(cat key.pub)"]
ssh_pwauth: false
UD
echo "instance-id: c8" > meta-data; cloud-localds seed.img user-data meta-data
boot() { qemu-system-x86_64 $accel -m 3072 -smp 2 -daemonize -display none -serial file:"$W/vm/console.log" -pidfile "$W/vm/qemu.pid" \
  -drive file=disk.qcow2,if=virtio -drive file=seed.img,format=raw,if=virtio -netdev user,id=n0,hostfwd=tcp::2222-:22,hostfwd=tcp::18443-:8443 -device virtio-net-pci,netdev=n0; }
SSHO="-i $W/vm/key -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR"
ssh_() { ssh $SSHO tester@127.0.0.1 "$@"; }
wait_ssh() { for i in $(seq 1 120); do ssh_ true 2>/dev/null && return 0; sleep 5; done; echo "guest did not come up"; tail -n 50 "$W/vm/console.log"; return 1; }
export C8_SSH="ssh $SSHO tester@127.0.0.1"
boot; wait_ssh || exit 1; ssh_ 'cloud-init status --wait >/dev/null 2>&1 || true'
echo "== guest: $(ssh_ '. /etc/os-release; echo $PRETTY_NAME; uname -r; ps -p 1 -o comm=' | tr '\n' ' ')"
ssh_ "sudo RECON_SCENARIO=install bash -s" < "$repo/docs/design/live-test/reconcile/recon-prep.sh"
ssh_ "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends bind9-dnsutils curl openssl >/dev/null"

# ----------------------------------------------------------------------------------------------------------------- GAP-3 part 1: the EARLIER release, synthetic data, real provisioning
start_mgr "$OLD" && phase gap3-seed 300 && {
  cmd=$(python3 -c "import json;print(json.load(open('$W/state.json'))['command'])")
  echo "== enrol the guest with the earlier manager's own one-line install command"; ssh_ "$cmd" 2>&1 | tail -n 15 || true
  phase wait-provisioned 3000; }
stop_mgr
require wait-provisioned && phase gap3-backup 300
# ----------------------------------------------------------------------------------------------------------------- GAP-3 part 2: the CANDIDATE on the same data
if require gap3-backup; then
  start_mgr "$NEW" && { phase gap3-verify 300; phase gap3-live 1500; }
fi
# ----------------------------------------------------------------------------------------------------------------- GAP-1: plain DNS lifecycle with the candidate image, background loop, real reboot
if require gap3-live; then
  ssh_ "sudo sed -i 's/^\([[:space:]]*control-enable:\).*/\1 no/' /etc/unbound/unbound.conf.d/remote-control.conf 2>/dev/null || true"   # not needed without upstream integration; kept inert
  phase chain-install 2400 && phase chain-config-and-stability 1500
  if require chain-config-and-stability; then
    echo "================= reboot the guest for real"; ssh_ "sudo systemctl reboot" || true; sleep 30; wait_ssh && phase chain-after-reboot 1500
  fi
  require chain-after-reboot && phase chain-uninstall 1800
fi
# ----------------------------------------------------------------------------------------------------------------- GAP-2: separately prepared operator-owned Unbound
require chain-uninstall && { phase gap2-fixture 1200 && phase gap2 1800; }

# ----------------------------------------------------------------------------------------------------------------- evidence (no key material exists on this VM)
echo "=================== evidence"
docker logs c8mgr 2>&1 | tail -n 80 | cut -c1-300
ssh_ "sudo journalctl -u adguard-admin-agent --no-pager | tail -n 80" | cut -c1-300
ssh_ "sudo cat /var/log/apt/history.log" | cut -c1-300 | tail -n 60
stop_mgr; ssh_ "sudo shutdown -h now" || true
echo "=================== phase results"; for p in "${!PH[@]}"; do echo "PHASE $p rc=${PH[$p]}"; done | sort
total=0; [ "$rc" = 0 ] && echo "RESULT: ALL PHASES PASSED" || echo "RESULT: FAILED (at least one phase failed or was skipped)"
exit $rc
