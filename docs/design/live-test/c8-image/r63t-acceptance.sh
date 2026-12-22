#!/usr/bin/env bash
# R6.3 TARGETED acceptance of the corrected candidate: agent update leg, B5 (10 Hz capture), OR-1 (managed and operator Unbound), C5 after the planned reboot, L1, B2. ONE run, THREE sequential disposable guests, independent groups.
# Reuses the qualified C8 harness (c8_run.py, c8_lib.py), the C8 guest recipe and the C3 operator fixture; adds only the phases of the r63 profile.
# Runs on a disposable GitHub-hosted ubuntu-24.04 runner (Docker, QEMU/KVM). The managers are the PINNED published images (by digest). No existing host, no firewall, no grant, no certificate.
# Usage (repository root, runner user with sudo): r63t-acceptance.sh <old-image@sha256:...> <candidate-image@sha256:...> <ubuntu-24.04-cloud-image-url> <U|A|B>
# One part per job, run in parallel on separate runners: U = agent update leg; A = provisioning, chain, the ONE planned reboot, OR-1 on the managed Unbound, L1, strict uninstall; B = real IPVS, operator Unbound refusal, B2.
# B5 and C5 are NOT re-run: their evidence (run 50826827083) is reused because the corrected code does not touch those paths.
set -uo pipefail
OLD=$1; NEW=$2; URL=$3
export C8_MODE=r63t
repo=$PWD; T=${RUNNER_TEMP:-/tmp}; W=$T/c8; mkdir -p "$W/data" "$W/vm"
live=$repo/docs/design/live-test/c8-image
export C8_DIR=$W C8_DATA=$W/data C8_API=http://127.0.0.1:8000 C8_OLD_IMAGE=$OLD C8_NEW_IMAGE=$NEW
export C8_AGH_VERSION=${C8_AGH_VERSION:-v1.0.3}
export C8_ADMIN_PW="R63-admin-Passw0rd-$(openssl rand -hex 4)"           # throwaway, local to this runner
rc=0; declare -A PH
passed() { python3 -c "import json,sys;sys.exit(0 if json.load(open('$W/state.json')).get('passed',{}).get(sys.argv[1]) else 1)" "$1" 2>/dev/null; }
red() { python3 "$live/c8_run.py" redact; }
die() { echo "FAIL (setup, blocking, nothing further was run): $*"; echo "RESULT: FAILED: setup: $*"; exit 1; }
need() { [[ "$1" == *@sha256:* ]] || { echo "REFUSED: image must be pinned by digest: $1"; exit 2; }; }
need "$OLD"; need "$NEW"

echo "== harness self-tests (stdlib only; they must pass before anything runs)"
( cd "$live" && env -u C8_MODE python3 -m unittest -v test_c8_lib test_c8_correction test_c8_flows test_c8_phases_sim 2>&1 | tail -n 4 && python3 -m unittest -v test_r63_profile 2>&1 | tail -n 3 && python3 -m unittest -v test_r63_targeted 2>&1 | tail -n 4 ) || { echo "harness self-tests FAILED: nothing was run"; exit 1; }

echo "== images (pinned by digest; identities are judged by the verify-images phase, not just printed)"
echo "$GITHUB_TOKEN" | docker login ghcr.io -u "${GITHUB_ACTOR:-runner}" --password-stdin >/dev/null 2>&1 || echo "(no registry login; pulling anonymously; a failed pull below is blocking)"
for k in old new; do
  [ "$k" = old ] && img=$OLD || img=$NEW
  docker pull -q "$img" >/dev/null || die "cannot pull $img"
  docker image inspect "$img" > "$W/inspect-$k.json" || die "cannot inspect $img"
  echo "image $k $img  id=$(docker image inspect --format '{{.Id}}' "$img")  created=$(docker image inspect --format '{{.Created}}' "$img")"
  cid=$(docker create "$img") || die "cannot create a container from $img"
  docker cp "$cid:/app/agent-bin/manifest.json" "$W/manifest-$k.json" || die "no agent manifest in the $k image"
  docker rm "$cid" >/dev/null
done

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
    -e AGENT_AUTO_UPDATE=false "$1" >/dev/null
  [ "$(docker exec c8mgr printenv AGENT_AUTO_UPDATE 2>/dev/null)" = false ] || { echo "FAIL: AGENT_AUTO_UPDATE=false is not set in the manager container"; return 1; }
  for i in $(seq 1 60); do curl -fsS http://127.0.0.1:8000/api/health >/dev/null 2>&1 && return 0; sleep 2; done
  echo "FAIL: manager $1 did not become healthy"; docker logs c8mgr 2>&1 | tail -n 30; return 1
}
migrate_db() {   # $1 candidate image: its OWN init_db/migration on the disposable database, no network, before any manager process exists
  docker rm -f c8mig >/dev/null 2>&1
  docker run --rm --name c8mig --network none -v "$W/data:/data" --env-file "$W/keys.env" -e ADMIN_USERNAME=admin -e ADMIN_PASSWORD="$C8_ADMIN_PW" \
    -e PUBLIC_BASE_URL=http://10.0.2.2:8000 "$1" python -c "from app.database import init_db; init_db(); print('init_db: migration complete')" 2>&1 | tail -n 5
  local mrc=${PIPESTATUS[0]}
  sudo chown -R "$(id -u):$(id -g)" "$W/data"
  [ "$mrc" = 0 ] || { echo "FAIL: the candidate image's database initialisation exited $mrc"; return 1; }
}
stop_mgr() { docker stop -t 30 c8mgr >/dev/null 2>&1; sudo chown -R "$(id -u):$(id -g)" "$W/data"; }
phase() { echo "=================== phase $1"; timeout -k 30 "${2:-1800}" python3 "$live/c8_run.py" "$1" 2>&1; PH[$1]=$?; [ "${PH[$1]}" = 0 ] || rc=1; }
require() { for p in "$@"; do passed "$p" || { echo "FAIL: prerequisite phase '$p' did not pass: the following step is not run"; rc=1; return 1; }; done; }

# ----------------------------------------------------------------------------------------------------------------- the guests (same recipe as the C8 run)
cd "$W/vm"
sudo apt-get update -q >/dev/null || die "apt-get update failed on the runner"
sudo apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils cloud-image-utils openssh-client >/dev/null || die "cannot install the QEMU packages on the runner"
command -v qemu-system-x86_64 >/dev/null && command -v qemu-img >/dev/null && command -v cloud-localds >/dev/null || die "QEMU tools are not present after installation"
if [ -e /dev/kvm ]; then
  echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' | sudo tee /etc/udev/rules.d/99-kvm4all.rules >/dev/null
  sudo udevadm control --reload-rules; sudo udevadm trigger --name-match=kvm || true; accel="-enable-kvm -cpu host"
else accel="-cpu max"; echo "NO KVM: TCG emulation (slow)"; fi
curl -fsSL --retry 3 -o base.img "$URL" || die "cannot download the guest cloud image"
ssh-keygen -q -t ed25519 -N '' -f key || die "ssh-keygen failed"
newguest() {   # $1 = 1 or 2: a NEW disk from the pristine base image and a new cloud-init instance
  qemu-img create -f qcow2 -F qcow2 -b "$PWD/base.img" disk$1.qcow2 14G >/dev/null || die "cannot create the guest $1 disk"
  cat > user-data <<UD
#cloud-config
users:
  - name: tester
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys: ["$(cat key.pub)"]
ssh_pwauth: false
UD
  echo "instance-id: r63-$1" > meta-data; cloud-localds seed$1.img user-data meta-data || die "cannot build the cloud-init seed image $1"
}
boot() { qemu-system-x86_64 $accel -m 3072 -smp 2 -daemonize -display none -serial file:"$W/vm/console$1.log" -pidfile "$W/vm/qemu.pid" \
  -drive file=disk$1.qcow2,if=virtio -drive file=seed$1.img,format=raw,if=virtio -netdev user,id=n0,hostfwd=tcp::2222-:22,hostfwd=tcp::18443-:18443 -device virtio-net-pci,netdev=n0; }
SSHO="-i $W/vm/key -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR"
ssh_() { ssh $SSHO tester@127.0.0.1 "$@"; }
wait_ssh() { for i in $(seq 1 120); do ssh_ true 2>/dev/null && return 0; sleep 5; done; echo "guest did not come up"; tail -n 50 "$W/vm/console$1.log"; return 1; }
export C8_SSH="ssh $SSHO tester@127.0.0.1"
pin_agh() {   # the SAME AdGuard Home release on every guest of every run: installed from the release archive before the agent is enrolled (the agent then finds the binary and runs its own first-run path)
  local v=$C8_AGH_VERSION base=https://github.com/AdguardTeam/AdGuardHome/releases/download/$C8_AGH_VERSION
  ssh_ "sudo bash -s" <<PIN || die "cannot install the pinned AdGuard Home $v on guest $1"
set -euo pipefail
cd /tmp && curl -fsSL --retry 3 -o agh.tgz $base/AdGuardHome_linux_amd64.tar.gz && curl -fsSL --retry 3 -o agh.sums $base/checksums.txt
want=\$(awk '/AdGuardHome_linux_amd64.tar.gz/{print \$1}' agh.sums | head -n 1); have=\$(sha256sum agh.tgz | cut -d' ' -f1)
echo "pinned AdGuard Home $v: archive sha256 \$have (release checksums.txt: \${want:-none})"
[ -n "\$want" ] && [ "\$want" = "\$have" ]
tar -xzf agh.tgz -C /opt && /opt/AdGuardHome/AdGuardHome -s install >/dev/null 2>&1
/opt/AdGuardHome/AdGuardHome --version | tee /dev/stderr | grep -q "$v"
PIN
}
bringup() {    # $1 guest number
  newguest "$1"; boot "$1" || die "QEMU did not start (guest $1)"; wait_ssh "$1" || die "guest $1 did not accept ssh"
  ssh_ 'cloud-init status --wait >/dev/null 2>&1; cloud-init status | grep -qE "status: (degraded )?done"' || die "cloud-init did not finish cleanly on guest $1"
  echo "== guest $1: $(ssh_ '. /etc/os-release; echo $PRETTY_NAME; uname -r; ps -p 1 -o comm=' | tr '\n' ' ')"
  ssh_ "sudo RECON_SCENARIO=install bash -s" < "$repo/docs/design/live-test/reconcile/recon-prep.sh" || die "the guest preparation script (recon-prep.sh) failed on guest $1"
  ssh_ "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends bind9-dnsutils curl openssl >/dev/null" || die "cannot install the guest tools on guest $1"
  ssh_ 'command -v dig && command -v curl && command -v openssl && command -v systemctl' >/dev/null || die "a guest tool is missing after installation on guest $1"
  pin_agh "$1"
}
enrol() {      # the manager's own one-line install command; the command and its token are never printed
  python3 -c "import json;print(json.load(open('$W/state.json'))['command'])" | ssh_ 'bash -s' > "$W/enrol.log" 2>&1; local r=$?
  red < "$W/enrol.log" | tail -n 15; rm -f "$W/enrol.log"; return $r
}


down_guest() { ssh_ "sudo shutdown -h now" || true; for i in $(seq 1 45); do kill -0 "$(cat "$W/vm/qemu.pid" 2>/dev/null)" 2>/dev/null || break; sleep 2; done
  kill -0 "$(cat "$W/vm/qemu.pid" 2>/dev/null)" 2>/dev/null && { kill "$(cat "$W/vm/qemu.pid")"; sleep 3; }; return 0; }
fresh_manager() { stop_mgr; sudo rm -rf "$W/data"/*; sudo chown -R "$(id -u):$(id -g)" "$W/data"; start_mgr "$NEW"; }
enrol_token() { tok=$(python3 -c "import json;print(json.load(open('$W/state.json'))['token'])"); echo "::add-mask::$tok"; }

PART=${4:?part U, A or B}; export C8_PART=$PART
case "$PART" in U|A|B) ;; *) echo "REFUSED: part must be U, A or B"; exit 2;; esac
echo "################ part $PART (independent job: its own runner, manager and guest)"
phase verify-images 120

# ============================================================== part U: the agent update leg (earlier release, then the corrected candidate)
if [ "$PART" = U ]; then
echo "################ part U"
if true; then
  bringup 1
  echo "== IPVS probe on guest 1 (informational): kernel $(ssh_ uname -r)"
  if start_mgr "$OLD"; then
    phase gap3-seed 300
    if require gap3-seed; then enrol_token; if enrol; then phase wait-provisioned 3000; else echo "FAIL: enrolment failed on guest 1"; rc=1; fi; fi
  fi
  stop_mgr
  if require wait-provisioned; then phase gap3-backup 300; fi
  if require gap3-backup && migrate_db "$NEW"; then
    phase gap3-verify 300
    if require gap3-verify && start_mgr "$NEW"; then phase gap3-live 1500; fi
  fi
  echo "=================== evidence: part U"; docker logs c8mgr 2>&1 | red | tail -n 40 | cut -c1-300
  stop_mgr; down_guest
fi

fi

# ============================================================== part A: B5 capture, managed Unbound, reboot, OR-1, C5, L1, uninstall (fresh guest, corrected agent from the start)
if [ "$PART" = A ]; then
echo "################ part A"
if require verify-images && fresh_manager; then
  bringup 2
  phase a-seed 300
  if require a-seed; then
    enrol_token
    if enrol; then phase a-provision 3000; else echo "FAIL: enrolment failed on guest A"; rc=1; fi
  fi
  if require a-provision; then phase chain-install 2400; fi
  if require chain-install; then phase chain-config-and-stability 1500; fi
  if require chain-config-and-stability; then
    phase mark-reboot 120
    if require mark-reboot; then
      echo "================= the ONE planned reboot of guest A (before the C5 preview)"; ssh_ "sudo systemctl reboot" || true; sleep 30
      if wait_ssh 2; then phase chain-after-reboot 3000; else echo "FAIL: guest A did not come back"; rc=1; fi
    fi
  fi
  if require chain-after-reboot; then phase or1-managed 2400; fi
  if require a-provision; then phase release-lock 2400; fi
  if require chain-install; then phase chain-uninstall 1800; fi
  echo "=================== evidence: part A"; docker logs c8mgr 2>&1 | red | tail -n 40 | cut -c1-300
  ssh_ "sudo journalctl -u adguard-admin-agent --no-pager -o short-precise | tail -n 40" | red | cut -c1-300
  down_guest
fi

fi

# ============================================================== part B: real IPVS, operator Unbound (OR-1 explicit zone), B2 (fresh guest)
if [ "$PART" = B ]; then
echo "################ part B"
if require verify-images && fresh_manager; then
  bringup 3
  phase ipvs-gate 3000
  phase b-seed 300
  if require b-seed; then
    enrol_token
    if enrol; then phase b-provision 3000; else echo "FAIL: enrolment failed on guest B"; rc=1; fi
  fi
  if require b-provision; then phase gap2-fixture 1800; fi
  if require gap2-fixture; then phase gap2 3600; fi
  if require gap2; then phase or1 2400; fi
  if require ipvs-gate b-provision; then phase b2-rollback 3600; fi
  if require b2-rollback; then phase b2-reboot 2400; fi
  echo "=================== evidence: part B"; docker logs c8mgr 2>&1 | red | tail -n 40 | cut -c1-300
  ssh_ "sudo journalctl -u adguard-admin-agent --no-pager -o short-precise | tail -n 40; systemctl is-active keepalived unbound AdGuardHome" | red | cut -c1-300
  down_guest
fi
fi

stop_mgr
echo "=================== phase results"; for p in "${!PH[@]}"; do echo "PHASE $p rc=${PH[$p]}"; done | sort
echo "=================== verdict (every mandatory phase must have passed; a phase that never ran counts as missing)"
python3 "$live/c8_run.py" finalize || rc=1
[ "$rc" = 0 ] || echo "RESULT: FAILED (at least one phase failed, was skipped or is missing)"
exit $rc
