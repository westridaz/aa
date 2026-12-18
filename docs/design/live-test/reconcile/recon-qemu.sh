#!/usr/bin/env bash
# Real manager (on the runner) -> real agent in a REAL guest (own kernel and systemd) -> real Unbound, then a REAL guest reboot.
# Usage: recon-qemu.sh <name> <image-url> <agent-binary> <repo-dir>   (run from <repo-dir>/backend with the backend dependencies installed)
set -euo pipefail
name=$1; url=$2; bin=$(readlink -f "$3"); repo=$4
w=/tmp/vm-$name; mkdir -p $w; cd $w
sudo apt-get update -q >/dev/null; sudo apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils cloud-image-utils openssh-client >/dev/null
if [ -e /dev/kvm ]; then
  echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' | sudo tee /etc/udev/rules.d/99-kvm4all.rules >/dev/null
  sudo udevadm control --reload-rules; sudo udevadm trigger --name-match=kvm || true
  accel="-enable-kvm -cpu host"
else accel="-cpu max"; echo "NO KVM: TCG emulation (slow)"; fi
curl -fsSL --retry 3 -o base.img "$url"
qemu-img create -f qcow2 -F qcow2 -b $PWD/base.img disk.qcow2 12G >/dev/null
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
echo "instance-id: $name" > meta-data
cloud-localds seed.img user-data meta-data
boot() {
  qemu-system-x86_64 $accel -m 3072 -smp 2 -daemonize -display none -serial file:$w/console.log -pidfile $w/qemu.pid \
    -drive file=disk.qcow2,if=virtio -drive file=seed.img,format=raw,if=virtio \
    -netdev user,id=n0,hostfwd=tcp::2222-:22,hostfwd=tcp::18443-:8443 -device virtio-net-pci,netdev=n0
}
SSHO="-i $w/key -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR"
ssh_() { ssh $SSHO tester@127.0.0.1 "$@"; }
wait_ssh() { for i in $(seq 1 120); do ssh_ true 2>/dev/null && return 0; sleep 5; done; echo "guest did not come up"; tail -50 $w/console.log; return 1; }
boot; wait_ssh
ssh_ 'cloud-init status --wait >/dev/null 2>&1 || true'
scp -i $w/key -P 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$bin" tester@127.0.0.1:/tmp/adguard-admin-agent
ssh_ 'sudo install -m 0755 /tmp/adguard-admin-agent /usr/local/bin/adguard-admin-agent'
ssh_ "sudo RECON_SCENARIO=${RECON_SCENARIO:-install} bash -s" < "$repo/docs/design/live-test/reconcile/recon-prep.sh"
echo "== guest: $(ssh_ '. /etc/os-release; echo $PRETTY_NAME; uname -r; ps -p 1 -o comm=' | tr '\n' ' ')"
export RECON_DIR=$w/recon RECON_MODE=ssh RECON_SSH="ssh $SSHO tester@127.0.0.1" RECON_AGENT_PORT=18443 RECON_ENROLL_HOST=10.0.2.2
cd "$repo/backend"; rc=0
phases="setup install reconcile recover agent-restart negative reconcile cfg-managed"   # R6.3 C4: the managed configuration lifecycle runs last, on the installation the earlier phases proved
[ "${RECON_SCENARIO:-install}" = adopt ] && phases="setup adopt-fixture adopt cfg-adopted"   # R6.3 C3: the operator's own Unbound is adopted, nothing is installed by the agent
phases=${RECON_PHASES:-$phases}   # R6.3 C4 corrective: a dispatch may name the phases (measurement runs)
for ph in $phases; do
  echo "=================== $ph"
  lim=1500; [ "$ph" = adopt ] && lim=2700   # emulated guests: the C3 adoption phase alone needs about 25 minutes with the C4 discovery list
  timeout -k 30 $lim python3 "$repo/docs/design/live-test/reconcile/recon_live.py" "$ph" || rc=1
  [ "$ph" = setup ] && [ "$rc" = 1 ] && break
done
[ -n "${RECON_PHASES:-}" ] && [ "${RECON_NO_REBOOT:-0}" = 1 ] && { ssh_ "sudo shutdown -h now" || true; exit $rc; }
echo "================= reboot the guest for real"
ssh_ "sudo systemctl reboot" || true
sleep 25; wait_ssh
echo "================= after-reboot"
lastph=after-reboot; [ "${RECON_SCENARIO:-install}" = adopt ] && lastph=adopt-after-reboot
timeout -k 30 1500 python3 "$repo/docs/design/live-test/reconcile/recon_live.py" $lastph || rc=1
ssh_ "sudo shutdown -h now" || true
exit $rc
