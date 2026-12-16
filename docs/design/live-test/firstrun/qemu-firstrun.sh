#!/usr/bin/env bash
# R6.3 C2 first-run provisioning: boot a REAL guest (cloud image under QEMU, own kernel, systemd and, on Ubuntu, the stock systemd-resolved stub), run the
# real AdGuard Home first-run tests in it, REBOOT it and prove the provisioned resolver came back. Run on a GitHub-hosted Linux runner.
# Usage: qemu-firstrun.sh <name> <image-url> <firstrun.test> <repo-dir> <expect-stub 1|0> <agh-current> <agh-legacy>
set -euo pipefail
name=$1; url=$2; bin=$3; repo=$4; stub=$5; aghc=$6; aghl=$7
w=/tmp/vm-$name; mkdir -p $w; cd $w
sudo apt-get update -q >/dev/null; sudo apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils cloud-image-utils openssh-client >/dev/null
if [ -e /dev/kvm ]; then
  echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' | sudo tee /etc/udev/rules.d/99-kvm4all.rules >/dev/null
  sudo udevadm control --reload-rules; sudo udevadm trigger --name-match=kvm || true
  accel="-enable-kvm -cpu host"; echo "KVM available"
else accel="-cpu max"; echo "NO KVM: TCG emulation (slow)"; fi
curl -fsSL --retry 3 -o base.img "$url"
qemu-img create -f qcow2 -F qcow2 -b $PWD/base.img disk.qcow2 12G >/dev/null
ssh-keygen -q -t ed25519 -N '' -f key
cat > user-data <<EOF
#cloud-config
users:
  - name: tester
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys: ["$(cat key.pub)"]
ssh_pwauth: false
EOF
echo "instance-id: $name" > meta-data
cloud-localds seed.img user-data meta-data
boot() {
  qemu-system-x86_64 $accel -m 3072 -smp 2 -daemonize -display none -serial file:$w/console.log -pidfile $w/qemu.pid \
    -drive file=disk.qcow2,if=virtio -drive file=seed.img,format=raw,if=virtio \
    -netdev user,id=n0,hostfwd=tcp::2222-:22 -device virtio-net-pci,netdev=n0
}
ssh_() { ssh -i $w/key -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR tester@127.0.0.1 "$@"; }
wait_ssh() { for i in $(seq 1 120); do ssh_ true 2>/dev/null && return 0; sleep 5; done; echo "guest did not come up"; tail -50 $w/console.log; return 1; }
boot; wait_ssh
ssh_ 'cloud-init status --wait >/dev/null 2>&1 || true'
scp_() { scp -i $w/key -P 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$@"; }
scp_ "$bin" "$aghc" "$repo/docs/design/live-test/firstrun/run-firstrun.sh" tester@127.0.0.1:/tmp/
scp_ "$aghl" tester@127.0.0.1:/tmp/AdGuardHome.legacy
ssh_ "mv /tmp/AdGuardHome /tmp/AdGuardHome.current"
echo "== guest: $(ssh_ '. /etc/os-release; echo $PRETTY_NAME; uname -r; ps -p 1 -o comm=; systemctl --version | head -1; systemctl is-active systemd-resolved; readlink -f /etc/resolv.conf' | tr '\n' ' ')"
rc=0
ssh_ "sudo install -m 0755 /tmp/$(basename $bin) /usr/local/bin/firstrun.test && sudo install -m 0755 /tmp/AdGuardHome.current /usr/local/bin/agh.current && sudo install -m 0755 /tmp/AdGuardHome.legacy /usr/local/bin/agh.legacy && sudo bash /tmp/run-firstrun.sh /usr/local/bin/firstrun.test $stub /usr/local/bin/agh.current /usr/local/bin/agh.legacy" || rc=1
echo "================= reboot test: provision on the stock host, reboot for real"
ssh_ "sudo env AGH_BIN=/usr/local/bin/agh.current FIRSTRUN_EXPECT_STUB=$stub FIRSTRUN_STATE=/var/lib/firstrun-state /usr/local/bin/firstrun.test -test.v -test.run '^TestFirstRunForReboot\$' -test.timeout 14m" || rc=1
ssh_ "sudo cat /proc/sys/kernel/random/boot_id" > boot1.txt
ssh_ "sudo systemctl reboot" || true
sleep 20; wait_ssh
ssh_ "sudo cat /proc/sys/kernel/random/boot_id" > boot2.txt
echo "boot id before: $(cat boot1.txt) after: $(cat boot2.txt)"
[ "$(cat boot1.txt)" != "$(cat boot2.txt)" ] || { echo "the guest did not reboot"; rc=1; }
for i in $(seq 1 45); do ssh_ 'systemctl is-active AdGuardHome' 2>/dev/null | grep -q '^active' && break; sleep 2; done
ssh_ "sudo env AGH_BIN=/usr/local/bin/agh.current FIRSTRUN_EXPECT_STUB=$stub FIRSTRUN_STATE=/var/lib/firstrun-state /usr/local/bin/firstrun.test -test.v -test.run '^TestFirstRunAfterReboot\$' -test.timeout 10m" || rc=1
ssh_ "sudo shutdown -h now" || true
exit $rc
