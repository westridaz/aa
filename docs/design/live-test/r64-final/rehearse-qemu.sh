#!/usr/bin/env bash
# Rehearsal of the whole acceptance inside an emulated machine, for a workstation whose own kernel has no IPv6. Needs a built lab (lab.sh build),
# the manager's Python environment under /usr/local, and a distribution kernel in /boot. Nothing outside the image file is changed.
#   rehearse-qemu.sh image     make the machine's disk from the clean lab root file system
#   rehearse-qemu.sh run       boot it, run r64_run.py in it, power off; the results are on its serial console and in OUT
# Environment: AA_LAB (the built lab), AA_REPO, AA_AGENT_DIR, AA_IMPORTER, AA_AGH, AA_Q (work directory), AA_KVER, AA_SLOW
set -euo pipefail
: "${AA_LAB:?}" "${AA_REPO:?}" "${AA_AGENT_DIR:?}" "${AA_IMPORTER:?}" "${AA_AGH:?}"
Q=${AA_Q:-/tmp/r64-qemu}; KV=${AA_KVER:-$(ls /lib/modules | tail -1)}; HERE=$(cd "$(dirname "$0")" && pwd); G=$Q/root
image() {
  rm -rf "$Q"; mkdir -p "$Q"; cp -a "$AA_LAB/base" "$G"
  printf 'deb %s noble main universe\n' "${AA_MIRROR:-http://archive.ubuntu.com/ubuntu}" > "$G/etc/apt/sources.list"
  cp /etc/resolv.conf "$G/etc/resolv.conf"; cp -n /etc/apt/apt.conf.d/*proxy* "$G/etc/apt/apt.conf.d/" 2>/dev/null || true
  chroot "$G" apt-get update -q > "$Q/apt.log" 2>&1
  chroot "$G" env DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends systemd-container kmod iptables ca-certificates libsqlite3-0 libffi8 >> "$Q/apt.log" 2>&1
  mkdir -p "$G/lib/modules" "$G/srv/repo" "$G/srv/in" "$G/var/lib/aa-lab/m" "$G/var/lib/aa-lab/run"
  cp -a "/lib/modules/$KV" "$G/lib/modules/"; 
  # the interpreter of this machine, and exactly the manager's locked dependencies
  local pv; pv=$(python3 -c 'import sys; print("python%d.%d" % sys.version_info[:2])')
  cp "$(readlink -f "$(command -v python3)")" "$G/usr/local/bin/$pv"; ln -sf "$pv" "$G/usr/local/bin/python3"
  tar -C /usr/local/lib --exclude="$pv/site-packages" --exclude=__pycache__ --exclude="$pv/test" -cf - "$pv" $(cd /usr/local/lib && ls -d "lib$pv"*.so* libz.so* 2>/dev/null) | tar -C "$G/usr/local/lib" -xf -
  python3 -m pip install -q --require-hashes --no-deps --target "$G/usr/local/lib/$pv/site-packages" -r "$AA_REPO/backend/requirements.lock" 2>>"$Q/apt.log"; chroot "$G" ldconfig
  tar -C "$AA_REPO" --exclude=.git --exclude=node_modules --exclude=__pycache__ --exclude=dist -cf - backend docs/design/live-test/r64-final | tar -C "$G/srv/repo" -xf -
  cp -a "$AA_AGENT_DIR" "$G/srv/in/agent"; cp "$AA_IMPORTER" "$G/srv/in/importer"; cp "$AA_AGH" "$G/srv/in/AdGuardHome"
  cp -a "$AA_LAB/base" "$AA_LAB/repo" "$G/var/lib/aa-lab/"; cp -a "$AA_LAB/m/aa-net" "$G/var/lib/aa-lab/m/"; rm -rf "$G/var/lib/aa-lab/m/aa-net/var/log/journal"
  cat > "$G/etc/systemd/system/rehearsal.service" <<U
[Unit]
After=multi-user.target
[Service]
Type=oneshot
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0
Environment=AA_THROWAWAY=yes AA_LAB=/var/lib/aa-lab AA_REPO=/srv/repo AA_MODE=source AA_AGENT_DIR=/srv/in/agent AA_IMPORTER=/srv/in/importer AA_AGH=/srv/in/AdGuardHome AA_SLOW=${AA_SLOW:-5} AA_BOOT_WAIT=1200 PYTHONDONTWRITEBYTECODE=1 HOME=/root
# as on a machine with Docker: bridged frames would pass the packet filter, and its default for them is to drop
ExecStartPre=/bin/sh -c 'modprobe br_netfilter; iptables -P FORWARD DROP; ip6tables -P FORWARD DROP; mount -o remount,rw /'
ExecStart=-/usr/local/bin/python3 -u /srv/repo/docs/design/live-test/r64-final/r64_run.py
ExecStopPost=/bin/sh -c 'cat /var/lib/aa-lab/result.json; echo; echo REHEARSAL-END; systemctl poweroff'
[Install]
WantedBy=graphical.target
U
  mkdir -p "$G/etc/systemd/system/graphical.target.wants"; ln -sf ../rehearsal.service "$G/etc/systemd/system/graphical.target.wants/"; ln -sf /usr/lib/systemd/system/graphical.target "$G/etc/systemd/system/default.target"
  ln -sf /dev/null "$G/etc/systemd/system/serial-getty@ttyS0.service"; echo rehearsal > "$G/etc/hostname"; : > "$G/etc/fstab"
  rm -f "$Q/disk.img"; truncate -s 14G "$Q/disk.img"; mkfs.ext4 -q -F -d "$G" "$Q/disk.img"; rm -rf "$G"; ls -lhs "$Q/disk.img"
}
run() {
  local accel="-accel tcg,thread=multi -cpu max"; [ ! -e /dev/kvm ] || accel="-enable-kvm -cpu host"
  # no network card: the machine is as closed as the lab in it
  timeout "${AA_LIMIT:-14000}" qemu-system-x86_64 $accel -m 3500 -smp 2 -nographic -no-reboot -nic none -kernel "/boot/vmlinuz-$KV" \
    -append "root=/dev/vda rw console=ttyS0 quiet systemd.show_status=0 net.ifnames=0" -drive "file=$Q/disk.img,format=raw,if=virtio,cache=unsafe" > "${OUT:-$Q/console.log}" 2>&1 < /dev/null
}
case "${1:-}" in image|run) "$1";; *) sed -n 2,8p "$0"; exit 2;; esac
