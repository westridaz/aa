#!/usr/bin/env bash
# R6.4 final acceptance: the disposable lab. Real systemd machines (systemd-nspawn containers) on a bridge of their own, on ONE throw-away host.
#
#   lab.sh build        make the root file systems and the signed package repository (the only step that uses the internet: the Ubuntu archive)
#   lab.sh up           bridge and network machine
#   lab.sh start NAME   boot a machine (made from the clean root file system the first time)      stop|kill NAME      exec NAME cmd...
#   lab.sh down         stop everything and remove the bridge
#
# The lab has NO way out: no route, no NAT and no firewall rule exists or is made. The machine aa-net is its whole outside world: a DNSSEC-signed
# DNS root of the lab's own (NSD, on the real root servers' addresses, inside the lab only), a signed package repository, and nothing else.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root on a disposable host"; exit 2; }
[ "${AA_THROWAWAY:-}" = yes ] || { echo "REFUSED: this is for a throw-away host only (AA_THROWAWAY=yes)"; exit 2; }
LAB=${AA_LAB:-/var/lib/aa-lab}; HERE=$(cd "$(dirname "$0")" && pwd)
BR=br-aa; V4=10.77.0; V6=fd77:77:
declare -A NUM=([aa-net]=53 [aa-dns1]=11 [aa-dns2]=12 [aa-sync]=20)
MIRROR=${AA_MIRROR:-http://archive.ubuntu.com/ubuntu}
V6ON=$([ -e /proc/sys/net/ipv6 ] && echo 1 || echo 0)

build() {
  mkdir -p "$LAB"/{base,m,run,repo}; cd "$LAB"
  local inc=systemd,systemd-sysv,dbus,iproute2,iputils-ping,curl,ca-certificates,openssl,python3,procps
  [ -e base/etc/os-release ] || debootstrap --variant=minbase --components=main,universe --include=$inc noble base "$MIRROR" > run/debootstrap.log 2>&1 || { tail -20 run/debootstrap.log; exit 1; }
  printf 'deb %s noble main universe\n' "$MIRROR" > base/etc/apt/sources.list; rm -f base/etc/apt/sources.list.d/*
  if [ ! -e repo/Release.gpg ]; then
    # what a host would download: the real packages, and dns-root-data with the lab's own trust anchor instead of ICANN's
    rm -rf tool; cp -a base tool; cp /etc/resolv.conf tool/etc/resolv.conf 2>/dev/null || true
    [ ! -e /etc/apt/apt.conf.d ] || cp -n /etc/apt/apt.conf.d/*proxy* tool/etc/apt/apt.conf.d/ 2>/dev/null || true
    chroot tool apt-get update -q > run/apt.log 2>&1
    chroot tool apt-get clean
    chroot tool env DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends --download-only unbound unbound-anchor dns-root-data >> run/apt.log 2>&1
    rm -f repo/*; mv tool/var/cache/apt/archives/*.deb repo/
    printf '#!/bin/sh\nexit 101\n' > tool/usr/sbin/policy-rc.d; chmod 755 tool/usr/sbin/policy-rc.d
    chroot tool env DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends nsd python3-dnspython python3-cryptography apt-utils gpg gpg-agent gpgv >> run/apt.log 2>&1 || { tail -20 run/apt.log; exit 1; }
    rm -f tool/usr/sbin/policy-rc.d
    cp "$HERE/labnet.py" tool/opt/labnet.py
    chroot tool python3 /opt/labnet.py zone /opt/lab                 # the signed root zone and its trust anchor
    local d; d=$(ls repo/dns-root-data_*.deb); rm -rf run/ds; dpkg-deb -R "$d" run/ds; cp tool/opt/lab/root.key run/ds/usr/share/dns/root.key
    rm -f run/ds/usr/share/dns/root.ds; (cd run/ds && find usr -type f -exec md5sum {} + > DEBIAN/md5sums); dpkg-deb -b --root-owner-group run/ds "$d" > /dev/null
    mkdir -p tool/opt/lab/repo; cp repo/*.deb tool/opt/lab/repo/
    chroot tool bash -euc 'export GNUPGHOME=/opt/lab/gpg; mkdir -m 700 -p $GNUPGHOME; cd /opt/lab/repo
      gpg --batch --quiet --passphrase "" --quick-gen-key "lab archive (synthetic)" ed25519 sign never 2>/dev/null
      apt-ftparchive packages . > Packages; apt-ftparchive -o APT::FTPArchive::Release::Suite=lab release . > /tmp/R; mv /tmp/R Release
      gpg --batch --quiet --detach-sign --armor -o Release.gpg Release; gpg --batch --export > /opt/lab/repo/lab-archive.gpg'
    cp tool/opt/lab/repo/* repo/; rm -rf m/aa-net; mv tool m/aa-net
    rm -f m/aa-net/etc/apt/apt.conf.d/*proxy*
  fi
  # the clean host: knows only the lab's repository, verifies its signature, has never had an Unbound
  rm -f base/etc/apt/apt.conf.d/*proxy*; rm -rf base/var/lib/apt/lists/*
  install -m 644 repo/lab-archive.gpg base/usr/share/keyrings/lab-archive.gpg
  echo "deb [signed-by=/usr/share/keyrings/lab-archive.gpg] http://$V4.53:80/ ./" > base/etc/apt/sources.list
  chroot base dpkg -s unbound >/dev/null 2>&1 && { echo "the clean root file system has an Unbound"; exit 1; }
  local r; for r in base m/aa-net; do
    ln -sf /dev/null $r/etc/systemd/system/systemd-resolved.service; ln -sf /dev/null $r/etc/systemd/system/systemd-timesyncd.service
    ln -sf /usr/share/zoneinfo/UTC $r/etc/localtime; : > $r/etc/machine-id; echo "root:*" | chroot $r chpasswd -e
  done
  echo "lab built: $(ls repo/*.deb | wc -l) packages, base $(du -sm base | cut -f1) MB"
}

net_unit() {   # $1 root, $2 number: static addresses, set by a unit of the machine itself, so they return at every boot
  cat > "$1/etc/systemd/system/lab-net.service" <<U
[Unit]
Description=lab network
Before=network-online.target network.target
DefaultDependencies=no
After=local-fs.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'ip link set host0 up; ip addr replace $V4.$2/24 dev host0; ip route replace default via $V4.53; if [ -e /proc/sys/net/ipv6 ]; then ip -6 addr replace $V6:$2/64 dev host0 nodad; ip -6 route replace default via $V6:53; fi; $3'
[Install]
WantedBy=multi-user.target network-online.target
U
  mkdir -p "$1/etc/systemd/system/multi-user.target.wants" "$1/etc/systemd/system/network-online.target.wants"
  ln -sf ../lab-net.service "$1/etc/systemd/system/multi-user.target.wants/lab-net.service"
  ln -sf ../lab-net.service "$1/etc/systemd/system/network-online.target.wants/lab-net.service"
}

leader() { local p l; p=$(cat "$LAB/run/$1.pid" 2>/dev/null) || return 1; l=$(pgrep -P "$p" 2>/dev/null | head -1); [ -n "$l" ] && echo "$l"; }

start() {
  local n=$1 r=$LAB/m/$1 num=${NUM[$1]}
  leader "$n" >/dev/null && { echo "$n runs already"; return 0; }
  [ -e "$r" ] || { cp -a "$LAB/base" "$r"; net_unit "$r" "$num" true
    printf 'nameserver %s.53\n' "$V4" > "$r/etc/resolv.conf"; printf '127.0.0.1 localhost %s\n::1 localhost\n' "$n" > "$r/etc/hosts"
    [ ! -e "$LAB/web-ca.pem" ] || { cp "$LAB/web-ca.pem" "$r/usr/local/share/ca-certificates/lab-web.crt"; cp "$LAB/public-root.pem" "$r/usr/local/share/ca-certificates/lab-public-root.crt"; chroot "$r" update-ca-certificates >/dev/null 2>&1; }; }
  setsid systemd-nspawn -q --keep-unit --register=no --machine="$n" --hostname="$n" --network-bridge=$BR --resolv-conf=off --timezone=off --kill-signal=SIGRTMIN+3 -D "$r" -b \
    > "$LAB/run/$n.console" 2>&1 < /dev/null & echo $! > "$LAB/run/$n.pid"; disown
  local i s; for i in $(seq 1 ${AA_BOOT_WAIT:-240}); do
    if leader "$n" >/dev/null; then s=$(ex "$n" systemctl is-system-running 2>/dev/null || true); case "$s" in running|degraded) echo "$n: $s"; return 0;; esac; fi; sleep 0.5; done
  echo "$n did not boot"; tail -20 "$LAB/run/$n.console"; return 1
}
ex() { local l; l=$(leader "$1") || { echo "$1 is not running" >&2; return 97; }; shift
  nsenter -t "$l" -m -u -i -n -p -- env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$@"; }
gone() { local i; for i in $(seq 1 120); do kill -0 "$1" 2>/dev/null || return 0; sleep 0.5; done; return 1; }
stop() { local p l; p=$(cat "$LAB/run/$1.pid" 2>/dev/null) || return 0; l=$(leader "$1" || true)
  if [ "$2" = kill ]; then [ -z "$l" ] || kill -9 "$l" 2>/dev/null || true; else [ -z "$l" ] || kill -s SIGRTMIN+3 "$l" 2>/dev/null || true; fi
  gone "$p" || kill -9 "$p" 2>/dev/null || true; rm -f "$LAB/run/$1.pid"; }

up() {
  ip link show $BR >/dev/null 2>&1 || ip link add $BR type bridge
  ip link set $BR up; ip addr replace $V4.1/24 dev $BR
  [ "$V6ON" = 0 ] || { echo 0 > /proc/sys/net/ipv6/conf/$BR/disable_ipv6; ip -6 addr replace $V6:1/64 dev $BR nodad; }
  # Where Docker is installed the kernel may pass bridged frames through the host's packet filter, whose default there is to drop them. The lab
  # does not read or change any rule; it switches that hook off for bridges on this throw-away host, so that the lab's machines can talk.
  local h; for h in /proc/sys/net/bridge/bridge-nf-call-iptables /proc/sys/net/bridge/bridge-nf-call-ip6tables; do [ ! -e $h ] || echo 0 > $h; done
  # the lab's outside world answers on the root servers' own addresses (from the package's root.hints)
  h=$LAB/m/aa-net/usr/share/dns/root.hints; [ -e "$h" ] || { h=$LAB/run/root.hints; dpkg-deb --fsys-tarfile "$LAB"/repo/dns-root-data_*.deb | tar -xO ./usr/share/dns/root.hints > "$h"; }
  local a all="" cmd=""; for a in $(awk '$3=="A"||$2=="A"{print $NF}' "$h"); do all+=" $a"; cmd+="ip addr replace $a/32 dev host0; "; done
  [ "$V6ON" = 0 ] || for a in $(awk '$3=="AAAA"||$2=="AAAA"{print $NF}' "$h"); do all+=" $a"; cmd+="ip -6 addr replace $a/128 dev host0 nodad; "; done
  net_unit "$LAB/m/aa-net" 53 "$cmd"; echo 'nameserver 127.0.0.1' > "$LAB/m/aa-net/etc/resolv.conf"
  cp "$HERE/labnet.py" "$LAB/m/aa-net/opt/labnet.py"; chroot "$LAB/m/aa-net" python3 /opt/labnet.py units /opt/lab $all
  start aa-net
}
down() { local n; for n in aa-sync aa-dns1 aa-dns2 aa-net; do stop $n kill; done; ip link del $BR 2>/dev/null || true; echo "lab is down"; }

case "${1:-}" in
  build|up|down) "$1";; start) start "$2";; stop) stop "$2" stop;; kill) stop "$2" kill;; exec) shift; ex "$@";;
  fresh) for n in aa-sync aa-dns1 aa-dns2; do stop $n kill; rm -rf "$LAB/m/$n"; done;;
  *) sed -n 2,12p "$0"; exit 2;;
esac
