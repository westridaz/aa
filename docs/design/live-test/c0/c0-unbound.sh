#!/usr/bin/env bash
# R6.3 C0: real-binary technical verification of Unbound packaging and behaviour, in a DISPOSABLE environment only
# (a CI runner VM or a throwaway container). It installs and purges packages and starts/stops daemons: never run it on a
# TEST or production host. Every section is independent, never aborts the script, and prints its raw results; the findings
# document is written from those results, not from this script's opinion.
#   C0_OUT=/tmp/c0-out ./c0-unbound.sh [section ...]     (no argument = all)
set +e
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
OUT=${C0_OUT:-/tmp/c0-out}; W=/tmp/c0; mkdir -p "$OUT" "$W"
HERE=$(cd "$(dirname "$0")" && pwd)
SYSTEMD=0; [ -d /run/systemd/system ] && SYSTEMD=1
say() { printf '\n##### %s\n' "$*"; }
emit() { local f="$OUT/$1.txt"; shift; { "$@"; } > "$f" 2>&1; echo "[exit $?]" >> "$f"; }
want() { [ -z "$SECTIONS" ] || case " $SECTIONS " in *" $1 "*) return 0;; *) return 1;; esac; }
SECTIONS="$*"

tools() {
  apt-get update -qq >/dev/null 2>&1
  apt-get install -y --no-install-recommends iproute2 procps openssl ca-certificates curl psmisc ldnsutils >/dev/null 2>&1
  apt-get install -y --no-install-recommends dnsutils >/dev/null 2>&1 || apt-get install -y --no-install-recommends bind9-dnsutils >/dev/null 2>&1
}
listeners() { ss -H -lntup 2>/dev/null | sort; }
etc_snapshot() { { find /etc -xdev -type f -not -path '/etc/unbound/*' -exec sha256sum {} + 2>/dev/null; find /etc -xdev -type l -not -path '/etc/unbound/*' -printf '%p -> %l\n' 2>/dev/null; } | sort -k2; }
purge_unbound() {
  [ "$SYSTEMD" = 1 ] && { systemctl stop unbound unbound-resolvconf >/dev/null 2>&1; systemctl reset-failed unbound >/dev/null 2>&1; }
  pkill -x unbound >/dev/null 2>&1
  local l; l=$(dpkg-query -W -f='${Package} ${Status}\n' 'unbound*' 'libunbound*' dns-root-data 2>/dev/null | awk '$NF!="not-installed" && $NF!="config-files-removed"{print $1}' | tr '\n' ' ')
  [ -n "$l" ] && apt-get purge -y --auto-remove $l >/dev/null 2>&1
  dpkg --purge $(dpkg -l 'unbound*' 'libunbound*' 2>/dev/null | awk '/^(rc|iU|iF|iH)/{print $2}') >/dev/null 2>&1
  rm -rf /etc/unbound /var/lib/unbound /usr/sbin/policy-rc.d
  [ "$SYSTEMD" = 1 ] && systemctl daemon-reload >/dev/null 2>&1
  echo "purged; remaining unbound packages: $(dpkg -l 'unbound*' 'libunbound*' 2>/dev/null | awk '/^[a-z][a-z] /{print $2}' | tr '\n' ' ')" >> $W/purge.log
}
unbound_pkgs() { dpkg-query -W -f='${Package} ${Version} ${Status}\n' 'unbound*' 'libunbound*' dns-root-data 2>/dev/null | grep ' installed'; }

# ---------------------------------------------------------------------------------------------------------------
s_env() {
  say "environment"; . /etc/os-release; echo "$PRETTY_NAME  debian_version=$(cat /etc/debian_version 2>/dev/null)  kernel=$(uname -r)  arch=$(dpkg --print-architecture)"
  echo "systemd_pid1=$SYSTEMD  pid1=$(cat /proc/1/comm)"
  say "apt sources"; cat /etc/apt/sources.list /etc/apt/sources.list.d/* 2>/dev/null | grep -vE '^\s*(#|$)' | head -30
  say "package availability"; apt-cache policy unbound libunbound8 unbound-anchor dns-root-data 2>&1 | head -50
  say "madison (all pockets)"; apt-cache madison unbound libunbound8 2>&1
  say "dependency fields"; apt-cache show unbound 2>/dev/null | grep -E '^(Version|Depends|Pre-Depends|Recommends|Suggests|Conflicts|Breaks):' | head -20
  say "what a no-recommends install would add"; apt-get -s install --no-install-recommends unbound 2>&1 | grep -E '^(Inst|Conf|The following|E:)'
  say "what a default install would add"; apt-get -s install unbound 2>&1 | grep -E '^(Inst|The following|E:)' | head -20
  say "resolver state before"; ls -l /etc/resolv.conf; head -5 /etc/resolv.conf; listeners | grep -E ':53\s' ; systemctl is-active systemd-resolved 2>&1; ls /usr/sbin/policy-rc.d 2>&1
  say "unattended upgrades / apt periodic"; ls /etc/apt/apt.conf.d/ 2>/dev/null | tr '\n' ' '; echo; dpkg -l unattended-upgrades 2>/dev/null | tail -1
}

# One install approach per call, from a purged state. Samples listeners every 50 ms during the install.
approach() {
  local name=$1 d="$W/inst-$1"; rm -rf "$d"; mkdir -p "$d"
  purge_unbound; rm -f /usr/sbin/policy-rc.d
  case $name in existing-*) printf '#!/bin/sh\necho "existing policy consulted: $*" >> /tmp/c0/existing-policy.log\nexit 0\n' > /usr/sbin/policy-rc.d; chmod 755 /usr/sbin/policy-rc.d; rm -f /tmp/c0/existing-policy.log;; esac
  local pol_before=$(sha256sum /usr/sbin/policy-rc.d 2>/dev/null | cut -c1-64)
  etc_snapshot > "$d/etc.before"; listeners > "$d/ls.before"; sha256sum /etc/resolv.conf > "$d/resolv.before" 2>&1; readlink -f /etc/resolv.conf >> "$d/resolv.before"
  ( while :; do ss -H -lntup 2>/dev/null | grep -i unbound | sed "s/^/$(date +%S.%N | cut -c1-6) /"; sleep 0.05; done ) > "$d/sampler" 2>/dev/null & local sp=$!
  case $name in
    plain|existing-plain) apt-get install -y --no-install-recommends unbound > "$d/apt.log" 2>&1; echo "rc=$?" >> "$d/apt.log";;
    policyrc) printf '#!/bin/sh\necho "denied: $*" >> /tmp/c0/policy-rc.d.log\nexit 101\n' > /usr/sbin/policy-rc.d; chmod 755 /usr/sbin/policy-rc.d
              apt-get install -y --no-install-recommends unbound > "$d/apt.log" 2>&1; echo "rc=$?" >> "$d/apt.log"; rm -f /usr/sbin/policy-rc.d;;
    runlevel1|existing-runlevel1) RUNLEVEL=1 apt-get install -y --no-install-recommends unbound > "$d/apt.log" 2>&1; echo "rc=$?" >> "$d/apt.log";;
    unpack|existing-unpack)
      apt-get install -y --no-install-recommends --download-only unbound > "$d/apt.log" 2>&1; echo "download rc=$?" >> "$d/apt.log"
      ls /var/cache/apt/archives/*.deb > "$d/debs" 2>&1
      dpkg --unpack /var/cache/apt/archives/*.deb >> "$d/apt.log" 2>&1; echo "unpack rc=$?" >> "$d/apt.log"
      ls -la /etc/unbound /etc/unbound/unbound.conf.d >> "$d/apt.log" 2>&1
      mkdir -p /etc/unbound/unbound.conf.d
      printf 'server:\n    interface: 127.0.0.1@5335\n    interface: ::1@5335\n    port: 5335\n    access-control: 127.0.0.0/8 allow\n    access-control: ::1/128 allow\n' > /etc/unbound/unbound.conf.d/zz-aa-managed.conf
      dpkg --configure -a >> "$d/apt.log" 2>&1; echo "configure rc=$?" >> "$d/apt.log";;
  esac
  sleep 3; kill $sp 2>/dev/null; wait $sp 2>/dev/null
  listeners > "$d/ls.after"; etc_snapshot > "$d/etc.after"; sha256sum /etc/resolv.conf > "$d/resolv.after" 2>&1; readlink -f /etc/resolv.conf >> "$d/resolv.after"
  say "approach: $name"
  echo "-- install log (tail)"; tail -n 25 "$d/apt.log" | cut -c1-200
  echo "-- unbound listeners seen DURING and AFTER the install (unique, time prefix removed)"; sed 's/^[0-9.]* //' "$d/sampler" | sort | uniq -c
  echo "-- port 53 ever bound by unbound? $(grep -cE ':53 ' "$d/sampler") samples"
  echo "-- processes"; pgrep -x -a unbound
  [ "$SYSTEMD" = 1 ] && { echo "-- unit"; systemctl is-enabled unbound 2>&1; systemctl is-active unbound 2>&1; systemctl status unbound --no-pager 2>&1 | head -14 | cut -c1-200; journalctl -u unbound --no-pager -n 12 2>&1 | cut -c1-220; }
  echo "-- clean before this approach? $(tail -1 $W/purge.log)"
  echo "-- listeners diff (before/after)"; diff "$d/ls.before" "$d/ls.after" | cut -c1-200
  echo "-- /etc changes outside /etc/unbound (hash diff)"; diff "$d/etc.before" "$d/etc.after" | cut -c1-170 | head -40
  echo "-- /etc/resolv.conf before/after"; diff "$d/resolv.before" "$d/resolv.after" && echo "unchanged"
  echo "-- policy-rc.d: before=$pol_before after=$(sha256sum /usr/sbin/policy-rc.d 2>/dev/null | cut -c1-64)"; cat /tmp/c0/policy-rc.d.log /tmp/c0/existing-policy.log 2>/dev/null | sort | uniq -c | head
  echo "-- /etc/unbound tree"; (cd /etc/unbound 2>/dev/null && find . -type f -o -type l | sort | head -30)
  echo "-- checkconf"; unbound-checkconf 2>&1 | head -5; echo "-- root.key: $(ls -l /var/lib/unbound/root.key 2>&1)"; echo "-- packages: $(unbound_pkgs | awk '{print $1"="$2}' | tr '\n' ' ')"
  rm -f /tmp/c0/policy-rc.d.log
}
s_install() {
  for a in plain policyrc runlevel1 unpack existing-plain existing-runlevel1 existing-unpack; do approach $a; done 2>&1
  purge_unbound
}
s_locks() {
  say "dpkg lock held by another process"; apt-get install -y --no-install-recommends unbound >/dev/null 2>&1; purge_unbound
  ( flock /var/lib/dpkg/lock-frontend sleep 12 ) & sleep 1
  apt-get -o DPkg::Lock::Timeout=0 install -y --no-install-recommends unbound 2>&1 | tail -4; echo "rc=${PIPESTATUS[0]}"
  wait
  say "interrupted install (SIGKILL of apt after 3 s), then audit and recovery"
  printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod 755 /usr/sbin/policy-rc.d
  timeout -s KILL 3 apt-get install -y --no-install-recommends unbound >/dev/null 2>&1; echo "killed rc=$?"
  dpkg --audit 2>&1 | head -8; echo "audit rc=$?"
  pgrep -a 'apt|dpkg' | head -3
  dpkg --configure -a 2>&1 | tail -3; apt-get install -f -y 2>&1 | tail -3; dpkg --audit; echo "after recovery: $(unbound_pkgs | tr '\n' ';')"
  rm -f /usr/sbin/policy-rc.d; purge_unbound
}
install_quiet() {   # a clean, never-started package install for the experiments that follow
  purge_unbound; printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod 755 /usr/sbin/policy-rc.d
  # C0 finding: the root trust anchor needs unbound-anchor (+ dns-root-data); --no-install-recommends alone leaves no root.key
  apt-get install -y --no-install-recommends unbound unbound-anchor dns-root-data >/dev/null 2>&1 || apt-get install -y --no-install-recommends unbound >/dev/null 2>&1
  rm -f /usr/sbin/policy-rc.d
  pkill -x unbound 2>/dev/null
  # scratch daemons run from a copy so the packaged AppArmor profile (path-attached, Ubuntu) does not confine /tmp configs;
  # the confinement itself is probed separately in the apparmor section
  cp -f /usr/sbin/unbound /usr/local/sbin/unbound-c0 2>/dev/null
  [ -s /var/lib/unbound/root.key ] || { [ -x /usr/sbin/unbound-anchor ] && su -s /bin/sh unbound -c 'unbound-anchor -a /var/lib/unbound/root.key' >/dev/null 2>&1; true; }
  return 0
}
unbound() { if [ -x /usr/local/sbin/unbound-c0 ] && [ "$1" = -c ]; then /usr/local/sbin/unbound-c0 "$@"; else command unbound "$@"; fi; }
s_pkgfiles() {
  install_quiet
  say "packages"; unbound_pkgs; unbound -V 2>&1 | head -8
  say "default configuration shipped"; cat /etc/unbound/unbound.conf 2>/dev/null | grep -vE '^\s*#|^\s*$'; ls -l /etc/unbound/unbound.conf.d/ 2>&1; for f in /etc/unbound/unbound.conf.d/*.conf; do echo "== $f"; grep -vE '^\s*#|^\s*$' "$f"; done 2>/dev/null
  say "DNSSEC material"; ls -l /var/lib/unbound/ /usr/share/dns/root.* 2>&1; stat -c '%U:%G %a %n' /var/lib/unbound /var/lib/unbound/root.key 2>&1
  head -c 300 /var/lib/unbound/root.key 2>/dev/null | head -4
  say "root hints path in package config"; grep -rn "root-hints\|auto-trust-anchor" /etc/unbound 2>/dev/null
  say "unbound-anchor (bootstrap) run on a scratch copy"; cp /var/lib/unbound/root.key $W/root.key.copy 2>/dev/null; unbound-anchor -a $W/root.key.copy -v 2>&1 | tail -6; echo "rc=$?"
  say "package conffiles and maintainer scripts touching services"; dpkg-query -W -f='${Conffiles}\n' unbound | head; grep -n "invoke-rc\|deb-systemd\|resolvconf\|unbound-anchor\|useradd\|adduser" /var/lib/dpkg/info/unbound.postinst 2>/dev/null | head -20
  say "unit files"; ls /lib/systemd/system/unbound* /etc/init.d/unbound* 2>&1
  [ "$SYSTEMD" = 1 ] && { systemctl cat unbound 2>&1 | head -40; systemctl list-unit-files 'unbound*' 2>&1; }
}

# --- configuration experiments: unprivileged scratch daemons in /tmp/c0, never the packaged instance -------------------
base_conf() { # base_conf <dir> <port> <extra server lines...>
  local d=$1 p=$2; mkdir -p "$d"; shift 2
  { echo "server:"; echo "    chroot: \"\""; echo "    username: \"\""; echo "    directory: \"$d\""; echo "    pidfile: \"$d/u.pid\""
    echo "    logfile: \"$d/u.log\""; echo "    use-syslog: no"; echo "    verbosity: 1"; echo "    interface: 127.0.0.1"; echo "    port: $p"
    echo "    access-control: 127.0.0.0/8 allow"; echo "    do-not-query-localhost: no"
    for l in "$@"; do echo "    $l"; done
    echo "remote-control:"; echo "    control-enable: yes"; echo "    control-interface: $d/ctl.sock"; echo "    control-use-cert: no"; } > "$d/unbound.conf"
}
startd() { local d=$1; rm -f "$d/u.pid" "$d/ctl.sock"; unbound -c "$d/unbound.conf" > "$d/start.out" 2>&1; for i in $(seq 1 30); do [ -S "$d/ctl.sock" ] && break; sleep 0.2; done; }
stopd() { local d=$1; unbound-control -c "$d/unbound.conf" stop >/dev/null 2>&1; sleep 0.5; [ -f "$d/u.pid" ] && kill "$(cat $d/u.pid)" 2>/dev/null; return 0; }
ctl() { local d=$1; shift; unbound-control -c "$d/unbound.conf" "$@" 2>&1; }

s_dups() {
  install_quiet; D=$W/dup; rm -rf $D; mkdir -p $D/conf.d
  cat > $D/unbound.conf <<EOF
server:
    chroot: ""
    username: ""
    directory: "$D"
    pidfile: "$D/u.pid"
    use-syslog: no
    logfile: "$D/u.log"
    interface: 127.0.0.1
    port: 5451
    num-threads: 1
    msg-cache-size: 4m
    access-control: 127.0.0.0/8 allow
remote-control:
    control-enable: yes
    control-interface: $D/ctl.sock
    control-use-cert: no
include-toplevel: "$D/conf.d/*.conf"
EOF
  say "A. single-valued options repeated across files (num-threads, msg-cache-size, port)"
  printf 'server:\n    num-threads: 2\n    msg-cache-size: 8m\n    port: 5452\n' > $D/conf.d/10-a.conf
  printf 'server:\n    num-threads: 3\n' > $D/conf.d/20-b.conf
  unbound-checkconf $D/unbound.conf; echo "checkconf rc=$?"; for o in num-threads msg-cache-size port; do echo "-o $o => $(unbound-checkconf -o $o $D/unbound.conf 2>&1)"; done
  startd $D; echo "runtime:"; for o in num-threads msg-cache-size port; do echo "  get_option $o => $(ctl $D get_option $o)"; done; ss -H -lnup | grep unbound; stopd $D
  say "B. list options (interface, access-control) repeated; same netblock with different action"
  printf 'server:\n    interface: 127.0.0.2\n    access-control: 127.0.0.0/8 refuse\n' > $D/conf.d/30-c.conf
  unbound-checkconf $D/unbound.conf; echo "checkconf rc=$?"; for o in interface access-control; do echo "-o $o => $(unbound-checkconf -o $o $D/unbound.conf 2>&1 | tr '\n' '|')"; done
  say "C. duplicate server: section with same single option inside ONE file"
  printf 'server:\n    num-threads: 5\nserver:\n    num-threads: 6\n' > $D/conf.d/40-d.conf
  unbound-checkconf $D/unbound.conf; echo "checkconf rc=$?"; echo "-o num-threads => $(unbound-checkconf -o num-threads $D/unbound.conf 2>&1)"
  rm -f $D/conf.d/40-d.conf
  say "D. forward-zone for the same name defined twice (two files)"
  printf 'forward-zone:\n    name: "."\n    forward-addr: 192.0.2.1\n' > $D/conf.d/50-e.conf; printf 'forward-zone:\n    name: "."\n    forward-addr: 192.0.2.2\n' > $D/conf.d/51-f.conf
  unbound-checkconf $D/unbound.conf; echo "checkconf rc=$?"; unbound-checkconf -o forward-zone $D/unbound.conf 2>&1 | head -4
  rm -f $D/conf.d/50-e.conf $D/conf.d/51-f.conf
  say "E. remote-control section repeated"
  printf 'remote-control:\n    control-enable: no\n' > $D/conf.d/60-g.conf; unbound-checkconf $D/unbound.conf; echo "checkconf rc=$?"; rm -f $D/conf.d/60-g.conf
  say "F. auto-trust-anchor-file repeated with two paths"
  printf 'server:\n    auto-trust-anchor-file: "%s/a.key"\n' $D > $D/conf.d/70-h.conf; printf 'server:\n    auto-trust-anchor-file: "%s/b.key"\n' $D > $D/conf.d/71-i.conf
  unbound-checkconf $D/unbound.conf; echo "checkconf rc=$?"; unbound-checkconf -o auto-trust-anchor-file $D/unbound.conf 2>&1 | head -3; rm -f $D/conf.d/7*.conf
  say "G. include ordering and glob semantics: lexicographic, later file wins for single values?"
  printf 'server:\n    num-threads: 7\n' > $D/conf.d/99-last.conf; printf 'server:\n    num-threads: 8\n' > $D/conf.d/00-first.conf
  for o in num-threads; do echo "-o $o => $(unbound-checkconf -o $o $D/unbound.conf 2>&1)"; done; rm -f $D/conf.d/99-last.conf $D/conf.d/00-first.conf
  say "H. unknown option / bad value / missing include target"
  printf 'server:\n    no-such-option: yes\n' > $D/conf.d/80-j.conf; unbound-checkconf $D/unbound.conf 2>&1 | head -3; echo "rc=$?"; rm -f $D/conf.d/80-j.conf
  printf 'server:\n    num-threads: lots\n' > $D/conf.d/81-k.conf; unbound-checkconf $D/unbound.conf 2>&1 | head -3; rm -f $D/conf.d/81-k.conf
  echo 'include: "/nonexistent/x.conf"' > $D/conf.d/82-l.conf; unbound-checkconf $D/unbound.conf 2>&1 | head -3; echo "rc=$?"; rm -f $D/conf.d/82-l.conf
  say "I. the shipped default config plus a managed fragment (as the agent would add it)"
  unbound-checkconf /etc/unbound/unbound.conf; echo "default rc=$?"
  printf 'server:\n    interface: 127.0.0.1@5335\n    port: 5335\n    do-ip6: yes\n' > /etc/unbound/unbound.conf.d/zz-aa-managed.conf
  unbound-checkconf /etc/unbound/unbound.conf; echo "with fragment rc=$?"; for o in interface port access-control; do echo "-o $o => $(unbound-checkconf -o $o /etc/unbound/unbound.conf 2>&1 | tr '\n' '|')"; done
  rm -f /etc/unbound/unbound.conf.d/zz-aa-managed.conf
}
s_stage() {
  install_quiet; S=$W/stage; rm -rf $S; mkdir -p $S
  say "candidate checks without touching the live include path"
  echo "-- fragment alone (a server: fragment is a valid standalone file?)"; printf 'server:\n    interface: 127.0.0.1@5335\n    port: 5335\n' > $S/frag.conf; unbound-checkconf $S/frag.conf; echo "rc=$?"
  echo "-- staged copy of /etc/unbound with rewritten absolute paths"
  cp -a /etc/unbound $S/etc-unbound; grep -rl '/etc/unbound' $S/etc-unbound | xargs -r sed -i "s#/etc/unbound#$S/etc-unbound#g"
  cp $S/frag.conf $S/etc-unbound/unbound.conf.d/zz-aa-managed.conf; unbound-checkconf $S/etc-unbound/unbound.conf; echo "rc=$?"; unbound-checkconf -o port $S/etc-unbound/unbound.conf
  echo "-- same with an invalid candidate (must fail)"; echo 'server: bogus-option: 1' > $S/etc-unbound/unbound.conf.d/zz-aa-managed.conf; unbound-checkconf $S/etc-unbound/unbound.conf; echo "rc=$?"
  echo "-- wrapper main file that includes the live main file (does it still resolve the live conf.d? duplicates?)"
  printf 'include: "/etc/unbound/unbound.conf"\ninclude: "%s/frag.conf"\n' $S > $S/wrapper.conf; unbound-checkconf $S/wrapper.conf; echo "rc=$?"
  echo "-- checkconf validates referenced files: missing certificate, mismatching key"
  printf 'server:\n    tls-service-key: "/nonexistent.key"\n    tls-service-pem: "/nonexistent.pem"\n    tls-port: 8535\n' > $S/etc-unbound/unbound.conf.d/zz-aa-managed.conf; unbound-checkconf $S/etc-unbound/unbound.conf; echo "rc=$?"
  echo "-- symlinked include target and include of a symlinked directory"
  mkdir -p $S/real; printf 'server:\n    num-threads: 2\n' > $S/real/x.conf; ln -sf $S/real/x.conf $S/etc-unbound/unbound.conf.d/zz-aa-managed.conf; unbound-checkconf $S/etc-unbound/unbound.conf; echo "rc=$?"; unbound-checkconf -o num-threads $S/etc-unbound/unbound.conf
  echo "-- checkconf is read-only? mtimes before/after"; stat -c '%Y %n' /etc/unbound/unbound.conf; unbound-checkconf /etc/unbound/unbound.conf >/dev/null; stat -c '%Y %n' /etc/unbound/unbound.conf
}
s_reload() {
  install_quiet; D=$W/rl; rm -rf $D; base_conf $D 5461 "num-threads: 1" "msg-cache-size: 4m" "prefetch: yes" "harden-glue: yes" "cache-max-ttl: 86400"
  startd $D; say "baseline"; ctl $D status | head -6; P0=$(cat $D/u.pid); ss -H -lnup | grep -E 'unbound' ; echo "pid=$P0"
  chg() { # chg <label> <option> <sed-expr-on-config> [reload|restartcmd]
    local label=$1 opt=$2 expr=$3; sed -i "$expr" $D/unbound.conf
    local before=$(cat $D/u.pid); local chk=$(unbound-checkconf $D/unbound.conf 2>&1 | tail -1)
    ctl $D reload > $D/reload.out 2>&1; sleep 1.2
    local after=$(cat $D/u.pid 2>/dev/null); local eff=$(ctl $D get_option $opt | tr '\n' ' ')
    echo "[$label] checkconf: $chk | reload: $(tr '\n' ' ' < $D/reload.out) | pid $before -> $after | effective $opt: $eff | udp listeners: $(ss -H -lnup | grep unbound | awk '{print $4}' | tr '\n' ' ')"
  }
  say "which changes does 'unbound-control reload' really apply (same pid expected; effective value read back)"
  chg threads num-threads 's/num-threads: 1/num-threads: 2/'
  chg msgcache msg-cache-size 's/msg-cache-size: 4m/msg-cache-size: 8m/'
  chg prefetch prefetch 's/prefetch: yes/prefetch: no/'
  chg harden-glue harden-glue 's/harden-glue: yes/harden-glue: no/'
  chg cache-max-ttl cache-max-ttl 's/cache-max-ttl: 86400/cache-max-ttl: 3600/'
  chg verbosity verbosity 's/verbosity: 1/verbosity: 2/'
  chg access-control access-control 's#access-control: 127.0.0.0/8 allow#access-control: 127.0.0.0/8 allow\n    access-control: ::1/128 allow#'
  chg port port 's/port: 5461/port: 5462/'
  chg interface-add interface 's#interface: 127.0.0.1#interface: 127.0.0.1\n    interface: ::1#'
  say "after the port/interface changes: restart needed? (listeners + pid)"; ss -H -lnup | grep unbound; ctl $D status | head -3
  say "unbound-control reload_keep_cache supported?"; ctl $D reload_keep_cache | head -2
  say "restart (stop + start) applies listener changes"; stopd $D; startd $D; ss -H -lnup | grep unbound; ctl $D get_option port; ctl $D get_option interface
  stopd $D
}
s_apparmor() {
  install_quiet; say "AppArmor profile state for the packaged binary"; aa-status 2>&1 | grep -iE 'unbound|profiles are loaded' | head; ls -l /etc/apparmor.d/usr.sbin.unbound /etc/apparmor.d/local/usr.sbin.unbound 2>&1; grep -vE '^\s*#|^\s*$' /etc/apparmor.d/usr.sbin.unbound 2>/dev/null | head -60
  D=$W/aa; rm -rf $D; mkdir -p $D; printf 'server:\n    chroot: ""\n    username: ""\n    port: 5491\n    interface: 127.0.0.1\n    pidfile: "%s/u.pid"\n' $D > $D/u.conf
  say "packaged binary reading a config from a scratch path"; command unbound -c $D/u.conf 2>&1 | head -3; sleep 1; pkill -f "$D/u.conf"
  say "config under /etc/unbound/"; mkdir -p /etc/unbound/aa-probe; cp $D/u.conf /etc/unbound/aa-probe/u.conf; command unbound -c /etc/unbound/aa-probe/u.conf 2>&1 | head -3; sleep 1; pkill -f aa-probe/u.conf; rm -rf /etc/unbound/aa-probe
  dmesg 2>/dev/null | grep -i 'apparmor.*unbound' | tail -5
}
s_dnssec() {
  install_quiet; D=$W/dnssec; rm -rf $D; mkdir -p $D; cd $D
  for z in example.test bogus.test; do
    printf '$ORIGIN %s.\n$TTL 300\n@ IN SOA ns.%s. hostmaster.%s. 1 3600 600 86400 300\n@ IN NS ns.%s.\nns IN A 127.0.0.1\nwww IN A 192.0.2.10\n' $z $z $z $z > $z.zone
    ksk=$(ldns-keygen -a ECDSAP256SHA256 -k $z 2>/dev/null); zsk=$(ldns-keygen -a ECDSAP256SHA256 $z 2>/dev/null)
    ldns-signzone $z.zone $ksk $zsk > /dev/null 2>$z.sign.err; echo "signzone $z rc=$? files: $(ls | tr '\n' ' ')"
    cp $ksk.key $z.ksk.key
  done
  sed -i 's/192\.0\.2\.10/192.0.2.66/' bogus.test.zone.signed
  cat > auth.conf <<EOF
server:
    chroot: ""
    username: ""
    directory: "$D"
    pidfile: "$D/auth.pid"
    logfile: "$D/auth.log"
    use-syslog: no
    interface: 127.0.0.1
    port: 5471
    access-control: 127.0.0.0/8 allow
    module-config: "iterator"
auth-zone:
    name: "example.test"
    zonefile: "$D/example.test.zone.signed"
    for-downstream: yes
auth-zone:
    name: "bogus.test"
    zonefile: "$D/bogus.test.zone.signed"
    for-downstream: yes
EOF
  cat > res.conf <<EOF
server:
    chroot: ""
    username: ""
    directory: "$D"
    pidfile: "$D/res.pid"
    logfile: "$D/res.log"
    use-syslog: no
    verbosity: 2
    interface: 127.0.0.1
    port: 5472
    access-control: 127.0.0.0/8 allow
    do-not-query-localhost: no
    trust-anchor-file: "$D/example.test.ksk.key"
    trust-anchor-file: "$D/bogus.test.ksk.key"
stub-zone:
    name: "example.test"
    stub-addr: 127.0.0.1@5471
stub-zone:
    name: "bogus.test"
    stub-addr: 127.0.0.1@5471
EOF
  say "config validity (checkconf)"; unbound-checkconf auth.conf; echo "auth rc=$?"; unbound-checkconf res.conf; echo "res rc=$?"
  unbound -c auth.conf; unbound -c res.conf; sleep 2
  say "process readiness"; ss -H -lnup | grep unbound
  say "diagnostics: authoritative side directly, signed zone head, logs"; head -12 example.test.zone.signed | cut -c1-120; head -3 example.test.sign.err 2>/dev/null
  dig @127.0.0.1 -p 5471 www.example.test A +dnssec +time=3 +tries=1 2>&1 | grep -E 'status:|flags:|^www'; tail -5 auth.log 2>/dev/null
  say "recursive resolution + DNSSEC (flags: ad = authenticated data)"
  for q in "www.example.test" "www.bogus.test" "nonexistent.example.test"; do echo "== $q"; dig @127.0.0.1 -p 5472 $q A +dnssec +time=3 +tries=1 2>&1 | grep -E 'status:|flags:|^www|^nonex|EDE|Extended' ; done
  echo "== www.bogus.test with checking disabled (+cd): resolution without validation"; dig @127.0.0.1 -p 5472 www.bogus.test A +cd +time=3 +tries=1 2>&1 | grep -E 'status:|flags:|^www'
  echo "== log lines about validation"; grep -iE 'bogus|validat|signature' res.log | tail -5
  pkill -f "$D/auth.conf"; pkill -f "$D/res.conf"; cd /
}
s_internet_dnssec() {
  install_quiet; D=$W/net; rm -rf $D; mkdir -p $D
  say "the packaged trust anchor and hints against the real root (needs Internet; informational)"
  cp /var/lib/unbound/root.key $D/root.key; chown unbound:unbound $D/root.key 2>/dev/null
  cat > $D/unbound.conf <<EOF
server:
    chroot: ""
    username: ""
    directory: "$D"
    pidfile: "$D/u.pid"
    logfile: "$D/u.log"
    use-syslog: no
    interface: 127.0.0.1
    port: 5481
    access-control: 127.0.0.0/8 allow
    auto-trust-anchor-file: "$D/root.key"
    $( [ -f /usr/share/dns/root.hints ] && echo "root-hints: \"/usr/share/dns/root.hints\"" )
EOF
  unbound-checkconf $D/unbound.conf; echo "rc=$?"; unbound -c $D/unbound.conf; sleep 2
  for q in "example.com A" "cloudflare.com A" "dnssec-failed.org A"; do echo "== $q"; dig @127.0.0.1 -p 5481 $q +dnssec +time=8 +tries=1 2>&1 | grep -E 'status:|flags:'; done
  echo "-- trust anchor file after the run (RFC 5011 state kept in the file):"; head -c 400 $D/root.key; echo; stat -c '%U:%G %a %y %n' $D/root.key
  pkill -f "$D/unbound.conf"
}
s_dot() {
  install_quiet; D=$W/dot; rm -rf $D; mkdir -p $D; cd $D
  say "test PKI"; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ca.key -out ca.pem -subj "/CN=c0 test CA" -days 3 2>/dev/null
  mkleaf() { # mkleaf <name> <san>
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout $1.key -out $1.csr -subj "/CN=$1" 2>/dev/null
    printf "subjectAltName=$2\nextendedKeyUsage=serverAuth\n" > $1.ext
    openssl x509 -req -in $1.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out $1.pem -days 2 -extfile $1.ext -set_serial $(( RANDOM + 1000 )) 2>/dev/null; }
  mkleaf leaf1 "DNS:unbound.c0.test,IP:127.0.0.1"; mkleaf leaf2 "DNS:unbound.c0.test,IP:127.0.0.1"; mkleaf wrong "DNS:other.c0.test"
  cp leaf1.key srv.key; cp leaf1.pem srv.pem
  chk() { openssl s_client -connect 127.0.0.1:8535 -servername unbound.c0.test -verify_hostname "${1:-unbound.c0.test}" -CAfile ca.pem -verify_return_error </dev/null 2>&1 | grep -E 'Verification|Verify return|verify error|alert|error' | head -3; openssl s_client -connect 127.0.0.1:8535 -servername unbound.c0.test </dev/null 2>/dev/null | openssl x509 -noout -serial 2>/dev/null; }
  for variant in rootkey unboundkey; do
    say "=== daemon dropping privileges to user unbound, key variant: $variant"
    [ $variant = rootkey ] && { chown root:root srv.key; chmod 600 srv.key; } || { chown root:unbound srv.key; chmod 640 srv.key; }
    chmod 755 $D; chmod 644 srv.pem
    cat > u.conf <<EOF
server:
    chroot: ""
    username: "unbound"
    directory: "$D"
    pidfile: "$D/u.pid"
    logfile: "$D/u.log"
    use-syslog: no
    verbosity: 2
    interface: 127.0.0.1@5491
    interface: 127.0.0.1@8535
    tls-port: 8535
    port: 5491
    tls-service-key: "$D/srv.key"
    tls-service-pem: "$D/srv.pem"
    access-control: 127.0.0.0/8 allow
remote-control:
    control-enable: yes
    control-interface: $D/ctl.sock
    control-use-cert: no
EOF
    chmod 644 u.conf; rm -f u.pid ctl.sock u.log; touch u.log; chown unbound u.log 2>/dev/null; chown unbound $D 2>/dev/null
    unbound-checkconf u.conf; echo "checkconf rc=$?"
    unbound -c u.conf; for i in $(seq 1 30); do [ -S ctl.sock ] && break; sleep 0.2; done; sleep 1
    echo "-- DoT handshake, correct name:"; chk
    echo "-- DoT handshake, wrong expected name (must fail):"; chk other.c0.test
    echo "-- replace certificate with leaf2 (valid), reload:"; cp leaf2.key srv.key; cp leaf2.pem srv.pem; [ $variant = rootkey ] && { chown root:root srv.key; chmod 600 srv.key; } || { chown root:unbound srv.key; chmod 640 srv.key; }
    echo "expected new serial: $(openssl x509 -in leaf2.pem -noout -serial)"; unbound-control -c u.conf reload 2>&1 | head -3; sleep 1.5; chk
    echo "-- replace with a MISMATCHED key/cert pair, checkconf then reload:"; cp leaf1.key srv.key; cp leaf2.pem srv.pem; [ $variant = rootkey ] && { chown root:root srv.key; chmod 600 srv.key; } || { chown root:unbound srv.key; chmod 640 srv.key; }
    unbound-checkconf u.conf; echo "checkconf rc=$?"; unbound-control -c u.conf reload 2>&1 | head -3; sleep 1.5; echo "after bad reload: process alive? $(pgrep -f "$D/u.conf" | wc -l)"; chk; tail -5 u.log
    echo "-- replace with WRONG-NAME certificate (valid chain, SAN mismatch), reload:"; cp wrong.key srv.key; cp wrong.pem srv.pem; [ $variant = rootkey ] && { chown root:root srv.key; chmod 600 srv.key; } || { chown root:unbound srv.key; chmod 640 srv.key; }
    unbound-control -c u.conf reload 2>&1 | head -3; sleep 1.5; chk; echo "(checkconf does not know the expected name: rc $(unbound-checkconf u.conf >/dev/null 2>&1; echo $?))"
    pkill -f "$D/u.conf"; sleep 1; cp leaf1.key srv.key; cp leaf1.pem srv.pem
    echo "-- does a plain (5491) listener survive a DoT-only failure? (restart with missing cert)"
    mv srv.pem srv.pem.gone; unbound -c u.conf 2>&1 | head -3; sleep 1; echo "alive after start with missing pem: $(pgrep -f "$D/u.conf" | wc -l)"; ss -H -lntup | grep unbound; mv srv.pem.gone srv.pem; pkill -f "$D/u.conf"; sleep 1
  done
  cd /
}
s_rollback() {
  install_quiet; say "installed set"; unbound_pkgs
  say "versions the archive offers (unbound, libunbound8)"; apt-cache madison unbound libunbound8 2>&1
  pk=$(dpkg-query -W -f='${Package}\n' 'unbound' 'libunbound*' 'unbound-anchor' 'dns-root-data' 2>/dev/null | sort -u)
  say "plan: previous version of each installed unbound-family package, if any"
  args=""; for p in $pk; do cur=$(dpkg-query -W -f='${Version}' $p); prev=$(apt-cache madison $p | awk '{print $3}' | sort -u | grep -vxF "$cur" | head -1); echo "$p installed=$cur previous_available=${prev:-none}"; [ -n "$prev" ] && [ "$p" != dns-root-data ] && args="$args $p=$prev"; done
  echo "args:$args"
  say "simulation of the downgrade"; apt-get -s install --allow-downgrades --no-install-recommends $args 2>&1 | grep -E '^(Inst|Remv|E:|The following)' | head -20
  say "real downgrade (config untouched), then verify"; cp -a /etc/unbound $W/etc-unbound.keep
  apt-get install -y --allow-downgrades --no-install-recommends $args 2>&1 | tail -6; echo "rc=${PIPESTATUS[0]}"
  unbound_pkgs; diff -r $W/etc-unbound.keep /etc/unbound && echo "/etc/unbound identical after the downgrade"; unbound-checkconf 2>&1 | tail -1
  say "what the upgrade back would change (exact package list, as the agent would validate it)"
  apt-get -s install --only-upgrade --no-install-recommends unbound 2>&1 | grep -E '^(Inst|Remv|E:|The following|[0-9]+ upgraded)'
  say "upgrade back (only the unbound family), verify nothing else changed"
  dpkg-query -W -f='${Package} ${Version}\n' | sort > $W/all.before; apt-get install -y --only-upgrade --no-install-recommends $(echo $pk | sed 's/dns-root-data//') 2>&1 | tail -3
  dpkg-query -W -f='${Package} ${Version}\n' | sort > $W/all.after; diff $W/all.before $W/all.after
}
s_systemd() {
  [ "$SYSTEMD" = 1 ] || { say "no systemd as PID 1 here: unit behaviour NOT tested in this environment"; return; }
  say "packaged unit with the unpack-then-configure approach and a loopback fragment"; approach unpack >/dev/null 2>&1
  systemctl show unbound -p Type -p ExecStart -p ExecReload -p User -p MainPID -p ActiveState -p UnitFileState 2>&1 | cut -c1-200
  ss -H -lntup | grep unbound
  echo "-- reload via systemctl keeps the pid?"; p=$(systemctl show unbound -p MainPID --value); systemctl reload unbound 2>&1; sleep 1; echo "pid $p -> $(systemctl show unbound -p MainPID --value)"
  echo "-- restart"; systemctl restart unbound 2>&1; sleep 1; echo "pid -> $(systemctl show unbound -p MainPID --value)"; ss -H -lnup | grep unbound
  echo "-- control socket and stats as the agent would read them"; ls -l /run/unbound.ctl 2>&1; unbound-control status 2>&1 | head -3; unbound-control stats_noreset 2>&1 | head -5
  echo "-- unit drop-in support (a drop-in must not be needed): systemctl cat"; systemctl cat unbound 2>&1 | head -30
  echo "-- resolver services untouched:"; systemctl is-active systemd-resolved 2>&1; ls -l /etc/resolv.conf; listeners | grep ':53 '
  echo "-- boot persistence (reboot not possible in CI): enabled?"; systemctl is-enabled unbound 2>&1
  say "disable --now to leave a clean state"; systemctl disable --now unbound >/dev/null 2>&1
}

s_distro() {
  say "os-release"; grep -E '^(ID|VERSION_ID|VERSION_CODENAME|PRETTY_NAME)=' /etc/os-release; dpkg --print-architecture; dpkg --print-foreign-architectures
  say "candidate packages (R6.3 C1: real package evidence for the distribution matrix)"
  for p in unbound unbound-anchor unbound-host libunbound8 dns-root-data; do printf '%s: ' $p; apt-cache policy $p 2>/dev/null | awk '/Candidate:/{print $2}' | head -1; done
  say "unbound dependencies and recommendations"; apt-cache depends unbound 2>/dev/null | grep -E 'Depends|Recommends|Suggests'
  install_quiet
  say "installed set"; unbound_pkgs; command -v unbound unbound-checkconf unbound-control unbound-anchor 2>&1
  say "trust anchor provisioning by the package"; ls -l /var/lib/unbound/ /usr/share/dns/ 2>&1; dpkg -S /var/lib/unbound/root.key 2>&1; dpkg -S /usr/share/dns/root.key 2>&1
  grep -rn "auto-trust-anchor-file\|trust-anchor-file\|root-hints" /etc/unbound 2>/dev/null
  say "shipped configuration includes"; ls -l /etc/unbound /etc/unbound/unbound.conf.d 2>&1
  say "service state straight after a plain install"; if [ "$SYSTEMD" = 1 ]; then systemctl is-enabled unbound 2>&1; systemctl is-active unbound 2>&1; systemctl show unbound -p MainPID -p ActiveEnterTimestamp -p FragmentPath -p DropInPaths 2>&1; else echo "no systemd as PID 1 here"; fi
  listeners | grep -i unbound
  say "unbound-checkconf on the shipped configuration"; unbound-checkconf 2>&1 | tail -3
  say "the read-only commands the C1 discovery uses, as they answer on this distribution"
  dpkg-query -W -f='${Package} ${Version}\n' unbound unbound-anchor 'libunbound*' dns-root-data unbound-host 2>&1 | head
  dpkg -S /usr/sbin/unbound 2>&1; unbound-checkconf -o port /etc/unbound/unbound.conf 2>&1; unbound-checkconf -o interface /etc/unbound/unbound.conf 2>&1
}

tools
want env && emit env s_env && cat "$OUT/env.txt"
for s in distro install locks pkgfiles dups stage reload dnssec internet_dnssec dot rollback apparmor systemd; do
  if want $s; then emit $s s_$s; echo; echo "=================== SECTION $s"; cat "$OUT/$s.txt"; fi
done
echo "=================== DONE"
