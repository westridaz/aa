#!/usr/bin/env bash
# R6.3 C0: READ-ONLY discovery of an existing, manually installed Unbound (for TEST-DNS). Run as root (or with sudo) ON THE HOST.
#   sudo ./test-dns-unbound-discovery.sh > /root/unbound-discovery-$(hostname)-$(date +%Y%m%d).txt
# What it does NOT do: write, restart, reload, install, run apt-get update, run unbound-anchor, run unbound-control commands that change
# anything, read private keys, or print the contents of any *.key, *.pem key or AdGuardHome.yaml. Certificates are described with
# `openssl x509` on the CERTIFICATE file only. Key files are only stat()ed (owner, mode, size), never opened.
# Review the output before you send it: it names paths, hostnames and addresses of your environment, nothing secret by design.
set -u
export LC_ALL=C
h() { printf '\n##### %s\n' "$*"; }
run() { printf '$ %s\n' "$*"; "$@" 2>&1 | head -${LINES_MAX:-120}; }
h "host"; run hostname -f; run date -u +%FT%TZ; run uname -srm; grep -E '^(PRETTY_NAME|VERSION_ID|VERSION_CODENAME)=' /etc/os-release; cat /etc/debian_version 2>/dev/null
h "package state (read-only)"; run dpkg-query -W -f='${Package} ${Version} ${Status}\n' 'unbound*' 'libunbound*' dns-root-data 'resolvconf' 'openresolv' 'unattended-upgrades'
run apt-cache policy unbound libunbound8
run apt-cache madison unbound
h "binary"; run unbound -V; run which -a unbound unbound-control unbound-checkconf unbound-anchor
h "systemd unit"; run systemctl is-enabled unbound; run systemctl is-active unbound
run systemctl show unbound -p MainPID -p ActiveEnterTimestamp -p ExecStart -p ExecReload -p User -p FragmentPath -p DropInPaths -p UnitFileState
run systemctl cat unbound
run ls -l /etc/systemd/system/unbound.service.d/ /etc/systemd/system/multi-user.target.wants/ 2>/dev/null
h "listening sockets"; run ss -lntup
h "configuration tree (names, owners, modes, sizes, sha256; contents of *.conf only)"
run ls -laR /etc/unbound
find /etc/unbound /etc/default/unbound -type f -o -type l 2>/dev/null | sort | while read -r f; do
  case "$f" in *.key|*key.pem|*privkey*|*unbound_server.pem|*unbound_control.pem) printf 'KEY-FILE (not read) %s ' "$f"; stat -c '%U:%G %a %s bytes' "$f";; *) printf '%s  %s\n' "$(sha256sum "$f" 2>/dev/null | cut -c1-64)" "$f";; esac
done
find /etc/unbound -type l -printf 'symlink: %p -> %l\n' 2>/dev/null
h "package ownership and modification state of config files"; run dpkg -V unbound
for f in $(find /etc/unbound -type f -name '*.conf' 2>/dev/null | sort); do printf '%s: ' "$f"; dpkg -S "$f" 2>&1 | head -1; done
h "effective configuration (unbound-checkconf reads, never writes)"; run unbound-checkconf
for o in interface port do-ip4 do-ip6 do-udp do-tcp access-control num-threads msg-cache-size rrset-cache-size prefetch prefetch-key cache-min-ttl cache-max-ttl serve-expired qname-minimisation hide-identity hide-version harden-glue harden-dnssec-stripped aggressive-nsec verbosity log-queries use-syslog logfile chroot username directory pidfile auto-trust-anchor-file trust-anchor-file root-hints tls-port tls-service-key tls-service-pem tls-upstream tls-cert-bundle forward-zone stub-zone local-zone private-address domain-insecure val-permissive-mode module-config so-reuseport incoming-num-tcp outgoing-range; do
  v=$(unbound-checkconf -o "$o" 2>&1 | tr '\n' '|' | cut -c1-300); printf '%-26s %s\n' "$o" "$v"
done
h "configuration files (*.conf only, comments kept)"
for f in $(find /etc/unbound -type f -name '*.conf' 2>/dev/null | sort) /etc/default/unbound; do [ -f "$f" ] && { printf '\n----- %s\n' "$f"; sed -n '1,200p' "$f"; }; done
h "control interface (read-only queries)"
if [ -S /run/unbound.ctl ] || unbound-control status >/dev/null 2>&1; then run unbound-control status; run unbound-control get_option num-threads; run unbound-control get_option interface; run unbound-control get_option tls-service-pem; else echo "unbound-control not reachable (remote-control disabled or other socket): nothing queried"; fi
h "DNSSEC material"; run ls -l /var/lib/unbound/ /usr/share/dns/ 2>/dev/null
stat -c '%U:%G %a %y %n' /var/lib/unbound/root.key /usr/share/dns/root.hints 2>&1
head -c 600 /var/lib/unbound/root.key 2>/dev/null | head -6
h "certificates referenced by the configuration (certificate files only: subject, issuer, SAN, validity, fingerprint)"
for c in $(unbound-checkconf -o tls-service-pem 2>/dev/null; unbound-checkconf -o tls-cert-bundle 2>/dev/null; unbound-checkconf -o control-cert-file 2>/dev/null | head -1); do
  [ -f "$c" ] || { echo "$c: not a readable file"; continue; }
  echo "== $c ($(stat -c '%U:%G %a' "$c"), $(stat -c %y "$c" | cut -c1-19))"
  openssl x509 -in "$c" -noout -subject -issuer -dates -serial -fingerprint -sha256 -ext subjectAltName,extendedKeyUsage 2>&1 | head -12
  echo "chain certificates in file: $(grep -c 'BEGIN CERTIFICATE' "$c")"
done
for k in $(unbound-checkconf -o tls-service-key 2>/dev/null); do printf 'key file (NOT read): %s ' "$k"; stat -c '%U:%G %a %s bytes, symlink-target %N' "$k" 2>&1; done
h "certificate delivery on this host (existing receiver, names only)"; run ls -l /etc/adguardhome/certs/ /usr/local/sbin/adguard-cert-deploy /etc/adguardhome/cert-deploy-hostname
run ls -la /etc/letsencrypt/live 2>/dev/null
h "resolver and policy files that package installs touch"
run ls -l /etc/resolv.conf; run cat /etc/resolv.conf; run systemctl is-active systemd-resolved; run resolvectl status
run ls -l /usr/sbin/policy-rc.d /etc/apt/apt.conf.d/; run cat /etc/apt/apt.conf.d/20auto-upgrades /etc/apt/apt.conf.d/50unattended-upgrades
run systemctl list-timers --all 'apt-daily*'
h "what AdGuard Home uses upstream (keys upstream_dns and bootstrap_dns only; the rest of the file is not printed)"
for y in /opt/AdGuardHome/AdGuardHome.yaml /etc/AdGuardHome/AdGuardHome.yaml; do [ -f "$y" ] && { echo "== $y"; grep -nE -A8 '^\s*(upstream_dns|bootstrap_dns|upstream_mode|fallback_dns):' "$y" | grep -vE 'password|hash|token' | head -40; }; done
run systemctl is-active AdGuardHome adguard-admin-agent
h "agent view (read-only), if the agent is installed"; run /usr/local/bin/adguard-admin-agent version
h "done"; echo "No file was written, no service touched."
