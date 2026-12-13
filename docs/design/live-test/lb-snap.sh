#!/usr/bin/env bash
# Evidence snapshot on TEST-LB. Read-only. Run as root.
#   ./lb-snap.sh <evidence-dir> <label>
# Always uses the real ipvsadm, never the fault-injection shim.
set -u
OUT=${1:?evidence dir}; LABEL=${2:?label}
D="$OUT/$(date +%Y%m%dT%H%M%S)-$LABEL"; mkdir -p "$D"
IPVSADM=${AA_REAL_IPVSADM:-/usr/sbin/ipvsadm}
STATE=${AA_STATE_DIR:-/var/lib/adguard-admin-agent}
CONF=${AA_CONF:-/etc/keepalived/keepalived.conf}
IF=${LB_IF:-ens33}
run() { local f=$1; shift; { echo "# $*"; "$@" 2>&1; } > "$D/$f" || true; }
date -u +%FT%TZ > "$D/time"
run ipvsadm-stats.txt   "$IPVSADM" -Ln --stats --exact
run ipvsadm-rate.txt    "$IPVSADM" -Ln --rate --exact
run ipvsadm-conns.txt   "$IPVSADM" -Lnc
run ipvsadm-table.txt   "$IPVSADM" -Ln
run addr.txt            ip -br addr show dev "$IF"
run addr6-detail.txt    ip -6 addr show dev "$IF"
run keepalived-unit.txt systemctl show keepalived -p MainPID -p ActiveState -p SubState -p ActiveEnterTimestamp -p ExecMainStartTimestamp -p NRestarts
run agent-unit.txt      systemctl show adguard-admin-agent -p MainPID -p ActiveState -p ActiveEnterTimestamp
run versions.txt        bash -c 'keepalived --version 2>&1 | head -3; /usr/local/bin/adguard-admin-agent version; uname -sr; dpkg -l keepalived ipvsadm 2>/dev/null | tail -2'
run modules.txt         bash -c 'lsmod | grep -E "^ip_vs|nf_conntrack " ; sysctl net.ipv4.vs.backup_only'
{ sha256sum "$CONF" 2>&1; for f in lkg.conf prev.conf; do sha256sum "$STATE/keepalived/$f" 2>&1; done; cat "$STATE/keepalived/lkg.json" 2>&1; echo; } > "$D/conf-hashes.txt"
run state-files.txt     bash -c "ls -l --time-style=full-iso '$STATE/keepalived' '$STATE/desired' 2>&1; stat -c '%a %U:%G %n' '$STATE'/keepalived/* 2>&1"
for f in txn.json failed.json drained.json; do [ -f "$STATE/keepalived/$f" ] && cp -p "$STATE/keepalived/$f" "$D/$f"; done
cp -p "$CONF" "$D/keepalived.conf" 2>/dev/null
journalctl -u keepalived --since "-30min" --no-pager > "$D/journal-keepalived.txt" 2>&1
journalctl -u adguard-admin-agent --since "-30min" --no-pager > "$D/journal-agent.txt" 2>&1
echo "snapshot: $D"
