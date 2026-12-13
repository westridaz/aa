#!/usr/bin/env bash
# Fault injection for TEST-LB ONLY. Never run this on a production host.
#   lb-shims.sh install            install the shims and restart the AGENT (not keepalived)
#   lb-shims.sh remove             remove everything this script installed and restart the agent
#   lb-shims.sh status
#   lb-shims.sh arm <flag> [value] create a fault flag under /run/aa-test
#   lb-shims.sh disarm <flag>|all
#
# What it changes, and nothing else:
#   /opt/aa-test/bin/{keepalived,ipvsadm}      wrappers, on the AGENT's PATH only (agent drop-in)
#   /opt/aa-test/{exec-reload.sh,start-gate.sh} used by a keepalived.service drop-in
#   /etc/systemd/system/keepalived.service.d/aa-test.conf
#   /etc/systemd/system/adguard-admin-agent.service.d/aa-test-path.conf
#   /run/aa-test/*                              fault flags (tmpfs: gone after a reboot)
# Nothing is faulty until a flag is armed. The wrappers pass everything through to
# the real binaries. Flags (value in brackets):
#   reject-config         keepalived --config-test fails, echoing a secret-shaped line
#   slow-config-test [s]  config-test sleeps first (default 20)
#   fail-reload-sched <s> reload fails while the ACTIVE file has "lvs_sched <s>"
#   fail-reload-all       every reload fails
#   slow-reload [s]       reload sleeps first (default 20), then reloads
#   distort-sched <s>     agent's `ipvsadm -Ln` hides all real servers while the active file has "lvs_sched <s>"
#   slow-ipvsadm [s]      agent's `ipvsadm -Ln` sleeps first (default 15)
#   fail-start            any (re)start of keepalived.service fails in ExecStartPre
set -eu
ROOT=${AA_TEST_ROOT:-}
OPT=$ROOT/opt/aa-test; RUN=${AA_TEST_RUN:-$ROOT/run/aa-test}
KDROP=$ROOT/etc/systemd/system/keepalived.service.d/aa-test.conf
ADROP=$ROOT/etc/systemd/system/adguard-admin-agent.service.d/aa-test-path.conf
CONF=${AA_CONF:-/etc/keepalived/keepalived.conf}
need_root() { [ "$(id -u)" = 0 ] || [ -n "$ROOT" ] || { echo "run as root" >&2; exit 1; }; }
real() { local v=AA_REAL_$(echo "$1" | tr a-z A-Z); [ -n "${!v:-}" ] && { echo "${!v}"; return; }; PATH=/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin command -v "$1" || { echo "no $1 found" >&2; exit 1; }; }
sysd() { [ -n "$ROOT" ] || "$@"; }

case "${1:-}" in
install)
  need_root
  RK=$(real keepalived); RI=$(real ipvsadm)
  mkdir -p "$OPT/bin" "$RUN" "$(dirname "$KDROP")" "$(dirname "$ADROP")"
  cat > "$OPT/bin/keepalived" <<SH
#!/bin/sh
D=$RUN
case " \$* " in *" --config-test "*|*" --config-test="*)
  if [ -e \$D/slow-config-test ]; then n=\$(cat \$D/slow-config-test 2>/dev/null); sleep "\${n:-20}"; fi
  if [ -e \$D/reject-config ]; then
    echo "(Line 7) unknown keyword 'aa_test_injected' near: auth_pass TESTSECRET1" >&2
    echo "  cannot open \$(echo "\$*" | sed -n 's/.*--use-file=\\([^ ]*\\).*/\\1/p')" >&2
    exit 6
  fi;;
esac
exec $RK "\$@"
SH
  cat > "$OPT/bin/ipvsadm" <<SH
#!/bin/sh
D=$RUN
if [ "\$1" = "-Ln" ]; then
  if [ -e \$D/slow-ipvsadm ]; then n=\$(cat \$D/slow-ipvsadm 2>/dev/null); sleep "\${n:-15}"; fi
  if [ -e \$D/distort-sched ] && grep -q "lvs_sched \$(cat \$D/distort-sched)" $CONF 2>/dev/null; then
    $RI "\$@" | grep -v '^  -> '; exit 0
  fi
fi
exec $RI "\$@"
SH
  cat > "$OPT/exec-reload.sh" <<SH
#!/bin/sh
D=$RUN
if [ -e \$D/slow-reload ]; then n=\$(cat \$D/slow-reload 2>/dev/null); sleep "\${n:-20}"; fi
if [ -e \$D/fail-reload-all ] || { [ -e \$D/fail-reload-sched ] && grep -q "lvs_sched \$(cat \$D/fail-reload-sched)" $CONF 2>/dev/null; }; then
  echo "aa-test: injected reload failure" >&2; exit 1
fi
exec /bin/kill -HUP "\$MAINPID"
SH
  cat > "$OPT/start-gate.sh" <<SH
#!/bin/sh
[ -e $RUN/fail-start ] && { echo "aa-test: injected start failure" >&2; exit 1; }
exit 0
SH
  chmod 0755 "$OPT"/bin/* "$OPT"/*.sh
  printf '[Service]\nExecReload=\nExecReload=%s\nExecStartPre=%s\n' "/opt/aa-test/exec-reload.sh" "/opt/aa-test/start-gate.sh" > "$KDROP"
  printf '[Service]\nEnvironment=PATH=/opt/aa-test/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n' > "$ADROP"
  sysd systemctl daemon-reload
  sysd systemctl restart adguard-admin-agent
  echo "installed. real keepalived=$RK ipvsadm=$RI. keepalived itself was NOT restarted."
  echo "check: systemctl cat keepalived | sed -n '/aa-test/,\$p'";;
remove)
  need_root
  rm -rf "$RUN" "$OPT" "$KDROP" "$ADROP"
  rmdir "$(dirname "$KDROP")" "$(dirname "$ADROP")" 2>/dev/null || true
  sysd systemctl daemon-reload
  sysd systemctl restart adguard-admin-agent
  echo "removed; agent restarted; keepalived untouched.";;
status)
  ls -l "$OPT" "$OPT/bin" "$RUN" "$KDROP" "$ADROP" 2>&1 || true;;
arm)
  need_root; mkdir -p "$RUN"; f=${2:?flag}
  case "$f" in reject-config|slow-config-test|fail-reload-sched|fail-reload-all|slow-reload|distort-sched|slow-ipvsadm|fail-start) ;;
    *) echo "unknown flag $f" >&2; exit 2;; esac
  printf '%s' "${3:-}" > "$RUN/$f"; echo "armed $f ${3:-}";;
disarm)
  need_root; if [ "${2:-}" = all ]; then rm -f "$RUN"/*; echo "all flags cleared"; else rm -f "$RUN/${2:?flag}"; echo "disarmed $2"; fi;;
*) sed -n '2,24p' "$0"; exit 2;;
esac
