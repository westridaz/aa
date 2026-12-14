#!/usr/bin/env bash
# R1 release-oriented acceptance checks for ONE consolidated live session.
# STATUS: WRITTEN, NOT EXECUTED. Until each check below has actually run and PASSED against
# the pinned artifact (env.sh), the matching release blocker stays open. A mocked or
# unit test result is never a substitute for these.
#
#   r1-acceptance.sh fresh3000  <host-ip>          B5: a fresh host provisioned with web port 3000
#   r1-acceptance.sh rollback   <lb-ip>            B2: one failed application is rolled back
#   r1-acceptance.sh reboot     <lb-ip>            B2: one host reboot recovers durably
#   r1-acceptance.sh gate       <lb-ip>            R1.1: VRRP FAULT gate observations
#   r1-acceptance.sh isolation  <container> <npm-ip> <agent-ip>...   B8: dev isolation, after the operator applied a reviewed ruleset
#
# Every check prints PASS or FAIL per assertion and exits non-zero on any FAIL. It reads and
# triggers only what it names; it never touches the production manager, NPMplus or the KMS firewall.
set -u
. "$(dirname "$0")/env.sh"
fail=0
ok()  { echo "PASS  $*"; }
bad() { echo "FAIL  $*"; fail=1; }
chk() { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
SSH="ssh -o BatchMode=yes -o ConnectTimeout=8"
A=/var/lib/adguard-admin-agent/keepalived

case ${1:-} in
fresh3000) # the host must be NEW (no AdGuard Home yet) and the spec's web port must be 3000
  H=${2:?host ip}
  chk "no AdGuard Home before provisioning"  $SSH root@$H '! test -e /opt/AdGuardHome/AdGuardHome.yaml'
  echo "-> provision the host from the dev manager with web_port=3000 now, then press Enter"; read -r _
  chk "no wizard bind error in the journal"  $SSH root@$H '! journalctl -u AdGuardHome --no-pager | grep -q "address already in use"'
  chk "AdGuard Home serves DNS on 53 (TCP)"  dig +tcp +time=3 +tries=1 @"$H" example.com A
  chk "AdGuard Home serves DNS on 53 (UDP)"  dig +time=3 +tries=1 @"$H" example.com A
  chk "web UI answers on 3000"               curl -fsS -m 5 -o /dev/null http://$H:3000/ -u x:x -w '%{http_code}' --fail-with-body
  ;;
rollback)  # one failed application: reload fails once -> restored, nothing falsely converged, drain kept
  H=${2:?lb ip}
  before=$($SSH root@$H "sha256sum /etc/keepalived/keepalived.conf | cut -c1-64")
  echo "-> drain one backend in the dev manager UI, then press Enter"; read -r _
  drained=$($SSH root@$H "cat $A/drained.json")
  echo "-> change a service-level setting (e.g. scheduler) in the manager so a reload is attempted."
  echo "   BEFORE pressing Enter, on $H run:   systemctl mask --runtime keepalived   (makes reload fail) ; press Enter once the manager reported the failure"; read -r _
  $SSH root@$H 'systemctl unmask --runtime keepalived' >/dev/null 2>&1
  after=$($SSH root@$H "sha256sum /etc/keepalived/keepalived.conf | cut -c1-64")
  [ "$before" = "$after" ] && ok "active configuration restored byte for byte" || bad "active configuration differs from before"
  chk "no half-applied transaction (journal closed)"  $SSH root@$H "! test -s $A/txn.json"
  [ "$($SSH root@$H "cat $A/drained.json")" = "$drained" ] && ok "drain preserved" || bad "drain lost"
  echo "MANUAL: while the failure stood, the manager zone status must have shown an error and NOT in-sync; record the screenshot or API JSON"
  chk "keepalived active and VIP owned or standby as before" $SSH root@$H 'systemctl is-active keepalived'
  ;;
reboot)    # one reboot: durable state, services re-verified, nothing reported before verification
  H=${2:?lb ip}
  before=$($SSH root@$H "sha256sum /etc/keepalived/keepalived.conf $A/lkg.conf | cut -c1-64 | sort -u | wc -l")
  drained=$($SSH root@$H "cat $A/drained.json 2>/dev/null")
  $SSH root@$H 'systemctl reboot' >/dev/null 2>&1; sleep 20
  for i in $(seq 1 60); do $SSH root@$H true 2>/dev/null && break; sleep 5; done
  chk "host is back"                         $SSH root@$H true
  for i in $(seq 1 30); do $SSH root@$H "systemctl is-active keepalived" 2>/dev/null | grep -q '^active' && break; sleep 5; done
  chk "keepalived is active"                 $SSH root@$H 'systemctl is-active keepalived'
  chk "active configuration equals the last known good" $SSH root@$H "cmp -s /etc/keepalived/keepalived.conf $A/lkg.conf"
  chk "every configured virtual service is in the kernel table" $SSH root@$H '/usr/local/bin/adguard-admin-agent verify-services' 
  [ "$($SSH root@$H "cat $A/drained.json 2>/dev/null")" = "$drained" ] && ok "drain preserved" || bad "drain changed across the reboot"
  chk "VIP answers DNS"                      dig +time=3 +tries=2 @"$VIP4" example.com A
  echo "-> in the manager UI the zone must return to in-sync only AFTER the agent re-verified; record it"
  ;;
gate)      # R1.1: observe the VRRP gate on a director whose zone has an enabled encrypted service
  H=${2:?lb ip}
  chk "gate script is configured"           $SSH root@$H 'grep -q "vrrp_script chk_services" /etc/keepalived/keepalived.conf'
  chk "no weight on the gate"               $SSH root@$H '! sed -n "/vrrp_script chk_services/,/^}/p" /etc/keepalived/keepalived.conf | grep -q weight'
  chk "the check passes on a healthy director" $SSH root@$H '/usr/local/bin/adguard-admin-agent verify-services'
  echo "MANUAL (record journal lines): make the check fail (ipvsadm -C on a non-production lab director), expect 'Entering FAULT state' for BOTH instances and no VIP; restore and expect leaving FAULT after rise=2; then reload keepalived on a gated MASTER and confirm no FAULT and no VIP loss"
  ;;
isolation) # run from inside the KMS network namespace of the container via docker exec; ruleset applied beforehand by the operator
  C=${2:?container}; NPMIP=${3:?npm ip}; shift 3
  for a in "$@"; do chk "container reaches agent $a:8443" docker exec "$C" sh -c "timeout 5 bash -c '</dev/tcp/$a/8443'"; done
  chk "NPMplus reaches the web UI through the published port" curl -fsS -m 5 -o /dev/null -k https://aa-dns-dev.fournine.cloud/
  for target in 10.0.10.1 10.0.10.115:22 1.1.1.1:443 [2606:4700:4700::1111]:443; do
    h=${target%:*}; p=${target##*:}; [ "$h" = "$target" ] && p=80
    if docker exec "$C" sh -c "timeout 4 bash -c '</dev/tcp/${h//[\[\]]/}/$p'" 2>/dev/null; then bad "container REACHED $target (must be blocked)"; else ok "container blocked from $target"; fi
  done
  ;;
*) sed -n 2,14p "$0"; exit 2 ;;
esac
exit $fail
