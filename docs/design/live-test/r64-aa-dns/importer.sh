#!/bin/bash
# On 10.0.10.115, with sudo: moves the installed importer to another manager, and back. Certificate, key and FourNine are not touched.
#   importer.sh look CA.pem      reads only: what it does now, and whether the new manager answers with a certificate of CA.pem
#   importer.sh save             a copy of settings and token in /root/aa-importer-before (root only); changes nothing else
#   importer.sh point CA.pem     stops the timer, takes the new token from standard input, sets the new manager, checks. Imports nothing.
#   importer.sh back             the old manager, token and timer again, whatever happened in between
set -euo pipefail
N=adguard-admin-cert-importer; C=/etc/$N; SAVE=/root/aa-importer-before; IMP=/usr/local/bin/$N
HOST=${AA_HOST:-10.0.20.100} PORT=${AA_PORT:-8084} SOURCE=1; CADIR=/usr/local/share/aa-r64
[ "$(id -u)" = 0 ] || { echo "run it with sudo" >&2; exit 1; }
die() { echo "STOP: $*" >&2; exit 1; }
get() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2], ""))' "$1" "$2"; }
answers() {   # strict: this CA, this name or address
  local as=-verify_hostname; [[ $HOST =~ ^[0-9.]+$ ]] && as=-verify_ip
  timeout 10 openssl s_client -connect "$HOST:$PORT" -CAfile "$1" $as "$HOST" -verify_return_error </dev/null >/dev/null 2>&1; }
case "${1:-}" in
look)
  [ -f "$C/config.json" ] || die "no importer is installed here"
  "$IMP" version
  for k in manager_url manager_address source_id certificate private_key manager_ca interval_minutes; do printf '  %-17s %s\n' "$k" "$(get $C/config.json $k)"; done
  echo "  timer             $(systemctl is-enabled $N.timer 2>/dev/null || true) $(systemctl is-active $N.timer 2>/dev/null || true)"
  "$IMP" status | grep -E '"(outcome|ok|last_run|leaf_fingerprint|not_after|generation)"' || true
  [ ! -e $SAVE ] || echo "  note: $SAVE exists already"
  answers "${2:?CA.pem}" && echo "ok: the new manager $HOST:$PORT answers with a certificate of this CA" || die "the new manager $HOST:$PORT does not answer, or not with a certificate of this CA; nothing was changed"
  echo READY;;
save)
  [ ! -e $SAVE ] || die "$SAVE exists already; nothing was changed"
  [ "$(get $C/config.json manager_url)" != "https://$HOST:$PORT" ] || die "the importer works for the new manager already; this would save the wrong state"
  install -d -m 0700 $SAVE.part; cp -p $C/config.json $C/token $SAVE.part/
  { systemctl is-enabled $N.timer || true; } > $SAVE.part/timer 2>/dev/null
  mv $SAVE.part $SAVE; echo "ok: saved in $SAVE (it holds a token: leave it there)";;
point)
  [ -f $SAVE/token ] || die "run save first"
  answers "${2:?CA.pem}" || die "the new manager does not answer with a certificate of this CA; nothing was changed"
  systemctl disable --now $N.timer                      # first: no run between here and the approval, not even after a reboot
  systemctl stop $N.service 2>/dev/null || true
  install -d -m 0755 $CADIR; install -m 0644 "$2" $CADIR/ca.pem
  echo "paste the new token, Enter, Ctrl-D"; "$IMP" set-token
  "$IMP" setup --manager-url "https://$HOST:$PORT" --manager-address "${AA_ADDR:-$HOST}" --source-id $SOURCE --manager-ca $CADIR/ca.pem
  "$IMP" check
  echo "timer: $(systemctl is-enabled $N.timer 2>/dev/null || true) $(systemctl is-active $N.timer 2>/dev/null || true). Nothing was imported.";;
back)
  [ -f $SAVE/token ] || die "there is nothing saved in $SAVE"
  systemctl disable --now $N.timer; systemctl stop $N.service 2>/dev/null || true
  "$IMP" set-token < $SAVE/token
  "$IMP" setup --manager-url "$(get $SAVE/config.json manager_url)" --manager-address "$(get $SAVE/config.json manager_address)" --source-id "$(get $SAVE/config.json source_id)" \
    --manager-ca "$(get $SAVE/config.json manager_ca)" --certificate "$(get $SAVE/config.json certificate)" --private-key "$(get $SAVE/config.json private_key)" --interval "$(get $SAVE/config.json interval_minutes)"
  cmp -s $C/config.json $SAVE/config.json && cmp -s $C/token $SAVE/token && echo "ok: settings and token are as saved" || die "settings differ from the saved ones; look at them"
  [ "$(cat $SAVE/timer)" != enabled ] || "$IMP" enable
  echo "timer: $(systemctl is-enabled $N.timer 2>/dev/null || true) $(systemctl is-active $N.timer 2>/dev/null || true)";;
*) sed -n 2,7p "$0"; exit 2;;
esac
