#!/bin/bash
# On AA-DNS, with sudo.   Native AdGuard Home, exactly the version of the acceptance; the agent does the rest.
#   aghome.sh install FILE.tar.gz   checks the archive, installs the program and its service, leaves it stopped
#   aghome.sh no-https              AdGuard Home's own HTTPS port off (the agent refuses DoT while it is on); one restart
set -euo pipefail
SUM=65272303eebdbf85f12a752e3c6e779c2761aa77f98ee03f9ff20134314fec2c      # AdGuardHome_linux_amd64.tar.gz, v1.0.2, from its checksums.txt
D=/opt/AdGuardHome
[ "$(id -u)" = 0 ] || { echo "run it with sudo" >&2; exit 1; }
die() { echo "STOP: $*" >&2; exit 1; }
case "${1:-}" in
install)
  [ ! -e $D ] || die "$D exists already; nothing was changed"
  echo "$SUM  ${2:?archive}" | sha256sum -c --quiet - || die "this is not the qualified archive; nothing was changed"
  tar -C /opt --no-same-owner -xzf "$2" ./AdGuardHome/AdGuardHome
  [ -x $D/AdGuardHome ] || die "the program is not in the archive"
  chown root:root $D $D/AdGuardHome; chmod 700 $D
  (cd $D && ./AdGuardHome -s install >/dev/null 2>&1) || die "its own installer failed"
  systemctl stop AdGuardHome
  [ ! -e $D/AdGuardHome.yaml ] || die "there is a configuration already"
  echo "ok: $($D/AdGuardHome --version), installed and stopped";;
no-https)
  y=$D/AdGuardHome.yaml; [ -f $y ] || die "AdGuard Home is not set up yet"
  sed -n '/^tls:/,/^[a-z]/p' $y | grep -q '^  port_https: ' || die "port_https was not found; nothing was changed"
  if sed -n '/^tls:/,/^[a-z]/p' $y | grep -q '^  port_https: 0$'; then echo "ok: it is off already"; exit 0; fi
  cp -p $y $y.before-no-https; systemctl stop AdGuardHome
  sed -i '/^tls:/,/^[a-z]/ s/^  port_https: .*/  port_https: 0/' $y; systemctl start AdGuardHome; sleep 3
  systemctl is-active --quiet AdGuardHome || die "AdGuard Home does not run; the file before is $y.before-no-https"
  echo "ok: AdGuard Home runs, its own HTTPS port is off";;
*) sed -n 2,5p "$0"; exit 2;;
esac
