#!/bin/bash
# Makes the keys and the TLS files of the manager. Run as root in the project directory. Overwrites nothing.
set -euo pipefail
IP=10.0.20.100; RUN=/run/aa-r64
[ "$(id -u)" = 0 ] || { echo "run it with sudo" >&2; exit 1; }
[ -f compose.yml ] || { echo "run it in the directory with compose.yml" >&2; exit 1; }
[ "$(stat -f -c %T /run)" = tmpfs ] || { echo "/run is not in memory on this host; stop" >&2; exit 1; }
ip -4 -o addr show | grep -q " $IP/" || { echo "this host does not have $IP; stop" >&2; exit 1; }
for x in "$RUN" tls; do [ ! -e "$x" ] || { echo "$x exists already; nothing was changed" >&2; exit 1; }; done
umask 077
t=$(mktemp -d /run/aa-r64-ca.XXXXXX); trap 'rm -r -- "$t"' EXIT      # the CA key exists only here, and only during this script
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 120 -subj "/CN=AA R6.4 manager CA" -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout "$t/ca.key" -out "$t/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=aa-r64" -keyout "$t/tls.key" -out "$t/tls.csr" 2>/dev/null
printf 'subjectAltName=IP:%s,IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n' "$IP" > "$t/ext"
openssl x509 -req -in "$t/tls.csr" -CA "$t/ca.pem" -CAkey "$t/ca.key" -CAcreateserial -days 120 -extfile "$t/ext" -out "$t/tls.crt" 2>/dev/null
openssl verify -x509_strict -CAfile "$t/ca.pem" "$t/tls.crt" >/dev/null
install -d -m 0755 tls
install -m 0644 "$t/ca.pem" "$t/tls.crt" tls/
install -o 10001 -g 10001 -m 0400 "$t/tls.key" tls/tls.key
install -d -m 0755 "$RUN"
cat > "$t/secrets.env" <<X
SECRET_KEY=$(openssl rand -base64 48 | tr -d '\n')
FERNET_KEY=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '\n')
ADMIN_PASSWORD=$(openssl rand -hex 16)
X
install -o 10001 -g 10001 -m 0400 "$t/secrets.env" "$RUN/secrets.env"
echo "made $RUN/secrets.env (in memory) and tls/. The key of the CA is deleted."
echo "Now put the three lines of secrets.env into your password manager:  sudo cat $RUN/secrets.env"
