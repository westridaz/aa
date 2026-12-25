#!/bin/bash
# Makes .env and the TLS files of the TEST manager, in the current directory. Overwrites nothing. Usage: prepare-manager.sh IP PORT
set -euo pipefail
IP=${1:?IP of the TEST manager}; PORT=${2:?port}
[ ! -e .env ] && [ ! -e tls ] && [ ! -e ca ] || { echo "there is a .env, tls or ca here already; nothing was changed" >&2; exit 1; }
umask 077
mkdir tls ca
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 90 -subj "/CN=AA NPMplus TEST CA" -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout ca/ca.key -out tls/ca.pem 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=aa-npmplus-test" -keyout tls/tls.key -out ca/tls.csr 2>/dev/null
printf 'subjectAltName=IP:%s,IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n' "$IP" > ca/ext
openssl x509 -req -in ca/tls.csr -CA tls/ca.pem -CAkey ca/ca.key -CAcreateserial -days 90 -extfile ca/ext -out tls/tls.crt 2>/dev/null
openssl verify -x509_strict -CAfile tls/ca.pem tls/tls.crt
cat > .env <<X
TEST_IP=$IP
TEST_PORT=$PORT
SECRET_KEY=$(openssl rand -base64 48 | tr -d '\n')
FERNET_KEY=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '\n')
ADMIN_USERNAME=admin
ADMIN_PASSWORD=$(openssl rand -hex 16)
PUBLIC_BASE_URL=https://$IP:$PORT
FRONTEND_URL=https://$IP:$PORT
CORS_ORIGINS=https://$IP:$PORT
X
rm ca/ca.key                                     # one certificate is all this CA ever signs
chmod 0755 tls; chmod 0644 tls/ca.pem tls/tls.crt
echo "made .env and tls/. Next: sudo chown 10001 tls/tls.key"
