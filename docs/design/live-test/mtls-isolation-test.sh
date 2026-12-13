#!/usr/bin/env bash
# Proves that an agent enrolled in ANOTHER manager refuses this (dev) manager's client certificate,
# and tells that apart from "the dev client refused the agent's server certificate".
#
#   mtls-isolation-test.sh check <host:port> <agent-ca.crt> <dev-client.crt> <dev-client.key>
#   mtls-isolation-test.sh selftest          # builds two throwaway CAs and a local mTLS server; no network, no hosts
#
# <agent-ca.crt> is the agent's own /etc/adguard-admin-agent/ca.crt (a PUBLIC certificate; copy it from the
# host). With it the client can verify the agent's SERVER certificate, so a rejection that follows can only
# be the agent rejecting OUR client certificate.
#
# Verdict per run:
#   PASS     server certificate verified (Verification: OK) AND the agent answered the dev client certificate
#            with alert "unknown ca" (48) or "bad certificate" (42)  -> mutual-TLS isolation holds
#   CONTROL  same, with no client certificate: alert "certificate required" (116) -> the agent does require one
#   INVALID  the server certificate did NOT verify: the client refused the agent. This proves nothing.
#   FAIL     the agent served the request (HTTP 200 / any body) to the dev certificate
set -u
self=$(readlink -f "$0")
verdict() { echo "$1"; }
one() { # host port ca cert key  -> prints a result word
  local hp=$1 ca=$2 cert=${3:-} key=${4:-} ip="${1%:*}"; ip=${ip#[}; ip=${ip%]}
  local args=(-connect "$hp" -CAfile "$ca" -verify_ip "$ip" -verify_return_error)
  [ -n "$cert" ] && args+=(-cert "$cert" -key "$key")
  local out; out=$( (printf 'GET /v1/info HTTP/1.0\r\n\r\n'; sleep 2) | openssl s_client "${args[@]}" 2>&1 )
  echo "$out" > "${AA_MTLS_LOG:-/dev/null}"
  if ! grep -q '^Verification: OK' <<<"$out"; then echo INVALID; return; fi
  if grep -q 'HTTP/1.[01] 200' <<<"$out"; then echo SERVED; return; fi
  if grep -q 'alert unknown ca\|alert bad certificate\|alert certificate unknown\|alert unknown certificate' <<<"$out"; then echo REJECTED_CLIENT_CERT; return; fi
  if grep -q 'alert certificate required' <<<"$out"; then echo REQUIRED; return; fi
  echo INCONCLUSIVE
}
case "${1:-}" in
check)
  hp=${2:?host:port}; ca=${3:?agent ca.crt}; cert=${4:?client.crt}; key=${5:?client.key}
  a=$(one "$hp" "$ca" "$cert" "$key"); b=$(one "$hp" "$ca")
  echo "with the dev client certificate : $a"; echo "with no client certificate      : $b"
  echo "agent CA   : $(openssl x509 -noout -subject -fingerprint -sha256 -in "$ca" | tr '\n' ' ')"
  echo "dev client : $(openssl x509 -noout -issuer -in "$cert")"
  [ "$a" = REJECTED_CLIENT_CERT ] && [ "$b" = REQUIRED ] && { verdict "RESULT: PASS - the agent verified its own certificate to us and refused the dev client certificate"; exit 0; }
  [ "$a" = INVALID ] || [ "$b" = INVALID ] && { verdict "RESULT: INVALID - our side refused the agent's server certificate; this is NOT proof of isolation (check -verify_ip / the CA file)"; exit 2; }
  [ "$a" = SERVED ] && { verdict "RESULT: FAIL - the agent served a request to the dev client certificate. STOP: enrol nothing."; exit 1; }
  verdict "RESULT: INCONCLUSIVE ($a / $b) - read AA_MTLS_LOG output; do not treat as proof"; exit 3;;
selftest)
  T=$(mktemp -d); trap 'rm -rf "$T"; kill $SP 2>/dev/null' EXIT; cd "$T"
  mk() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout $1.key -out $1.crt -subj "/CN=$2" -days 2 -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null; }
  sign() { openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout $1.key -out $1.csr -subj "/CN=$1" 2>/dev/null; printf "$3\n" > $1.ext; openssl x509 -req -in $1.csr -CA $2.crt -CAkey $2.key -CAcreateserial -out $1.crt -days 2 -extfile $1.ext 2>/dev/null; }
  mk prodca prodca; mk devca devca
  sign agent prodca "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth"
  sign devclient devca "extendedKeyUsage=clientAuth"; sign prodclient prodca "extendedKeyUsage=clientAuth"
  python3 - <<'PY' &
import ssl, socket, time
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain("agent.crt","agent.key"); ctx.load_verify_locations("prodca.crt"); ctx.verify_mode = ssl.CERT_REQUIRED
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR,1); s.bind(("127.0.0.1",18448)); s.listen(8); s.settimeout(40)
end = time.time()+40
while time.time() < end:
    try: c,_ = s.accept()
    except Exception: break
    try:
        t = ctx.wrap_socket(c, server_side=True); t.recv(100); t.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    except Exception: pass
PY
  SP=$!; sleep 1
  echo "== dev CA client against an agent trusting another CA (expect PASS)"; "$self" check 127.0.0.1:18448 prodca.crt devclient.crt devclient.key; ra=$?
  echo "== WRONG trust anchor: the dev CA used to verify the agent's server cert (expect INVALID, never PASS)"; "$self" check 127.0.0.1:18448 devca.crt devclient.crt devclient.key; rb=$?
  echo "== control: a client certificate from the agent's own CA (expect FAIL = served, proving the harness can tell)"; "$self" check 127.0.0.1:18448 prodca.crt prodclient.crt prodclient.key; rc=$?
  [ $ra = 0 ] && [ $rb = 2 ] && [ $rc = 1 ] && { echo "SELFTEST OK"; exit 0; } || { echo "SELFTEST FAILED ($ra $rb $rc)"; exit 1; };;
*) sed -n '2,20p' "$0"; exit 2;;
esac
