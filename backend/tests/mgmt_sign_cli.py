"""Dev/CI helper for the manager-to-agent certificate boundary test (.github/scripts/agent_decode_check.sh).

Reads one JSON request on stdin ({"purpose", "csr_pem", "ips", "uris"}) and prints {"cert_pem", "ca_pem"}, signing with the
production code in ``app.mgmt_pki`` and a CA kept in the directory given as argv[1] (throwaway keys, never a real deployment).
It exists so that the REAL Go agent can install and use certificates produced by the REAL Python issuer.
"""
from __future__ import annotations

import json
import os
import sys

from app import mgmt_pki


def main() -> None:
    state = sys.argv[1]
    req = json.load(sys.stdin)
    purpose = req["purpose"]
    ca = mgmt_pki.CA_OF[purpose]
    path = os.path.join(state, f"{ca}.json")
    if os.path.exists(path):
        with open(path) as fh:
            cert_pem, key_pem = json.load(fh)
    else:
        cert_pem, key_pem = mgmt_pki.generate_ca(ca)
        os.makedirs(state, exist_ok=True)
        with open(path, "w", opener=lambda p, f: os.open(p, f, 0o600)) as fh:
            json.dump([cert_pem, key_pem], fh)
    issued = mgmt_pki.sign(mgmt_pki.CaMaterial(ca, cert_pem, key_pem), req["csr_pem"], purpose,
                           mgmt_pki.Names(tuple(req.get("ips") or ()), tuple(req.get("uris") or ())))
    json.dump({"cert_pem": issued.cert_pem, "ca_pem": issued.ca_pem}, sys.stdout)


if __name__ == "__main__":
    main()
