"""Synthetic fixture for the real AdGuard Home + Unbound test (R6.4.4): the MANAGER's own CA and signing code, with a throwaway CA in a directory.

  python dot_signer.py <dir> ca                 make the CA if there is none, print its certificate
  python dot_signer.py <dir> sign <name> [days] sign the request on stdin, print the certificate
  python dot_signer.py <dir> key                print the CA key (synthetic; the test uses it to make certificates the manager refuses to sign)
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from app import mgmt_pki  # noqa: E402

d, cmd = pathlib.Path(sys.argv[1]), sys.argv[2]
crt, key = d / "ca.pem", d / "ca.key"
if not crt.exists():
    c, k = mgmt_pki.generate_ca("dot")
    crt.write_text(c)
    key.write_text(k)
if cmd == "sign":
    m = mgmt_pki.CaMaterial("dot", crt.read_text(), key.read_text())
    print(mgmt_pki.sign_dot(m, sys.stdin.read(), sys.argv[3], float(sys.argv[4]) if len(sys.argv) > 4 else mgmt_pki.DOT_DAYS).cert_pem, end="")
else:
    print((key if cmd == "key" else crt).read_text(), end="")
