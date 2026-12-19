#!/usr/bin/env python3
"""C6 live acceptance: SYNTHETIC certificates for a disposable VM. Nothing here is, or derives from, a production certificate or key.

  c6_pki.py init <dir>                       two throwaway CAs (trusted, untrusted) and the files below
  c6_pki.py leaf <dir> <label> <minutes>     issue <label>: valid <minutes> from now (notBefore five minutes back), signed by the trusted CA
  Labels written by `init`: good30d, renewed60d, wrongname, short30m, untrusted, mismatch (cert of one key with the key of another)
Each label is a directory <dir>/<label>/{fullchain.pem,privkey.pem}. Keys are ECDSA P-256 and never leave the VM.
"""
import datetime as dt
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

NAME = "unbound.c6.test"
NOW = lambda: dt.datetime.now(dt.timezone.utc)  # noqa: E731


def key():
    return ec.generate_private_key(ec.SECP256R1())


def pem_key(k):
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def ca(cn):
    k = key()
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(NOW() - dt.timedelta(days=1)).not_valid_after(NOW() + dt.timedelta(days=7))
         .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False, key_encipherment=False,
                                      data_encipherment=False, key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
         .sign(k, hashes.SHA256()))
    return k, c


def leaf(ca_key, ca_cert, name, minutes, k=None):
    k = k or key()
    c = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])).issuer_name(ca_cert.subject)
         .public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(NOW() - dt.timedelta(minutes=5)).not_valid_after(NOW() + dt.timedelta(minutes=minutes))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
         .sign(ca_key, hashes.SHA256()))
    return k, c


def write(d, label, k, *certs):
    p = Path(d) / label
    p.mkdir(parents=True, exist_ok=True)
    (p / "fullchain.pem").write_bytes(b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs))
    (p / "privkey.pem").write_bytes(pem_key(k))
    (p / "privkey.pem").chmod(0o600)


def load_ca(d):
    k = serialization.load_pem_private_key((Path(d) / "ca.key").read_bytes(), None)
    c = x509.load_pem_x509_certificate((Path(d) / "ca.pem").read_bytes())
    return k, c


def main():
    cmd, d = sys.argv[1], Path(sys.argv[2])
    if cmd == "init":
        d.mkdir(parents=True, exist_ok=True)
        ck, cc = ca("C6 synthetic CA (disposable VM)")
        (d / "ca.pem").write_bytes(cc.public_bytes(serialization.Encoding.PEM))
        (d / "ca.key").write_bytes(pem_key(ck))
        (d / "ca.key").chmod(0o600)
        uk, uc = ca("C6 UNTRUSTED CA")
        k, c = leaf(ck, cc, NAME, 30 * 24 * 60)
        write(d, "good30d", k, c)
        k, c = leaf(ck, cc, NAME, 60 * 24 * 60)
        write(d, "renewed60d", k, c)
        k, c = leaf(ck, cc, "other.c6.test", 30 * 24 * 60)
        write(d, "wrongname", k, c)
        k, c = leaf(ck, cc, NAME, 30)
        write(d, "short30m", k, c)
        k, c = leaf(uk, uc, NAME, 30 * 24 * 60)
        write(d, "untrusted", k, c)
        _, c = leaf(ck, cc, NAME, 30 * 24 * 60)
        write(d, "mismatch", key(), c)                 # a valid certificate with somebody else's key
        print("ok")
    elif cmd == "leaf":
        label, minutes = sys.argv[3], int(sys.argv[4])
        ck, cc = load_ca(d)
        k, c = leaf(ck, cc, NAME, minutes)
        write(d, label, k, c)
        print(f"{label}: valid until {(NOW() + dt.timedelta(minutes=minutes)).strftime('%Y-%m-%dT%H:%M:%SZ')}")
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
