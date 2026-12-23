"""Synthetic certificates for R6.4: a throw-away CA, intermediates and leaves for names under *.test.invalid.

Nothing here is, or is derived from, a real key. The names use the reserved .invalid TLD.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def pem_cert(c: x509.Certificate) -> str:
    return c.public_bytes(serialization.Encoding.PEM).decode()


def pem_key(k, encrypted: bool = False) -> str:
    enc = serialization.BestAvailableEncryption(b"pw") if encrypted else serialization.NoEncryption()
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc).decode()


@dataclass
class CA:
    key: object
    cert: x509.Certificate
    parent: "CA | None" = None

    @property
    def pem(self) -> str:
        return pem_cert(self.cert)


def make_ca(cn="Synthetic Root", parent: CA | None = None, days=3650) -> CA:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    issuer = parent.cert.subject if parent else _name(cn)
    signer = parent.key if parent else key
    b = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(issuer).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
         .not_valid_after(now + timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key((parent.key if parent else key).public_key()), critical=False)
         .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                      key_encipherment=False, data_encipherment=False, key_agreement=False,
                                      encipher_only=False, decipher_only=False), critical=True))
    return CA(key, b.sign(signer, hashes.SHA256()), parent)


def make_leaf(ca: CA, names=("*.test.invalid", "test.invalid"), days=80, start_offset_days=-1, key=None,
              key_kind="ec", extra_sans=()):
    """Return (leaf certificate, private key)."""
    if key is None:
        key = {"ec": lambda: ec.generate_private_key(ec.SECP256R1()),
               "rsa": lambda: rsa.generate_private_key(65537, 2048),
               "rsa1024": lambda: rsa.generate_private_key(65537, 1024),
               "ed25519": lambda: ed25519.Ed25519PrivateKey.generate()}[key_kind]()
    now = datetime.now(timezone.utc)
    b = (x509.CertificateBuilder().subject_name(_name(names[0] if names else "leaf")).issuer_name(ca.cert.subject)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now + timedelta(days=start_offset_days)).not_valid_after(now + timedelta(days=start_offset_days + days)))
    if names:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in (*names, *extra_sans)]), critical=False)
    b = b.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.key.public_key()), critical=False)
    b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    b = b.add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    return b.sign(ca.key, hashes.SHA256()), key


def fullchain(leaf, *chain: CA) -> str:
    """Leaf followed by the intermediates (never the root), like the file NPMplus keeps."""
    return pem_cert(leaf) + "".join(c.pem for c in chain)


@dataclass
class Bundle:
    fullchain_pem: str
    privkey_pem: str
    leaf: x509.Certificate
    key: object

    def body(self) -> dict:
        return {"fullchain_pem": self.fullchain_pem, "privkey_pem": self.privkey_pem}


def bundle(root: CA, inter: CA | None = None, **kw) -> Bundle:
    issuer = inter or root
    leaf, key = make_leaf(issuer, **kw)
    return Bundle(fullchain(leaf, *( [inter] if inter else [] )), pem_key(key), leaf, key)
