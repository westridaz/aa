"""The management transport's certificate authorities and issuance policy (R6.2.6).

Trust boundaries (also in docs/design/encrypted-dns-r626.md):

* The agent identity CA (``app.pki``) authenticates the control plane and the agent API. It is never offered to browsers and
  never signs anything in this module.
* The MANAGEMENT CA signs ``server`` certificates: what a browser sees on an individual backend address or a zone VIP. Its
  public certificate is the only thing an operator is ever asked to trust, by choice, on their own machines. It is a
  separate key and a separate subject from every other CA here, path length 0, and signs nothing else.
* The HOP CA signs the internal director-to-backend identities (``hop-server``, ``hop-client``). It is never exported.

Issuance policy: every certificate is issued to an authenticated, enrolled agent (the call is made by the manager over the
agent's own mutual-TLS channel), for a key that agent generated on its own host. The subject, SANs and key usage come ONLY
from the names the manager derives from its database for that agent (``app.management.wanted_identities``); nothing in the
request, in the CSR or from an operator chooses a name. A CSR can carry any extension it likes: they are all ignored, and only
its public key is taken. There is no route that signs a name an operator typed in.
"""
from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from sqlmodel import Session, select

from .models import ManagementCA
from .pki import PkiError, fingerprint
from .security import decrypt_secret, encrypt_secret

logger = logging.getLogger(__name__)

SERVER, HOP_SERVER, HOP_CLIENT = "server", "hop-server", "hop-client"
PURPOSES = (SERVER, HOP_SERVER, HOP_CLIENT)
CA_OF = {SERVER: "management", HOP_SERVER: "hop", HOP_CLIENT: "hop"}
URI_PREFIX = "aa-mgmt-hop://"

DAYS = {SERVER: 30, HOP_SERVER: 14, HOP_CLIENT: 14}
RENEW_AT_DAYS_LEFT = {SERVER: 10, HOP_SERVER: 5, HOP_CLIENT: 5}
CA_DAYS = {"management": 3650, "hop": 1825, "dot": 3650}
CA_NAMES = {"management": "AdGuard Admin management CA", "hop": "AdGuard Admin internal hop CA", "dot": "AdGuard Admin local DoT CA"}

# R6.4.4: the private CA of the local AdGuard Home -> Unbound link. AdGuard Home (and nothing else on a host) is made to trust it, so it is
# limited by critical name constraints to this one namespace and to no IP address at all. Each host has one name directly below it.
DOT_NAMESPACE = "unbound.fournine.ltd"
DOT_DAYS = 90
DOT_RENEW_AT_DAYS_LEFT = 30


def backend_uri(agent_id: int) -> str:
    return f"{URI_PREFIX}backend/{int(agent_id)}"


def director_uri(zone_id: int, agent_id: int) -> str:
    return f"{URI_PREFIX}zone/{int(zone_id)}/director/{int(agent_id)}"


@dataclass(frozen=True)
class Names:
    """What one certificate may name. Built by the manager from its own records, never from a request."""
    ips: tuple[str, ...] = ()
    uris: tuple[str, ...] = ()

    def normalized(self) -> "Names":
        return Names(tuple(sorted({str(ipaddress.ip_address(i)) for i in self.ips})), tuple(sorted(set(self.uris))))

    def empty(self) -> bool:
        return not self.ips and not self.uris


@dataclass
class Issued:
    cert_pem: str
    ca_pem: str
    serial: str
    fingerprint: str
    not_after: datetime
    names: list[str] = field(default_factory=list)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _key_pem(key) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def generate_ca(purpose: str) -> tuple[str, str]:
    """(certificate PEM, key PEM) of a fresh CA of one purpose."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, CA_NAMES[purpose]),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AdGuard Admin")])
    now = _now()
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=CA_DAYS[purpose]))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                         key_encipherment=False, data_encipherment=False, key_agreement=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False))
    if purpose == "dot":
        builder = builder.add_extension(x509.NameConstraints(
            permitted_subtrees=[x509.DNSName(DOT_NAMESPACE)],
            excluded_subtrees=[x509.IPAddress(ipaddress.ip_network("0.0.0.0/0")), x509.IPAddress(ipaddress.ip_network("::/0"))]), critical=True)
    cert = builder.sign(key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.PEM).decode(), _key_pem(key)


def ensure_ca(session: Session, purpose: str) -> ManagementCA:
    """The active CA row of one purpose, created on first use."""
    row = session.exec(select(ManagementCA).where(ManagementCA.purpose == purpose, ManagementCA.retired_at == None)  # noqa: E711
                       .order_by(ManagementCA.id.desc())).first()
    if row is not None:
        return row
    cert_pem, key_pem = generate_ca(purpose)
    row = ManagementCA(purpose=purpose, cert_pem=cert_pem, key_enc=encrypt_secret(key_pem))
    session.add(row)
    session.commit()
    session.refresh(row)
    logger.info("Generated the %s CA (fingerprint %s)", purpose, fingerprint(row.cert_pem))
    return row


def public_ca(session: Session, purpose: str = "management") -> dict:
    """What an operator may download and see: the PUBLIC certificate and its fingerprint. Never a key."""
    if purpose != "management":
        raise PkiError("only the management CA certificate is offered to operators")
    row = ensure_ca(session, purpose)
    cert = x509.load_pem_x509_certificate(row.cert_pem.encode())
    return {"pem": row.cert_pem, "fingerprint": fingerprint(row.cert_pem), "subject": cert.subject.rfc4514_string(),
            "not_after": cert.not_valid_after_utc.isoformat(), "created_at": row.created_at.isoformat()}


@dataclass(frozen=True)
class CaMaterial:
    purpose: str
    cert_pem: str
    key_pem: str


def ca_material(session: Session, purpose: str) -> CaMaterial:
    """Decrypted signing material for ONE purpose's CA, to be used for signing and then dropped."""
    row = ensure_ca(session, purpose)
    return CaMaterial(purpose, row.cert_pem, decrypt_secret(row.key_enc) or "")


def sign(material: CaMaterial, csr_pem: str, purpose: str, names: Names) -> Issued:
    """Sign the public key of ``csr_pem`` for ``purpose`` with exactly ``names``. Everything else in the CSR is ignored."""
    if purpose not in PURPOSES:
        raise PkiError(f"unknown purpose {purpose!r}")
    if CA_OF[purpose] != material.purpose:
        raise PkiError(f"the {material.purpose} CA does not sign {purpose} certificates")
    names = names.normalized()
    if names.empty():
        raise PkiError("nothing this agent is authorized to be named")
    if purpose == SERVER and (names.uris or not names.ips):
        raise PkiError("a management server certificate names IP addresses only")
    if purpose == HOP_SERVER and (not names.ips or len(names.uris) != 1 or not names.uris[0].startswith(URI_PREFIX + "backend/")):
        raise PkiError("a hop server certificate names one backend address and one backend identity")
    if purpose == HOP_CLIENT and (names.ips or not names.uris or any(not u.startswith(URI_PREFIX + "zone/") for u in names.uris)):
        raise PkiError("a hop client certificate names zone director identities only")
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode())
    except Exception as exc:  # noqa: BLE001
        raise PkiError(f"invalid CSR: {exc}") from exc
    if not csr.is_signature_valid:
        raise PkiError("CSR signature does not verify")
    pub = csr.public_key()
    if not isinstance(pub, ec.EllipticCurvePublicKey) or pub.curve.name != "secp256r1":
        raise PkiError("only P-256 keys are accepted")
    ca_cert = x509.load_pem_x509_certificate(material.cert_pem.encode())
    ca_key = serialization.load_pem_private_key(material.key_pem.encode(), password=None)
    san: list[x509.GeneralName] = [x509.IPAddress(ipaddress.ip_address(i)) for i in names.ips] + [x509.UniformResourceIdentifier(u) for u in names.uris]
    eku = ExtendedKeyUsageOID.CLIENT_AUTH if purpose == HOP_CLIENT else ExtendedKeyUsageOID.SERVER_AUTH
    now = _now()
    after = now + timedelta(days=DAYS[purpose])
    builder = (x509.CertificateBuilder()
               .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"aa-management-{purpose}")]))
               .issuer_name(ca_cert.subject).public_key(pub).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=5)).not_valid_after(min(after, ca_cert.not_valid_after_utc))
               .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
               .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=False, content_commitment=False, data_encipherment=False,
                                            key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
               .add_extension(x509.ExtendedKeyUsage([eku]), critical=True)
               .add_extension(x509.SubjectAlternativeName(san), critical=True)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))
    cert = builder.sign(ca_key, hashes.SHA256())
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    return Issued(pem, material.cert_pem, format(cert.serial_number, "x"), fingerprint(pem), cert.not_valid_after_utc,
                  [*names.ips, *names.uris])


def _csr_key(csr_pem: str) -> ec.EllipticCurvePublicKey:
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode())
    except Exception as exc:  # noqa: BLE001
        raise PkiError(f"invalid CSR: {exc}") from exc
    if not csr.is_signature_valid:
        raise PkiError("CSR signature does not verify")
    pub = csr.public_key()
    if not isinstance(pub, ec.EllipticCurvePublicKey) or pub.curve.name != "secp256r1":
        raise PkiError("only P-256 keys are accepted")
    return pub


def valid_dot_name(name: str) -> bool:
    """One label directly below the namespace; no wildcard, nothing deeper."""
    return bool(re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\." + re.escape(DOT_NAMESPACE), name or ""))


def sign_dot(material: CaMaterial, csr_pem: str, name: str, days: float = DOT_DAYS) -> Issued:
    """The certificate of one host's local DoT listener: exactly ``name``, for the key of the request. The request's own names are ignored."""
    if material.purpose != "dot":
        raise PkiError(f"the {material.purpose} CA does not sign DoT certificates")
    if not valid_dot_name(name):
        raise PkiError(f"{name!r} is not a name directly below {DOT_NAMESPACE}")
    pub = _csr_key(csr_pem)
    ca_cert = x509.load_pem_x509_certificate(material.cert_pem.encode())
    ca_key = serialization.load_pem_private_key(material.key_pem.encode(), password=None)
    now = _now()
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "aa-local-dot")]))
            .issuer_name(ca_cert.subject).public_key(pub).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(min(now + timedelta(days=days), ca_cert.not_valid_after_utc))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=False, content_commitment=False, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    return Issued(pem, material.cert_pem, format(cert.serial_number, "x"), fingerprint(pem), cert.not_valid_after_utc, [name])


def needs_issue(held: dict | None, purpose: str, names: Names, ca_fingerprint: str) -> str | None:
    """Why the host's current identity must be replaced, or None. ``held`` is the agent's own report of it."""
    if not held or held.get("state") in (None, "none"):
        return "no identity is installed"
    if held.get("state") == "expired":
        return "the installed identity has expired"
    if (held.get("ca_fingerprint") or "") != ca_fingerprint:
        return "the installed identity was issued by a different CA"
    want = names.normalized()
    have_ips = {str(ipaddress.ip_address(n)) for n in (held.get("names") or []) if _is_ip(n)}
    if set(want.ips) != have_ips or set(want.uris) != set(held.get("uris") or []):
        return "the authorized names changed"
    if int(held.get("days_left") or 0) <= RENEW_AT_DAYS_LEFT[purpose]:
        return f"the identity has {int(held.get('days_left') or 0)} days left"
    return None


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def public_ca_fingerprint(session: Session, purpose: str) -> str:
    return fingerprint(ensure_ca(session, purpose).cert_pem)
