"""R6.4.2: the manager's inventory of the public DNS certificate (the wildcard NPMplus renews).

What this module does: validate a pushed certificate and key, fingerprint them, store the key encrypted, track
generations, tell a stale push apart from an operator-approved rollback, and report expiry. What it does not do:
deliver anything to a host (that is a later milestone), contact NPMplus, or ever return a private key.

Reason words are fixed strings; no message carries PEM, a path or key detail. They are the same words the agent's
``certstore.Validate`` uses where the check is the same.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import re
import ssl
import warnings
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.verification import DNSName, PolicyBuilder, Store, VerificationError
from sqlmodel import Session, select

from .models import (Agent, Certificate, CertificateAssignment, CertificateGeneration, CertificateSource,
                     LoadBalancer, LbMode, Server, utcnow)
from .security import decrypt_secret, encrypt_secret

logger = logging.getLogger("adguard_admin.certs")

MAX_BODY = 96 * 1024                  # same cap as the agent's gateway push
MAX_CHAIN = 8
MIN_REMAINING = timedelta(hours=24)
KEEP_KEYS = 3                         # generations whose key is kept (current included), for an approved rollback
CONSUMERS = ("adguard_tls", "doh_gateway")
ISSUE_MARGIN = timedelta(hours=1)     # R6.4.5: how much later a certificate must have been issued to count as newer although it ends sooner

_PEM_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S)


class CertError(Exception):
    """A refusal with a fixed reason word. The message never contains certificate or key material."""

    def __init__(self, reason: str, status: int = 422):
        super().__init__(reason)
        self.reason = reason
        self.status = status


class RedactKeys(logging.Filter):
    """Belt and braces: whatever reaches a log record, a PEM private key is replaced."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:  # noqa: BLE001
            return True
        if "PRIVATE KEY" in msg:
            record.msg = _PEM_KEY.sub("[private key removed]", msg)
            record.args = ()
        return True


def install_log_redaction() -> None:
    root = logging.getLogger()
    if not any(isinstance(f, RedactKeys) for f in root.filters):
        root.addFilter(RedactKeys())
    for h in root.handlers:
        if not any(isinstance(f, RedactKeys) for f in h.filters):
            h.addFilter(RedactKeys())
    for name in ("adguard_admin", "uvicorn", "uvicorn.error", "uvicorn.access"):
        lg = logging.getLogger(name)
        if not any(isinstance(f, RedactKeys) for f in lg.filters):
            lg.addFilter(RedactKeys())


# --------------------------------------------------------------------------- #
# Import token and source access
# --------------------------------------------------------------------------- #
def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def check_token(source: CertificateSource | None, presented: str) -> bool:
    """Constant-time. Always compares something so an unknown source takes the same path as a wrong token."""
    want = (source.token_hash if source and source.token_hash and source.enabled else "0" * 64)
    ok = hmac.compare_digest(want, token_hash(presented or ""))
    return bool(ok and source and source.token_hash and source.enabled)


def clean_networks(raw) -> list[str]:
    """CIDRs for the allow-list. Required, valid, and never a /0 (that is no restriction at all)."""
    if not isinstance(raw, list) or not raw:
        raise CertError("ip_allow_required", 422)
    out = []
    for item in raw:
        try:
            net = ipaddress.ip_network(str(item).strip(), strict=False)
        except ValueError:
            raise CertError("ip_allow_invalid", 422)
        if net.prefixlen == 0:
            raise CertError("ip_allow_too_wide", 422)
        out.append(str(net))
    return sorted(set(out))


def clean_names(raw) -> list[str]:
    if not isinstance(raw, list) or not raw:
        raise CertError("name_allow_required", 422)
    out = []
    for item in raw:
        n = str(item).strip().lower().rstrip(".")
        if not re.fullmatch(r"(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}", n):
            raise CertError("name_allow_invalid", 422)
        out.append(n)
    return sorted(set(out))


def ip_allowed(source: CertificateSource, ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for cidr in source.ip_allow or []:
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


# --------------------------------------------------------------------------- #
# Parsing and validation
# --------------------------------------------------------------------------- #
@dataclass
class Parsed:
    leaf: x509.Certificate
    chain: list[x509.Certificate]
    key_pem: str
    key_fp: str
    key_type: str
    sans: list[str]


def _fp(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def _spki_fp(public_key) -> str:
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def _load_certs(pem: str, reason: str) -> list[x509.Certificate]:
    try:
        certs = x509.load_pem_x509_certificates(pem.encode())
    except Exception:  # noqa: BLE001
        raise CertError(reason)
    if not certs:
        raise CertError(reason)
    return certs


def _sans(cert: x509.Certificate) -> list[str]:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return []
    return sorted({n.lower().rstrip(".") for n in ext.value.get_values_for_type(x509.DNSName)})


def _trust_roots(source: CertificateSource) -> list[x509.Certificate]:
    if source.trust_anchors_pem and source.trust_anchors_pem.strip():
        return list(x509.load_pem_x509_certificates(source.trust_anchors_pem.encode()))
    out = []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")           # a few old roots carry a non-positive serial; they are still roots
        for der in ssl.create_default_context().get_ca_certs(binary_form=True):
            try:
                out.append(x509.load_der_x509_certificate(der))
            except Exception:  # noqa: BLE001
                continue
    return out


def validate(source: CertificateSource, fullchain_pem: str, key_pem: str, now: datetime | None = None) -> Parsed:
    """Everything the agent will check again later, checked here first. Raises CertError with a reason word."""
    now = now or utcnow()
    if not isinstance(fullchain_pem, str) or not isinstance(key_pem, str) or not fullchain_pem or not key_pem:
        raise CertError("missing_material")
    certs = _load_certs(fullchain_pem, "bad_certificate")
    if len(certs) > MAX_CHAIN:
        raise CertError("chain_too_long")
    leaf, chain = certs[0], certs[1:]

    if "ENCRYPTED" in key_pem:
        raise CertError("encrypted_key")
    try:
        key = serialization.load_pem_private_key(key_pem.encode(), password=None)
    except TypeError:
        raise CertError("encrypted_key")
    except Exception:  # noqa: BLE001
        raise CertError("bad_key")
    if isinstance(key, rsa.RSAPrivateKey):
        if key.key_size < 2048:
            raise CertError("weak_key")
        key_type = f"rsa-{key.key_size}"
    elif isinstance(key, ec.EllipticCurvePrivateKey) and key.curve.name in ("secp256r1", "secp384r1", "secp521r1"):
        key_type = f"ecdsa-{key.curve.name}"
    else:
        raise CertError("weak_key")
    key_fp = _spki_fp(key.public_key())
    if _spki_fp(leaf.public_key()) != key_fp:
        raise CertError("key_mismatch")

    na, nb = leaf.not_valid_after_utc, leaf.not_valid_before_utc
    if nb > now + timedelta(minutes=5):
        raise CertError("not_yet_valid")
    if na <= now:
        raise CertError("expired")
    if na - now < MIN_REMAINING:
        raise CertError("expiring_too_soon")

    sans = _sans(leaf)
    if not sans:
        raise CertError("no_names")
    allow = set(source.name_allow or [])
    if not allow or any(n not in allow for n in sans):
        raise CertError("name_not_allowed")

    # Chain: each certificate is signed by the next, and the end of it reaches a trusted root.
    prev = leaf
    for issuer in chain:
        try:
            prev.verify_directly_issued_by(issuer)
        except Exception:  # noqa: BLE001
            raise CertError("chain_order")
        prev = issuer
    roots = _trust_roots(source)
    if not roots:
        raise CertError("no_trust_anchor")
    probe = next((n for n in sans if not n.startswith("*.")), None) or ("probe." + sans[0][2:])
    try:
        builder = PolicyBuilder().store(Store(roots)).time(now.replace(microsecond=0))
        builder.build_server_verifier(DNSName(probe)).verify(leaf, chain)
    except VerificationError:
        raise CertError("untrusted_chain")
    except Exception:  # noqa: BLE001
        raise CertError("untrusted_chain")

    return Parsed(leaf, chain, key_pem, key_fp, key_type, sans)


def chain_fingerprint(chain: list[x509.Certificate]) -> str:
    return hashlib.sha256("".join(_fp(c) for c in chain).encode()).hexdigest()


def names_key(sans: list[str]) -> str:
    return ",".join(sorted(sans))


def _pem(certs: list[x509.Certificate]) -> str:
    return "".join(c.public_bytes(serialization.Encoding.PEM).decode() for c in certs)


# --------------------------------------------------------------------------- #
# Import
# --------------------------------------------------------------------------- #
@dataclass
class ImportResult:
    outcome: str                 # created | renewal | chain_changed | duplicate
    certificate_id: int
    generation: int
    leaf_fp: str
    chain_fp: str


def _current(session: Session, cert: Certificate) -> CertificateGeneration | None:
    return session.get(CertificateGeneration, cert.current_generation_id) if cert.current_generation_id else None


def import_certificate(session: Session, source: CertificateSource, fullchain_pem: str, key_pem: str,
                       now: datetime | None = None) -> ImportResult:
    """Accept a push. Stale generations are refused here; going back to an older one is a separate, explicit action."""
    now = now or utcnow()
    p = validate(source, fullchain_pem, key_pem, now)
    leaf_fp, chain_fp = _fp(p.leaf), chain_fingerprint(p.chain)
    nk = names_key(p.sans)
    cert = session.exec(select(Certificate).where(Certificate.source_id == source.id, Certificate.names_key == nk)).first()
    if cert is None:
        cert = Certificate(source_id=source.id, names_key=nk, name=p.sans[0])
        session.add(cert)
        session.flush()
    cur = _current(session, cert)

    # Identical to something already known (including a generation an operator withdrew): never a new generation.
    known = session.exec(select(CertificateGeneration).where(
        CertificateGeneration.certificate_id == cert.id, CertificateGeneration.leaf_fp == leaf_fp,
        CertificateGeneration.chain_fp == chain_fp)).first()
    if known is not None:
        return ImportResult("duplicate", cert.id, known.number, leaf_fp, chain_fp)

    reason = "new"
    if cur is not None:
        if p.leaf.not_valid_after_utc < _aware(cur.not_after) and not issued_later(p.leaf.not_valid_before_utc, p.leaf.not_valid_after_utc, cur):
            raise CertError("stale_generation", 409)
        reason = "chain_changed" if cur.leaf_fp == leaf_fp else "renewal"
        if reason == "renewal" and p.leaf.not_valid_after_utc == _aware(cur.not_after):
            # a different leaf that does not outlast the current one is not a renewal
            raise CertError("stale_generation", 409)

    last = session.exec(select(CertificateGeneration).where(CertificateGeneration.certificate_id == cert.id)
                        .order_by(CertificateGeneration.number.desc())).first()
    gen = CertificateGeneration(
        certificate_id=cert.id, number=(last.number + 1) if last else 1, state="current",
        leaf_fp=leaf_fp, chain_fp=chain_fp, key_fp=p.key_fp,
        subject=p.leaf.subject.rfc4514_string()[:300], issuer=p.leaf.issuer.rfc4514_string()[:300],
        serial=format(p.leaf.serial_number, "x"), sans=p.sans, key_type=p.key_type,
        not_before=p.leaf.not_valid_before_utc, not_after=p.leaf.not_valid_after_utc,
        cert_pem=_pem([p.leaf]), chain_pem=_pem(p.chain), key_enc=encrypt_secret(p.key_pem), reason=reason,
        imported_at=now, imported_by=source.name)
    if cur is not None:
        cur.state = "superseded"
        session.add(cur)
    session.add(gen)
    session.flush()
    cert.current_generation_id = gen.id
    session.add(cert)
    _prune_keys(session, cert, now)
    return ImportResult("created" if reason == "new" else reason, cert.id, gen.number, leaf_fp, chain_fp)


def issued_later(not_before: datetime, not_after: datetime, cur: CertificateGeneration) -> bool:
    """R6.4.5: a certificate that ends sooner than the current one is still its renewal when it was issued clearly later AND lives shorter: that
    is what a CA's change of lifetime (90 to 45 days, say) looks like. An old certificate pushed again was issued earlier, so it stays stale."""
    return (not_before - _aware(cur.not_before) >= ISSUE_MARGIN
            and not_after - not_before < _aware(cur.not_after) - _aware(cur.not_before))


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _prune_keys(session: Session, cert: Certificate, now: datetime) -> None:
    """Keep the key of the current generation and the newest few that can still be rolled back to; drop the rest."""
    gens = session.exec(select(CertificateGeneration).where(CertificateGeneration.certificate_id == cert.id)
                        .order_by(CertificateGeneration.number.desc())).all()
    keep = 0
    for g in gens:
        if g.key_enc is None:
            continue
        keep += 1
        if keep > KEEP_KEYS and g.id not in (cert.current_generation_id, cert.approved_generation_id):
            g.key_enc = None
            g.key_wiped_at = now
            session.add(g)


# --------------------------------------------------------------------------- #
# Explicit, approved rollback (distinct from stale-generation rejection)
# --------------------------------------------------------------------------- #
def rollback(session: Session, cert: Certificate, number: int, confirm_fp: str, actor: str,
             now: datetime | None = None) -> CertificateGeneration:
    """Make an older generation current again. Needs the operator to type the target's fingerprint, refuses a
    target that is expired, too close to expiry, or whose key is no longer retained, and withdraws newer ones so
    that a later identical push cannot silently bring them back."""
    now = now or utcnow()
    target = session.exec(select(CertificateGeneration).where(
        CertificateGeneration.certificate_id == cert.id, CertificateGeneration.number == number)).first()
    if target is None:
        raise CertError("no_such_generation", 404)
    if target.id == cert.current_generation_id:
        raise CertError("already_current", 409)
    if not hmac.compare_digest(target.leaf_fp, (confirm_fp or "").strip().lower()):
        raise CertError("confirmation_mismatch", 409)
    if _aware(target.not_after) <= now:
        raise CertError("expired", 409)
    if _aware(target.not_after) - now < MIN_REMAINING:
        raise CertError("expiring_too_soon", 409)
    if target.key_enc is None or decrypt_secret(target.key_enc) is None:
        raise CertError("key_not_retained", 409)
    for g in session.exec(select(CertificateGeneration).where(
            CertificateGeneration.certificate_id == cert.id, CertificateGeneration.number > number)).all():
        g.state = "withdrawn"
        g.rolled_back_at = now
        g.rolled_back_by = actor
        session.add(g)
    cur = _current(session, cert)
    if cur is not None and cur.id != target.id and cur.state != "withdrawn":
        cur.state = "withdrawn"
        cur.rolled_back_at = now
        cur.rolled_back_by = actor
        session.add(cur)
    target.state = "current"
    session.add(target)
    cert.current_generation_id = target.id
    session.add(cert)
    return target


# --------------------------------------------------------------------------- #
# Expiry and views (explicit whitelists: nothing here can carry a key)
# --------------------------------------------------------------------------- #
def expiry(not_after: datetime, warn: int, critical: int, now: datetime | None = None, not_before: datetime | None = None) -> dict:
    """Where a certificate is in its life. The administrator's thresholds count exactly as they are set. R6.4.5: a renewal is due in the last
    third of the certificate's OWN lifetime (what ACME clients do), or when the warning threshold is reached, whatever comes first; and
    ``thresholds_fit`` is False when the warning threshold is as long as the whole life, so that the certificate can never be "ok" and the
    page can say that the source needs lower values."""
    now = now or utcnow()
    days = (_aware(not_after) - now).total_seconds() / 86400
    life = (_aware(not_after) - _aware(not_before)).total_seconds() / 86400 if not_before is not None else None
    window = max(float(warn), life / 3) if life is not None else float(warn)
    if days <= 0:
        state = "expired"
    elif days <= critical:
        state = "critical"
    elif days <= warn:
        state = "warning"
    else:
        state = "ok"
    return {"state": state, "days_left": int(days) if days > 0 else 0, "renewal_window": 0 < days <= window,
            "thresholds_fit": life is None or warn < life}


def _iso(dt: datetime | None) -> str | None:
    return _aware(dt).isoformat() if dt else None


def gen_view(g: CertificateGeneration, current_id: int | None) -> dict:
    return {"number": g.number, "state": g.state, "current": g.id == current_id, "reason": g.reason,
            "leaf_fingerprint": g.leaf_fp, "chain_fingerprint": g.chain_fp, "key_fingerprint": g.key_fp,
            "subject": g.subject, "issuer": g.issuer, "serial": g.serial, "names": g.sans, "key_type": g.key_type,
            "not_before": _iso(g.not_before), "not_after": _iso(g.not_after), "imported_at": _iso(g.imported_at),
            "imported_by": g.imported_by, "key_retained": g.key_enc is not None,
            "rolled_back_at": _iso(g.rolled_back_at), "rolled_back_by": g.rolled_back_by}


def assignment_view(session: Session, a: CertificateAssignment, current: CertificateGeneration | None) -> dict:
    s = session.get(Server, a.server_id)
    return {"id": a.id, "server_id": a.server_id, "server": s.name if s else "", "zone_id": s.zone_id if s else None,
            "consumers": a.consumers, "authorised_by": a.authorised_by, "authorised_at": _iso(a.authorised_at),
            "revoked_at": _iso(a.revoked_at), "revoked_by": a.revoked_by, "active": a.revoked_at is None,
            "desired_fingerprint": current.leaf_fp if current and a.revoked_at is None else None,
            "delivery": {"state": a.delivery_state if delivery_enabled() else "not_enabled", "delivered_fingerprint": a.delivered_fp,
                         "in_sync": bool(a.delivered_fp and current and a.delivered_fp == current.leaf_fp
                                         and a.delivered_chain_fp == current.chain_fp)}}


def certificate_view(session: Session, cert: Certificate, detail: bool = False) -> dict:
    src = session.get(CertificateSource, cert.source_id)
    cur = _current(session, cert)
    warn, crit = (src.warn_days, src.critical_days) if src else (14, 5)
    gens = session.exec(select(CertificateGeneration).where(CertificateGeneration.certificate_id == cert.id)
                        .order_by(CertificateGeneration.number.desc())).all()
    assigns = session.exec(select(CertificateAssignment).where(CertificateAssignment.certificate_id == cert.id)
                           .order_by(CertificateAssignment.id)).all()
    out = {"id": cert.id, "name": cert.name, "source_id": cert.source_id, "source": src.name if src else "",
           "current": gen_view(cur, cur.id) if cur else None,
           "expiry": expiry(cur.not_after, warn, crit, not_before=cur.not_before) if cur else {"state": "none", "days_left": 0, "renewal_window": False},
           "generations_total": len(gens),
           "assignments_active": sum(1 for a in assigns if a.revoked_at is None),
           "delivery_enabled": delivery_enabled()}
    if detail:
        out["generations"] = [gen_view(g, cert.current_generation_id) for g in gens]
        out["assignments"] = [assignment_view(session, a, cur) for a in assigns]
    return out


def source_view(src: CertificateSource) -> dict:
    return {"id": src.id, "name": src.name, "enabled": src.enabled, "has_token": bool(src.token_hash),
            "ip_allow": src.ip_allow, "name_allow": src.name_allow, "custom_trust_anchors": bool(src.trust_anchors_pem),
            "warn_days": src.warn_days, "critical_days": src.critical_days, "created_at": _iso(src.created_at),
            "created_by": src.created_by, "token_rotated_at": _iso(src.token_rotated_at),
            "last_used_at": _iso(src.last_used_at), "last_import_at": _iso(src.last_import_at),
            "last_result": src.last_result, "importer": importer_view(src)}


# --------------------------------------------------------------------------- #
# The importer's own report (R6.4.5): so that a failure on its side, or its silence, is seen here
# --------------------------------------------------------------------------- #
IMPORTER_FAILS = 3                    # reported failures in a row before it is called failing


def take_report(src: CertificateSource, body: dict, now: datetime | None = None) -> None:
    """Store a report field by field. Anything that is not a plain word or a sane number is dropped, never echoed."""
    def number(key: str, low: int, high: int, default: int) -> int:
        v = body.get(key)
        return min(max(v, low), high) if isinstance(v, int) and not isinstance(v, bool) else default
    word, version = body.get("state"), body.get("version")
    src.importer_state = word if isinstance(word, str) and re.fullmatch(r"[a-z][a-z0-9_]{1,40}", word) else "unknown"
    src.importer_ok = body.get("ok") is True
    src.importer_failures = 0 if src.importer_ok else number("failures", 1, 1_000_000, 1)
    src.importer_interval_s = number("interval_seconds", 60, 86400, 900)
    src.importer_version = version if isinstance(version, str) and re.fullmatch(r"[A-Za-z0-9.+_-]{1,60}", version) else ""
    src.importer_seen_at = now or utcnow()


def importer_view(src: CertificateSource, now: datetime | None = None) -> dict:
    """never | ok | trouble (failed, not yet often) | failing | silent | off. Silence is judged by the interval the importer itself reported."""
    now = now or utcnow()
    seen = _aware(src.importer_seen_at) if src.importer_seen_at else None
    if not (src.enabled and src.token_hash):
        state = "off"
    elif seen is None:
        state = "never"
    elif now - seen > max(timedelta(seconds=4 * (src.importer_interval_s or 900)), timedelta(hours=1)):
        state = "silent"
    elif src.importer_ok:
        state = "ok"
    else:
        state = "failing" if (src.importer_failures or 0) >= IMPORTER_FAILS else "trouble"
    return {"state": state, "reason": src.importer_state, "failures": src.importer_failures or 0, "seen_at": _iso(seen),
            "interval_seconds": src.importer_interval_s, "version": src.importer_version or ""}


def delivery_enabled() -> bool:
    """Managed delivery works only in a deployment that switched it on AND has the encrypted-DNS release lock off (R6.4.3)."""
    from .config import get_settings
    from .encrypted_lock import is_locked
    return bool(get_settings().certificate_delivery_enabled) and not is_locked()


# --------------------------------------------------------------------------- #
# Eligibility of a host (never a director)
# --------------------------------------------------------------------------- #
def eligibility(session: Session, server: Server) -> str | None:
    """None when the host may be authorised; otherwise a reason word. The wildcard key is only for AdGuard Home
    backends that run the agent, never for an IPVS director (a host that is only a director has no such server)."""
    if not server.enabled:
        return "server_disabled"
    if server.agent_id is None:
        return "no_agent"
    agent = session.get(Agent, server.agent_id)
    if agent is None:
        return "no_agent"
    for lb in session.exec(select(LoadBalancer).where(LoadBalancer.agent_id == server.agent_id)).all():
        if lb.mode == LbMode.ipvs:
            return "director_host"
    return None


def clean_consumers(raw) -> list[str]:
    if not isinstance(raw, list) or not raw:
        raise CertError("consumers_required")
    out = []
    for c in raw:
        if c not in CONSUMERS:
            raise CertError("unknown_consumer")
        if c not in out:
            out.append(c)
    return out
