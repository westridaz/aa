"""R6.4.2: Certificate Manager API (inventory, import sources, explicit host authorization).

Nothing here delivers a certificate to a host, contacts NPMplus, or returns a private key. Reads need any signed-in
role; every change needs an admin. The import endpoint is not a user endpoint: it authenticates with a single-purpose
token and an allow-list of source networks, and creates only an unassigned generation.
"""
from __future__ import annotations

import json
import logging

from fastapi import APIRouter, HTTPException, Request
from sqlmodel import select

from .. import audit, certmgr
from ..certmgr import CertError
from ..clientip import client_ip
from ..deps import CurrentUser, RequireAdmin, SessionDep
from ..models import (Certificate, CertificateAssignment, CertificateGeneration, CertificateSource, Server, utcnow)
from ..ratelimit import RateLimiter
from ..security import generate_token

logger = logging.getLogger("adguard_admin.certs")
router = APIRouter(prefix="/api/certificates", tags=["certificates"])

# Failed import attempts per source address: a wrong token or a refused network, not a refused certificate.
import_limiter = RateLimiter(max_attempts=10, window_seconds=300, lockout_seconds=300)


def _fail(e: CertError) -> HTTPException:
    return HTTPException(status_code=e.status, detail=e.reason)


async def _json_body(request: Request) -> dict:
    """Read a bounded JSON object by hand. Going through a request model would echo the offending input (a private
    key) back in a validation error, so nothing here ever puts the body into a message."""
    raw = await request.body()
    if len(raw) > certmgr.MAX_BODY:
        raise HTTPException(413, "body_too_large")
    try:
        data = json.loads(raw or b"{}")
    except ValueError:
        raise HTTPException(422, "bad_json")
    if not isinstance(data, dict):
        raise HTTPException(422, "bad_json")
    return data


# --------------------------------------------------------------------------- #
# Inventory
# --------------------------------------------------------------------------- #
@router.get("")
def inventory(_: CurrentUser, session: SessionDep):
    certs = session.exec(select(Certificate).order_by(Certificate.name)).all()
    items = [certmgr.certificate_view(session, c) for c in certs]
    worst = {"none": 0, "ok": 1, "warning": 2, "critical": 3, "expired": 4}
    summary = {"certificates": len(items),
               "worst": max((i["expiry"]["state"] for i in items), key=lambda s: worst[s], default="none"),
               "delivery_enabled": certmgr.delivery_enabled()}
    return {"summary": summary, "certificates": items, "consumers": list(certmgr.CONSUMERS)}


@router.get("/sources")
def list_sources(_: CurrentUser, session: SessionDep):
    return [certmgr.source_view(s) for s in session.exec(select(CertificateSource).order_by(CertificateSource.name)).all()]


@router.post("/sources", status_code=201)
async def create_source(request: Request, admin: RequireAdmin, session: SessionDep):
    body = await _json_body(request)
    name = str(body.get("name", "")).strip()
    if not name or len(name) > 60:
        raise HTTPException(422, "name_invalid")
    if session.exec(select(CertificateSource).where(CertificateSource.name == name)).first():
        raise HTTPException(409, "name_taken")
    try:
        src = CertificateSource(name=name, ip_allow=certmgr.clean_networks(body.get("ip_allow")),
                                name_allow=certmgr.clean_names(body.get("name_allow")),
                                created_by=admin.username)
        _apply_limits(src, body)
    except CertError as e:
        raise _fail(e)
    token = generate_token(32)
    src.token_hash = certmgr.token_hash(token)
    src.token_rotated_at = utcnow()
    session.add(src)
    session.commit()
    session.refresh(src)
    audit.record(admin.username, "certsource.create", src.name, "ip_allow=%s" % ",".join(src.ip_allow), request)
    return {**certmgr.source_view(src), "token": token, "token_note": "Shown once. Only its hash is stored."}


def _apply_limits(src: CertificateSource, body: dict) -> None:
    for field in ("warn_days", "critical_days"):
        if field in body:
            try:
                setattr(src, field, int(body[field]))
            except (TypeError, ValueError):
                raise CertError("threshold_invalid")
    if not (1 <= src.critical_days < src.warn_days <= 90):
        raise CertError("threshold_invalid")
    if "trust_anchors_pem" in body:
        pem = body["trust_anchors_pem"]
        if pem:
            from cryptography import x509
            try:
                if not x509.load_pem_x509_certificates(str(pem).encode()) or "PRIVATE KEY" in str(pem):
                    raise ValueError
            except Exception:  # noqa: BLE001
                raise CertError("trust_anchors_invalid")
        src.trust_anchors_pem = str(pem) if pem else None


@router.put("/sources/{source_id}")
async def update_source(source_id: int, request: Request, admin: RequireAdmin, session: SessionDep):
    src = session.get(CertificateSource, source_id)
    if src is None:
        raise HTTPException(404, "not_found")
    body = await _json_body(request)
    try:
        if "ip_allow" in body:
            src.ip_allow = certmgr.clean_networks(body["ip_allow"])
        if "name_allow" in body:
            src.name_allow = certmgr.clean_names(body["name_allow"])
        if "enabled" in body:
            src.enabled = bool(body["enabled"])
        _apply_limits(src, body)
    except CertError as e:
        raise _fail(e)
    session.add(src)
    session.commit()
    audit.record(admin.username, "certsource.update", src.name, "", request)
    return certmgr.source_view(src)


@router.post("/sources/{source_id}/rotate")
def rotate_source(source_id: int, request: Request, admin: RequireAdmin, session: SessionDep):
    src = session.get(CertificateSource, source_id)
    if src is None:
        raise HTTPException(404, "not_found")
    token = generate_token(32)
    src.token_hash = certmgr.token_hash(token)
    src.token_rotated_at = utcnow()
    session.add(src)
    session.commit()
    audit.record(admin.username, "certsource.rotate", src.name, "", request)
    return {**certmgr.source_view(src), "token": token, "token_note": "Shown once. The previous token no longer works."}


@router.post("/sources/{source_id}/revoke")
def revoke_source(source_id: int, request: Request, admin: RequireAdmin, session: SessionDep):
    src = session.get(CertificateSource, source_id)
    if src is None:
        raise HTTPException(404, "not_found")
    src.token_hash = None
    src.enabled = False
    session.add(src)
    session.commit()
    audit.record(admin.username, "certsource.revoke", src.name, "", request)
    return certmgr.source_view(src)


# --------------------------------------------------------------------------- #
# Import (token authenticated; not a user endpoint)
# --------------------------------------------------------------------------- #
def _authenticate_source(request: Request, session, source_id: int) -> CertificateSource:
    ip = client_ip(request)
    if import_limiter.retry_after(ip):
        raise HTTPException(429, "rate_limited")
    src = session.get(CertificateSource, source_id)
    auth = request.headers.get("authorization", "")
    presented = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    ok = certmgr.check_token(src, presented)
    if not ok:
        import_limiter.record_failure(ip)
        audit.record("certificate-source", "cert.import.refused", str(source_id), "reason=unauthorized", request)
        raise HTTPException(401, "unauthorized", headers={"WWW-Authenticate": "Bearer"})
    if not certmgr.ip_allowed(src, ip):
        import_limiter.record_failure(ip)
        src.last_result = "network_not_allowed"
        session.add(src)
        session.commit()
        audit.record(src.name, "cert.import.refused", src.name, "reason=network_not_allowed", request)
        raise HTTPException(403, "network_not_allowed")
    return src


@router.get("/import/{source_id}/current")
def import_current(source_id: int, request: Request, session: SessionDep):
    """What the manager already holds for this source, so an importer can skip an unchanged upload."""
    src = _authenticate_source(request, session, source_id)
    out = []
    for c in session.exec(select(Certificate).where(Certificate.source_id == src.id)).all():
        cur = session.get(CertificateGeneration, c.current_generation_id) if c.current_generation_id else None
        if cur:
            out.append({"names": cur.sans, "leaf_fingerprint": cur.leaf_fp, "chain_fingerprint": cur.chain_fp,
                        "not_after": certmgr._iso(cur.not_after)})
    return {"certificates": out}


@router.post("/import/{source_id}")
async def import_push(source_id: int, request: Request, session: SessionDep):
    src = _authenticate_source(request, session, source_id)
    body = await _json_body(request)
    try:
        res = certmgr.import_certificate(session, src, body.get("fullchain_pem"), body.get("privkey_pem"))
    except CertError as e:
        session.rollback()
        src = session.get(CertificateSource, source_id)
        src.last_used_at = utcnow()
        src.last_result = e.reason
        session.add(src)
        session.commit()
        audit.record(src.name, "cert.import.refused", src.name, "reason=" + e.reason, request)
        raise _fail(e)
    src.last_used_at = utcnow()
    src.last_result = res.outcome
    if res.outcome != "duplicate":
        src.last_import_at = utcnow()
    session.add(src)
    session.commit()
    audit.record(src.name, "cert.import", "certificate %d" % res.certificate_id,
                 "outcome=%s generation=%d leaf=%s" % (res.outcome, res.generation, res.leaf_fp[:16]), request)
    return {"outcome": res.outcome, "certificate_id": res.certificate_id, "generation": res.generation,
            "leaf_fingerprint": res.leaf_fp, "chain_fingerprint": res.chain_fp}


@router.post("/import/{source_id}/report")
async def import_report(source_id: int, request: Request, session: SessionDep):
    """How the importer's last run went (R6.4.5). The same token; it can change nothing but this note."""
    src = _authenticate_source(request, session, source_id)
    certmgr.take_report(src, await _json_body(request))
    session.add(src)
    session.commit()
    return {"ok": True}


# --------------------------------------------------------------------------- #
# One certificate
# --------------------------------------------------------------------------- #
def _cert(session, cert_id: int) -> Certificate:
    c = session.get(Certificate, cert_id)
    if c is None:
        raise HTTPException(404, "not_found")
    return c


@router.get("/{cert_id}")
def detail(cert_id: int, _: CurrentUser, session: SessionDep):
    return certmgr.certificate_view(session, _cert(session, cert_id), detail=True)


@router.post("/{cert_id}/rollback")
async def rollback(cert_id: int, request: Request, admin: RequireAdmin, session: SessionDep):
    cert = _cert(session, cert_id)
    body = await _json_body(request)
    try:
        target = certmgr.rollback(session, cert, int(body.get("generation", 0) or 0),
                                  str(body.get("confirm_fingerprint", "")), admin.username)
    except (TypeError, ValueError):
        raise HTTPException(422, "generation_invalid")
    except CertError as e:
        session.rollback()
        raise _fail(e)
    session.commit()
    audit.record(admin.username, "cert.rollback", "certificate %d" % cert.id,
                 "generation=%d leaf=%s" % (target.number, target.leaf_fp[:16]), request)
    return certmgr.certificate_view(session, cert, detail=True)


@router.get("/{cert_id}/eligible-servers")
def eligible(cert_id: int, _: CurrentUser, session: SessionDep):
    _cert(session, cert_id)
    have = {a.server_id for a in session.exec(select(CertificateAssignment).where(
        CertificateAssignment.certificate_id == cert_id, CertificateAssignment.revoked_at == None)).all()}  # noqa: E711
    out = []
    for s in session.exec(select(Server).order_by(Server.name)).all():
        reason = certmgr.eligibility(session, s)
        out.append({"server_id": s.id, "name": s.name, "zone_id": s.zone_id, "eligible": reason is None,
                    "reason": reason, "assigned": s.id in have})
    return out


@router.post("/{cert_id}/assignments", status_code=201)
async def authorise(cert_id: int, request: Request, admin: RequireAdmin, session: SessionDep):
    cert = _cert(session, cert_id)
    body = await _json_body(request)
    try:
        server = session.get(Server, int(body.get("server_id", 0) or 0))
        consumers = certmgr.clean_consumers(body.get("consumers"))
    except (TypeError, ValueError):
        raise HTTPException(422, "server_invalid")
    except CertError as e:
        raise _fail(e)
    if server is None:
        raise HTTPException(404, "server_not_found")
    reason = certmgr.eligibility(session, server)
    if reason:
        audit.record(admin.username, "cert.assign.refused", "certificate %d" % cert.id, "server=%d reason=%s" % (server.id, reason), request)
        raise HTTPException(409, reason)
    live = session.exec(select(CertificateAssignment).where(
        CertificateAssignment.certificate_id == cert.id, CertificateAssignment.server_id == server.id,
        CertificateAssignment.revoked_at == None)).first()  # noqa: E711
    if live:
        raise HTTPException(409, "already_authorised")
    a = CertificateAssignment(certificate_id=cert.id, server_id=server.id, consumers=consumers, authorised_by=admin.username)
    session.add(a)
    session.commit()
    audit.record(admin.username, "cert.assign", "certificate %d" % cert.id,
                 "server=%s consumers=%s" % (server.name, ",".join(consumers)), request)
    return certmgr.assignment_view(session, a, session.get(CertificateGeneration, cert.current_generation_id))


@router.delete("/{cert_id}/assignments/{assignment_id}")
def revoke_assignment(cert_id: int, assignment_id: int, request: Request, admin: RequireAdmin, session: SessionDep):
    a = session.get(CertificateAssignment, assignment_id)
    if a is None or a.certificate_id != cert_id:
        raise HTTPException(404, "not_found")
    if a.revoked_at is None:
        a.revoked_at = utcnow()
        a.revoked_by = admin.username
        session.add(a)
        session.commit()
        s = session.get(Server, a.server_id)
        audit.record(admin.username, "cert.unassign", "certificate %d" % cert_id, "server=%s" % (s.name if s else a.server_id), request)
    cert = _cert(session, cert_id)
    return certmgr.assignment_view(session, a, session.get(CertificateGeneration, cert.current_generation_id))
