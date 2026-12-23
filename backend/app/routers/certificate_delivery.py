"""R6.4.3: the administrator's controls for certificate delivery: rollout, pause, resume, cancel, retry, policy and the file mirror.

Reads need a signed-in user; every change needs an administrator, is audited and is refused while delivery is not enabled in this
deployment. Nothing here talks to a host: the delivery loop does, one pass at a time.
"""
from __future__ import annotations

import re

from fastapi import APIRouter, HTTPException, Request

from .. import audit, certdelivery, certmgr
from ..certmgr import CertError
from ..deps import CurrentUser, RequireAdmin, SessionDep
from ..models import Certificate, CertificateAssignment
from .certificates import _cert, _fail, _json_body

router = APIRouter(prefix="/api/certificates", tags=["certificates"])


def _gate(admin, cert: Certificate, action: str, request: Request) -> None:
    if not certmgr.delivery_enabled():
        audit.record(admin.username, "cert.delivery.refused", "certificate %d" % cert.id, "action=%s reason=delivery_not_enabled" % action, request)
        raise HTTPException(403, "delivery_not_enabled")


def _int(body: dict, key: str, default=None):
    v = body.get(key, default)
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, int):
        raise HTTPException(422, key + "_invalid")
    return v


def _member(session, cert_id: int, assignment_id: int) -> CertificateAssignment:
    a = session.get(CertificateAssignment, assignment_id)
    if a is None or a.certificate_id != cert_id or a.revoked_at is not None:
        raise HTTPException(404, "not_found")
    return a


@router.get("/{cert_id}/delivery")
def read(cert_id: int, _: CurrentUser, session: SessionDep):
    return certdelivery.view(session, _cert(session, cert_id))


@router.post("/{cert_id}/rollout", status_code=201)
async def start(cert_id: int, request: Request, admin: RequireAdmin, session: SessionDep):
    cert = _cert(session, cert_id)
    _gate(admin, cert, "rollout", request)
    body = await _json_body(request)
    canary = _int(body, "canary_server_id")
    if canary is None and body.get("without_canary") is not True:
        raise HTTPException(422, "canary_required")
    try:
        r = certdelivery.start_rollout(session, cert, canary_server_id=canary, batch_size=_int(body, "batch_size", 1), by=admin.username)
    except CertError as e:
        raise _fail(e)
    audit.record(admin.username, "cert.rollout.start", "certificate %d" % cert.id,
                 "kind=%s canary=%s batch=%d" % (r.kind, canary if canary is not None else "none", r.batch_size), request)
    return certdelivery.view(session, cert)


@router.post("/{cert_id}/rollout/{action}")
def control(cert_id: int, action: str, request: Request, admin: RequireAdmin, session: SessionDep):
    cert = _cert(session, cert_id)
    if action not in ("pause", "resume", "cancel"):
        raise HTTPException(404, "not_found")
    if action == "resume":                     # stopping is always possible, going on is not
        _gate(admin, cert, action, request)
    r = certdelivery.active_rollout(session, cert.id)
    if r is None:
        raise HTTPException(409, "no_active_rollout")
    try:
        if action == "pause":
            certdelivery.pause(session, r, "operator")
        elif action == "resume":
            certdelivery.resume(session, r)
        else:
            certdelivery.cancel(session, cert, r)
    except CertError as e:
        raise _fail(e)
    audit.record(admin.username, "cert.rollout." + action, "certificate %d" % cert.id, "rollout=%d" % r.id, request)
    return certdelivery.view(session, cert)


@router.put("/{cert_id}/delivery-policy")
async def policy(cert_id: int, request: Request, admin: RequireAdmin, session: SessionDep):
    cert = _cert(session, cert_id)
    body = await _json_body(request)
    if set(body) != {"paused"} or body.get("paused") is not True:
        _gate(admin, cert, "policy", request)
    for f in ("paused", "auto_rollout"):
        if f in body and not isinstance(body[f], bool):
            raise HTTPException(422, f + "_invalid")
    if "paused" in body:
        cert.delivery_paused = body["paused"]
    if "batch_size" in body:
        n = _int(body, "batch_size")
        if n is None or not 1 <= n <= certdelivery.MAX_BATCH:
            raise HTTPException(422, "batch_size_invalid")
        cert.batch_size = n
    if "canary_server_id" in body:
        c = _int(body, "canary_server_id")
        if c is not None and c not in {a.server_id for a in certdelivery.members(session, cert.id)}:
            raise HTTPException(409, "canary_not_authorised")
        cert.canary_server_id = c
    if "auto_rollout" in body:
        if body["auto_rollout"] and cert.canary_server_id is None:
            raise HTTPException(422, "canary_required")
        cert.auto_rollout = body["auto_rollout"]
    session.add(cert)
    session.commit()
    audit.record(admin.username, "cert.delivery.policy", "certificate %d" % cert.id,
                 "auto=%s canary=%s batch=%d paused=%s" % (cert.auto_rollout, cert.canary_server_id, cert.batch_size, cert.delivery_paused), request)
    return certdelivery.view(session, cert)


@router.post("/{cert_id}/assignments/{assignment_id}/retry")
def retry(cert_id: int, assignment_id: int, request: Request, admin: RequireAdmin, session: SessionDep):
    cert = _cert(session, cert_id)
    _gate(admin, cert, "retry", request)
    a = _member(session, cert_id, assignment_id)
    certdelivery.retry(session, a)
    audit.record(admin.username, "cert.delivery.retry", "certificate %d" % cert.id, "assignment=%d" % a.id, request)
    return certdelivery.view(session, cert)


@router.put("/{cert_id}/assignments/{assignment_id}/mirror")
async def mirror(cert_id: int, assignment_id: int, request: Request, admin: RequireAdmin, session: SessionDep):
    """Copy the pair to the fixed AdGuard Home paths on this host. Files another writer left there are taken over only when the
    administrator names the fingerprint of exactly those files."""
    cert = _cert(session, cert_id)
    _gate(admin, cert, "mirror", request)
    a = _member(session, cert_id, assignment_id)
    body = await _json_body(request)
    fp = str(body.get("takeover_fingerprint") or "").strip().lower()
    if not isinstance(body.get("enabled"), bool) or (fp and not re.fullmatch(r"[0-9a-f]{64}", fp)):
        raise HTTPException(422, "mirror_invalid")
    existing = ((a.report or {}).get("mirror") or {}).get("existing_leaf_fingerprint")
    if fp and fp != existing:
        raise HTTPException(409, "confirmation_mismatch")
    a.mirror_enabled, a.mirror_takeover_fp = body["enabled"], fp or None
    session.add(a)
    session.commit()
    certdelivery.retry(session, a)             # the same generation is sent again with the new wish
    audit.record(admin.username, "cert.mirror", "certificate %d" % cert.id,
                 "assignment=%d enabled=%s takeover=%s" % (a.id, a.mirror_enabled, fp[:16] or "none"), request)
    return certdelivery.view(session, cert)
