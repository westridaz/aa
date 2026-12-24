"""R6.4.3: staged delivery of an imported certificate to the hosts an administrator authorised.

Two loops share one step. A ROLLOUT takes one generation to a canary host, waits until that host has shown that it serves it, then
goes on in waves; any failure pauses it. When it completes, its generation becomes the APPROVED one, and RECONCILIATION keeps every
authorised host on the approved generation: a host that was offline, or was authorised later, gets that one and never an older one it
missed. A host whose delivery failed is not tried again by itself.

What a host does with a delivery (validate, store, switch, verify what is really served, go back) is the agent's work
(``agent/internal/certdeliver``). This module asks the host first and sends a key only to one that says it is authorised; it decides
nothing from a timeout: after an unclear answer the next pass reads the host's own record.

Everything here does nothing while ``certmgr.delivery_enabled()`` is false, which is the default.
"""
from __future__ import annotations

import asyncio
import copy
import logging
import uuid
from datetime import datetime, timedelta

from sqlmodel import Session, select

from . import audit, certmgr
from .agent_client import AgentClient, AgentError
from .certmgr import CertError
from .database import engine
from .models import (Agent, Certificate, CertificateAssignment, CertificateGeneration, CertificateRollout, CertificateSource,
                     EncryptedZoneConfig, Server, utcnow)
from .security import decrypt_secret

logger = logging.getLogger("adguard_admin.certdelivery")

CAPABILITY = "certificates.delivery.v1"
ACTIVE = ("running", "paused")
SETTLED = ("verified", "stored")
# pending | offline | delivering | verified | stored | failed | blocked | host_newer
TICK_ACTIVE = 10                               # seconds between passes while a rollout runs
TICK_IDLE = 60
RECHECK = timedelta(minutes=5)                 # how often a host that is fine is asked again
BACKOFF_MAX = timedelta(hours=1)
STALLED = timedelta(minutes=15)                # a delivery that never finishes counts as failed
MAX_BATCH = 20

_lock: asyncio.Lock | None = None


def make_client(agent: Agent) -> AgentClient:
    return AgentClient(agent.url, timeout=20)


def _aware(dt: datetime) -> datetime:
    return certmgr._aware(dt)


def _word(exc: AgentError) -> str:
    """The agent's reason word out of an error; anything that is not a plain word becomes a general one."""
    tail = str(exc).rsplit(": ", 1)[-1].strip()
    return tail if tail and len(tail) <= 48 and tail.replace("_", "").isalnum() and tail == tail.lower() else "refused"


# --------------------------------------------------------------------------- #
# Reading
# --------------------------------------------------------------------------- #
def active_rollout(session: Session, cert_id: int) -> CertificateRollout | None:
    return session.exec(select(CertificateRollout).where(
        CertificateRollout.certificate_id == cert_id, CertificateRollout.state.in_(ACTIVE))).first()


def members(session: Session, cert_id: int) -> list[CertificateAssignment]:
    return list(session.exec(select(CertificateAssignment).where(
        CertificateAssignment.certificate_id == cert_id, CertificateAssignment.revoked_at == None)     # noqa: E711
        .order_by(CertificateAssignment.id)).all())


def settled(a: CertificateAssignment, gen: CertificateGeneration) -> bool:
    return a.delivery_state in SETTLED and a.delivered_fp == gen.leaf_fp and a.delivered_chain_fp == gen.chain_fp


def ends_sooner(session: Session, cert: Certificate, gen: CertificateGeneration) -> bool:
    """R6.4.5: an accepted renewal that ends before an earlier generation (the CA shortened its lifetimes). A host judges age by the end date, so
    it is told that this order is meant."""
    return any(_aware(g.not_after) > _aware(gen.not_after) for g in session.exec(select(CertificateGeneration).where(
        CertificateGeneration.certificate_id == cert.id, CertificateGeneration.number < gen.number)).all())


def withdrawn_leaves(session: Session, cert: Certificate, target: CertificateGeneration) -> list[str]:
    """Leaves a host must not take from its old receiver either: generations an administrator withdrew, and those of rollouts that
    were cancelled. Without this the existing synchronisation could undo a rollback within a minute."""
    out = {g.leaf_fp for g in session.exec(select(CertificateGeneration).where(
        CertificateGeneration.certificate_id == cert.id, CertificateGeneration.state == "withdrawn")).all()}
    for r in session.exec(select(CertificateRollout).where(
            CertificateRollout.certificate_id == cert.id, CertificateRollout.state == "cancelled")).all():
        g = session.get(CertificateGeneration, r.generation_id)
        if g is not None and g.id != cert.approved_generation_id:
            out.add(g.leaf_fp)
    out.discard(target.leaf_fp)
    return sorted(out)[-64:]


def tls_name(session: Session, server: Server, sans: list[str]) -> str:
    """The name the host validates and verifies the certificate for: the zone's service name when the certificate covers it."""
    def covered(name: str) -> bool:
        return name in sans or ("*." + name.partition(".")[2]) in sans
    if server.zone_id:
        for c in session.exec(select(EncryptedZoneConfig).where(EncryptedZoneConfig.zone_id == server.zone_id)).all():
            if c.service_hostname and covered(c.service_hostname.lower()):
                return c.service_hostname.lower()
    plain = [n for n in sans if not n.startswith("*.")]
    return plain[0] if plain else "probe." + sans[0][2:]


# --------------------------------------------------------------------------- #
# One host, one step
# --------------------------------------------------------------------------- #
def _set(a: CertificateAssignment, state: str, reason: str = "") -> None:
    a.delivery_state, a.delivery_reason = state, reason


def _clean_report(st: dict) -> dict:
    """The host's status, field by field: whatever else an agent might send is not stored."""
    def words(rows, keys):
        return [{k: r.get(k) for k in keys} for r in (rows or []) if isinstance(r, dict)][:32]
    live, mirror = st.get("live") or {}, st.get("mirror") or {}
    return {"phase": st.get("phase"), "reason": st.get("reason"), "generation": st.get("generation"),
            "rollback_proven": st.get("rollback_proven"), "finished_at": st.get("finished_at"),
            "checks": words(st.get("checks"), ("protocol", "family", "ok", "result")),
            "access": words(st.get("access"), ("user", "file", "expected", "result", "ok")),
            "live": {k: live.get(k) for k in ("leaf_fingerprint", "chain_fingerprint", "not_after", "managed")} if live else None,
            "mirror": {k: mirror.get(k) for k in ("enabled", "state", "leaf_fingerprint", "existing_leaf_fingerprint")}}


def _parse(ts) -> datetime | None:
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")) if ts else None
    except ValueError:
        return None


def _mirror_settled(a: CertificateAssignment, st: dict) -> bool:
    """Whether the host's mirror answer belongs to what is wanted. A stop (a foreign writer, an approval that is missing) is an
    answer: it is reported, and nothing is sent again until an administrator decides."""
    m = st.get("mirror") or {}
    return bool(m.get("enabled")) == bool(a.mirror_enabled)


async def step(session: Session, cert: Certificate, a: CertificateAssignment, gen: CertificateGeneration, *,
               allow_older: bool, now: datetime | None = None) -> str:
    """Bring one host one step closer to `gen` and return its delivery state."""
    now = now or utcnow()
    server = session.get(Server, a.server_id)
    if a.target_generation_id != gen.id:
        a.target_generation_id, a.attempts, a.next_attempt_at, a.delivery_id = gen.id, 0, None, None
        _set(a, "pending")
    why = certmgr.eligibility(session, server) if server else "server_missing"
    if why:                                    # it became a director, lost its agent or was disabled after the authorization
        _set(a, "blocked", why)
        return _save(session, a)
    agent = session.get(Agent, server.agent_id)
    try:
        async with make_client(agent) as client:
            st = await client.cert_delivery_status()
            _contact(a, st, now)
            if not st.get("authorized"):       # no key leaves the manager for a host that would refuse it
                _set(a, "blocked", "delivery_not_authorized")
                return _save(session, a)
            if st.get("phase") in ("activating", "verifying"):
                if a.next_attempt_at and now - _aware(a.next_attempt_at) > STALLED:
                    _set(a, "failed", "stalled")
                else:
                    _set(a, "delivering", _once(a))
                return _save(session, a)
            verdict = _judge(a, gen, st, now, _serves(server))
            if verdict:
                return _save(session, a)
            a.delivery_id, a.next_attempt_at = uuid.uuid4().hex, now
            _set(a, "delivering", _once(a))
            _save(session, a)                  # recorded before it is sent, so an unclear answer can be matched later
            key = decrypt_secret(gen.key_enc) if gen.key_enc else None
            if not key:
                _set(a, "failed", "key_not_retained")
                return _save(session, a)
            await client.cert_deliver({
                "delivery_id": a.delivery_id, "generation": gen.number, "tls_name": tls_name(session, server, gen.sans),
                "leaf_fingerprint": gen.leaf_fp, "chain_fingerprint": gen.chain_fp,
                "certificate_pem": gen.cert_pem + gen.chain_pem, "private_key_pem": key, "allow_older": bool(allow_older) or ends_sooner(session, cert, gen),
                "withdrawn": withdrawn_leaves(session, cert, gen),
                "mirror": {"enabled": a.mirror_enabled, "takeover_fingerprint": a.mirror_takeover_fp or ""}})
            audit.record("certificate-delivery", "cert.deliver", "certificate %d" % cert.id,
                         "server=%s generation=%d leaf=%s" % (server.name, gen.number, gen.leaf_fp[:16]))
    except AgentError as exc:
        return _refused(session, a, exc, now)
    return a.delivery_state


AGAIN = "listener_added"


def _once(a: CertificateAssignment) -> str:
    """The mark of the one repetition a "stored" answer gets. It stays with the assignment until there is another generation to deliver."""
    return AGAIN if a.delivery_reason == AGAIN else ""


def _serves(server: Server) -> bool:
    """The host's own report that AdGuard Home has an encrypted listener on the store."""
    return bool((server.agent_state or {}).get("tls_listeners") or (server.agent_state or {}).get("doh_backend"))


def _judge(a: CertificateAssignment, gen: CertificateGeneration, st: dict, now: datetime, serves: bool = False) -> bool:
    """Read a finished phase. True when there is nothing to send. No delivery id means nothing was sent since the last decision (a new
    generation, a retry, a changed mirror wish), so it is sent whatever the host already holds; sending the same one again is harmless."""
    if a.delivery_id is None:
        return False
    live = st.get("live") or {}
    mine = st.get("leaf_fingerprint") == gen.leaf_fp and st.get("chain_fingerprint") == gen.chain_fp
    holds = live.get("leaf_fingerprint") == gen.leaf_fp and live.get("chain_fingerprint") == gen.chain_fp
    phase = st.get("phase")
    if mine and holds and phase == "stored" and serves and not _once(a):
        _set(a, "pending", AGAIN)               # nothing was looked at then, but the host has a listener now: sent once more, so that it is
        return False
    if mine and holds and phase in SETTLED and _mirror_settled(a, st):
        if a.delivery_state != phase or a.delivered_fp != gen.leaf_fp or a.delivered_chain_fp != gen.chain_fp:
            a.verified_at = now
        a.delivered_fp, a.delivered_chain_fp, a.delivered_generation, a.attempts = gen.leaf_fp, gen.chain_fp, gen.number, 0
        a.next_attempt_at = None
        _set(a, phase, _once(a) if phase == "stored" else "")
        return True
    if mine and phase in ("rolled_back", "failed") and a.delivery_id and st.get("delivery_id") == a.delivery_id:
        _set(a, "failed", str(st.get("reason") or "failed")[:48])
        return True
    return a.delivery_state in ("failed", "host_newer")      # only an administrator's retry sends again


def _contact(a: CertificateAssignment, st: dict, now: datetime) -> None:
    a.last_contact_at, a.offline_since, a.report = now, None, _clean_report(st)
    a.held_not_after = _parse((st.get("live") or {}).get("not_after"))


def _refused(session: Session, a: CertificateAssignment, exc: AgentError, now: datetime) -> str:
    if exc.status_code is None:                # no answer: the host is away, or the answer to a delivery got lost
        a.offline_since = a.offline_since or now
        a.attempts += 1
        a.next_attempt_at = now + min(timedelta(seconds=30 * 2 ** min(a.attempts, 10)), BACKOFF_MAX)
        _set(a, "offline")
    elif exc.status_code == 404:
        _set(a, "blocked", "agent_too_old")
    else:
        word = _word(exc)
        if word == "delivery_in_progress":
            _set(a, "delivering")
        elif word in ("director_host", "delivery_not_authorized"):
            _set(a, "blocked", word)
        elif word == "older_than_live":
            _set(a, "host_newer", word)
        else:
            _set(a, "failed", word)
    return _save(session, a)


def _save(session: Session, a: CertificateAssignment) -> str:
    session.add(a)
    session.commit()
    return a.delivery_state


# --------------------------------------------------------------------------- #
# Rollouts
# --------------------------------------------------------------------------- #
def start_rollout(session: Session, cert: Certificate, *, canary_server_id: int | None, batch_size: int, by: str,
                  automatic: bool = False) -> CertificateRollout:
    if active_rollout(session, cert.id):
        raise CertError("rollout_active", 409)
    gen = certmgr._current(session, cert)
    if gen is None or gen.key_enc is None:
        raise CertError("no_current_generation", 409)
    if certmgr.expiry(gen.not_after, 14, 5)["state"] == "expired":
        raise CertError("expired", 409)
    if not 1 <= batch_size <= MAX_BATCH:
        raise CertError("batch_size_invalid")
    hosts = members(session, cert.id)
    if not hosts:
        raise CertError("no_authorised_host", 409)
    if canary_server_id is not None and canary_server_id not in {a.server_id for a in hosts}:
        raise CertError("canary_not_authorised", 409)
    approved = session.get(CertificateGeneration, cert.approved_generation_id) if cert.approved_generation_id else None
    back = approved is not None and approved.number > gen.number
    r = CertificateRollout(certificate_id=cert.id, generation_id=gen.id, kind="rollback" if back else "forward",
                           stage="canary" if canary_server_id is not None else "waves", canary_server_id=canary_server_id,
                           batch_size=batch_size, started_by=by, automatic=automatic)
    session.add(r)
    for a in hosts:                            # a rollout is a new decision: every host is asked and verified again, failed or not
        _set(a, "pending")
        a.target_generation_id = None
        session.add(a)
    session.commit()
    session.refresh(r)
    return r


def pause(session: Session, r: CertificateRollout, reason: str) -> None:
    r.state, r.reason = "paused", reason
    session.add(r)
    session.commit()


def resume(session: Session, r: CertificateRollout) -> None:
    if r.state != "paused":
        raise CertError("not_paused", 409)
    for a in members(session, r.certificate_id):
        if a.delivery_state in ("failed", "host_newer"):
            _set(a, "pending")
            a.delivery_id = None
            session.add(a)
    r.state, r.reason = "running", ""
    session.add(r)
    session.commit()


def finish(session: Session, r: CertificateRollout, state: str, reason: str = "") -> None:
    r.state, r.reason, r.finished_at = state, reason, utcnow()
    session.add(r)
    session.commit()


def cancel(session: Session, cert: Certificate, r: CertificateRollout) -> None:
    """Stop for good. Hosts that already have the new generation go back to the approved one, if there is one."""
    finish(session, r, "cancelled", "operator")
    if cert.approved_generation_id and cert.approved_generation_id != r.generation_id:
        cert.approved_allow_older = True
        session.add(cert)
        session.commit()


async def rollout_pass(session: Session, cert: Certificate, r: CertificateRollout, now: datetime | None = None) -> None:
    now = now or utcnow()
    gen = session.get(CertificateGeneration, r.generation_id)
    if gen is None or gen.state == "withdrawn":
        finish(session, r, "superseded", "generation_withdrawn")
        return
    older = r.kind == "rollback"
    hosts = members(session, cert.id)
    if r.state == "paused":                    # nothing new is sent; what already runs on a host is still read
        for a in hosts:
            if a.delivery_state == "delivering":
                await step(session, cert, a, gen, allow_older=older, now=now)
        return
    if r.stage == "canary":
        a = next((x for x in hosts if x.server_id == r.canary_server_id), None)
        if a is None:
            pause(session, r, "canary_not_authorised")
            return
        state = await step(session, cert, a, gen, allow_older=older, now=now) if _due(a, gen, now) else a.delivery_state
        if state in ("failed", "blocked", "host_newer"):
            pause(session, r, "canary_" + state)
        elif settled(a, gen):
            r.stage = "waves"
            session.add(r)
            session.commit()
        return
    busy = [a for a in hosts if a.target_generation_id == gen.id and a.delivery_state == "delivering"]
    for a in busy:
        await step(session, cert, a, gen, allow_older=older, now=now)
    if _pause_on_failure(session, r, hosts, gen):
        return
    if any(a.delivery_state == "delivering" and a.target_generation_id == gen.id for a in hosts):
        return                                 # the running wave finishes before the next one starts
    todo = [a for a in hosts if not settled(a, gen) and not (a.target_generation_id == gen.id and a.delivery_state in ("offline", "blocked"))]
    if todo:
        for a in todo[:r.batch_size]:
            await step(session, cert, a, gen, allow_older=older, now=now)
        _pause_on_failure(session, r, hosts, gen)
        return
    if not any(settled(a, gen) for a in hosts):
        for a in hosts:                        # every host is away: ask again, never call that a success
            if _due(a, gen, now):
                await step(session, cert, a, gen, allow_older=older, now=now)
        return
    cert.approved_generation_id, cert.approved_allow_older = gen.id, older
    session.add(cert)
    finish(session, r, "completed")
    audit.record("certificate-delivery", "cert.rollout.completed", "certificate %d" % cert.id, "generation=%d" % gen.number)


def _pause_on_failure(session: Session, r: CertificateRollout, hosts: list[CertificateAssignment], gen: CertificateGeneration) -> bool:
    bad = [a for a in hosts if a.target_generation_id == gen.id and a.delivery_state in ("failed", "host_newer")]
    if bad:
        pause(session, r, "host_" + bad[0].delivery_state)
    return bool(bad)


def _due(a: CertificateAssignment, gen: CertificateGeneration, now: datetime) -> bool:
    if a.target_generation_id != gen.id or a.delivery_state != "offline":
        return True
    return a.next_attempt_at is None or _aware(a.next_attempt_at) <= now


# --------------------------------------------------------------------------- #
# Keeping every authorised host on the approved generation
# --------------------------------------------------------------------------- #
async def reconcile(session: Session, cert: Certificate, now: datetime | None = None) -> None:
    now = now or utcnow()
    gen = session.get(CertificateGeneration, cert.approved_generation_id) if cert.approved_generation_id else None
    if gen is None or gen.state == "withdrawn":  # withdrawn by a rollback that has not been rolled out yet: nobody gets it any more
        return
    for a in members(session, cert.id):
        same = a.target_generation_id == gen.id
        if same and a.delivery_state in ("failed", "host_newer"):
            continue
        if same and a.delivery_state == "offline" and not _due(a, gen, now):
            continue
        recent = a.last_contact_at and now - _aware(a.last_contact_at) < RECHECK
        if same and recent and (settled(a, gen) or a.delivery_state == "blocked"):
            continue
        await step(session, cert, a, gen, allow_older=cert.approved_allow_older, now=now)


def retry(session: Session, a: CertificateAssignment) -> None:
    _set(a, "pending")
    a.attempts, a.next_attempt_at, a.delivery_id = 0, None, None
    session.add(a)
    session.commit()


async def run_once(now: datetime | None = None) -> bool:
    """One pass over every certificate. Returns whether a rollout is running (so the loop comes back sooner)."""
    global _lock
    if not certmgr.delivery_enabled():
        return False
    if _lock is None:
        _lock = asyncio.Lock()
    async with _lock:
        running = False
        with Session(engine) as session:
            for cid in [c.id for c in session.exec(select(Certificate)).all()]:
                cert = session.get(Certificate, cid)
                if cert is None or cert.delivery_paused:
                    continue
                try:
                    r = active_rollout(session, cert.id)
                    if r is None and _auto_due(session, cert):
                        r = _auto_start(session, cert)
                    if r is not None:
                        await rollout_pass(session, cert, r, now)
                        running = running or r.state == "running"
                    else:
                        await reconcile(session, cert, now)
                except CertError as e:
                    session.rollback()
                    logger.warning("certificate %d: %s", cid, e.reason)
        return running


def _auto_due(session: Session, cert: Certificate) -> bool:
    if not cert.auto_rollout or not cert.current_generation_id or cert.current_generation_id == cert.approved_generation_id:
        return False
    tried = session.exec(select(CertificateRollout).where(CertificateRollout.certificate_id == cert.id,
                                                          CertificateRollout.generation_id == cert.current_generation_id)).first()
    cur, approved = certmgr._current(session, cert), session.get(CertificateGeneration, cert.approved_generation_id or 0)
    # only a renewal starts by itself: never the first distribution, never a rollback, never one that was tried before
    return tried is None and approved is not None and cur is not None and cur.number > approved.number


def _auto_start(session: Session, cert: Certificate) -> CertificateRollout | None:
    r = start_rollout(session, cert, canary_server_id=cert.canary_server_id, batch_size=cert.batch_size, by="automatic", automatic=True)
    audit.record("certificate-delivery", "cert.rollout.start", "certificate %d" % cert.id, "automatic canary=%s" % cert.canary_server_id)
    return r


async def loop() -> None:
    await asyncio.sleep(20)
    while True:
        running = False
        try:
            running = await run_once()
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - one bad round never stops the loop, and the message of an exception is not logged
            logger.error("a certificate delivery pass failed")
        await asyncio.sleep(TICK_ACTIVE if running else TICK_IDLE)


# --------------------------------------------------------------------------- #
# Views and notifications
# --------------------------------------------------------------------------- #
def rollout_view(session: Session, r: CertificateRollout | None) -> dict | None:
    if r is None:
        return None
    gen = session.get(CertificateGeneration, r.generation_id)
    hosts = members(session, r.certificate_id)
    canary = session.get(Server, r.canary_server_id) if r.canary_server_id else None
    return {"id": r.id, "generation": gen.number if gen else None, "kind": r.kind, "state": r.state, "stage": r.stage, "reason": r.reason,
            "canary_server_id": r.canary_server_id, "canary": canary.name if canary else "", "batch_size": r.batch_size,
            "automatic": r.automatic, "started_by": r.started_by, "started_at": certmgr._iso(r.started_at),
            "finished_at": certmgr._iso(r.finished_at), "hosts_total": len(hosts),
            "hosts_done": sum(1 for a in hosts if gen and settled(a, gen)),
            "hosts_offline": sum(1 for a in hosts if a.delivery_state == "offline")}


def held_since(session: Session, a: CertificateAssignment) -> datetime | None:
    """When the certificate the host holds was issued, if it is one of ours: thresholds depend on its lifetime (R6.4.5)."""
    for g in session.exec(select(CertificateGeneration).where(CertificateGeneration.certificate_id == a.certificate_id)).all():
        if a.held_not_after and _aware(g.not_after) == _aware(a.held_not_after):
            return g.not_before
    return None


def host_view(session: Session, a: CertificateAssignment, warn: int, critical: int) -> dict:
    s = session.get(Server, a.server_id)
    held = certmgr.expiry(a.held_not_after, warn, critical, not_before=held_since(session, a)) if a.held_not_after else None
    return {"assignment_id": a.id, "server_id": a.server_id, "server": s.name if s else "", "state": a.delivery_state,
            "reason": a.delivery_reason, "generation": a.delivered_generation, "fingerprint": a.delivered_fp,
            "chain_fingerprint": a.delivered_chain_fp, "verified_at": certmgr._iso(a.verified_at),
            "last_contact_at": certmgr._iso(a.last_contact_at), "offline_since": certmgr._iso(a.offline_since),
            "next_attempt_at": certmgr._iso(a.next_attempt_at) if a.delivery_state == "offline" else None,
            "held_not_after": certmgr._iso(a.held_not_after), "held_expiry": held, "report": a.report,
            "mirror_enabled": a.mirror_enabled}


def view(session: Session, cert: Certificate) -> dict:
    src = session.get(CertificateSource, cert.source_id)
    warn, crit = (src.warn_days, src.critical_days) if src else (14, 5)
    approved = session.get(CertificateGeneration, cert.approved_generation_id) if cert.approved_generation_id else None
    last = session.exec(select(CertificateRollout).where(CertificateRollout.certificate_id == cert.id)
                        .order_by(CertificateRollout.id.desc())).first()
    return {"enabled": certmgr.delivery_enabled(), "paused": cert.delivery_paused, "auto_rollout": cert.auto_rollout,
            "canary_server_id": cert.canary_server_id, "batch_size": cert.batch_size,
            "approved_generation": approved.number if approved else None,
            "current_generation": (certmgr._current(session, cert).number if certmgr._current(session, cert) else None),
            "rollout": rollout_view(session, last), "hosts": [host_view(session, a, warn, crit) for a in members(session, cert.id)]}


_RANK = {"ok": 0, "none": 0, "warning": 1, "critical": 2, "expired": 3}


def notifications(session: Session, st: dict, ev: dict, now: datetime | None = None) -> list[tuple[str, str, str]]:
    """What is worth telling about certificates, once per change (app.alerts keeps `st`). Expiry is watched whether or not delivery is on."""
    now = now or utcnow()
    out: list[tuple[str, str, str]] = []
    seen = st["certificates"] = copy.deepcopy(st.get("certificates") or {})
    importers = st["certificate_importers"] = dict(st.get("certificate_importers") or {})
    for src in session.exec(select(CertificateSource)).all():
        view = certmgr.importer_view(src, now)
        bad = view["state"] if view["state"] in ("failing", "silent") else None
        if bad and importers.get(str(src.id)) != bad and ev.get("cert_import_failed"):
            out.append(("bad", "cert_import_failed", f"The certificate importer of {src.name} no longer reports." if bad == "silent"
                        else f"The certificate importer of {src.name} failed {view['failures']} times in a row ({view['reason']})."))
        importers[str(src.id)] = bad
    live = set()
    for cert in session.exec(select(Certificate)).all():
        key = str(cert.id)
        live.add(key)
        rec = seen.setdefault(key, {"level": "ok", "generation": None, "hosts": {}, "rollout": None})
        cur = certmgr._current(session, cert)
        if cur is None:
            continue
        src = session.get(CertificateSource, cert.source_id)
        warn, crit = (src.warn_days, src.critical_days) if src else (14, 5)
        exp = certmgr.expiry(cur.not_after, warn, crit, now, cur.not_before)
        if rec["generation"] is not None and cur.number > rec["generation"] and ev.get("cert_renewed"):
            out.append(("ok", "cert_renewed", f"Certificate {cert.name} was renewed; it is valid until {_aware(cur.not_after):%Y-%m-%d}."))
        rec["generation"] = cur.number
        if _RANK[exp["state"]] > _RANK[rec["level"]] and ev.get("cert_expiring"):
            out.append(("bad", "cert_expiring", f"Certificate {cert.name} has expired and no renewal was imported." if exp["state"] == "expired"
                        else f"Certificate {cert.name} expires in {exp['days_left']} days and no renewal was imported."))
        rec["level"] = exp["state"]
        if not certmgr.delivery_enabled():
            continue
        r = active_rollout(session, cert.id)
        mark = f"{r.id}:{r.reason}" if r and r.state == "paused" and r.reason != "operator" else None
        if mark and mark != rec["rollout"] and ev.get("cert_delivery_failed"):
            out.append(("bad", "cert_delivery_failed", f"The distribution of certificate {cert.name} was paused: a host did not accept it."))
        rec["rollout"] = mark
        stuck = _auto_due(session, cert) and cert.canary_server_id not in {a.server_id for a in members(session, cert.id)}
        if stuck and not rec.get("stuck") and ev.get("cert_delivery_failed"):
            out.append(("bad", "cert_delivery_failed", f"The renewed certificate {cert.name} is not being distributed: its first host is no longer authorised."))
        rec["stuck"] = bool(stuck)
        hosts = {}
        for a in members(session, cert.id):
            s = session.get(Server, a.server_id)
            name, was = (s.name if s else str(a.server_id)), rec["hosts"].get(str(a.id), {})
            h = {"failed": a.delivery_state in ("failed", "host_newer"), "foreign": ((a.report or {}).get("mirror") or {}).get("state") == "foreign_writer",
                 "level": certmgr.expiry(a.held_not_after, warn, crit, now, held_since(session, a))["state"] if a.held_not_after else "none"}
            if h["failed"] and not was.get("failed") and not mark and ev.get("cert_delivery_failed"):
                out.append(("bad", "cert_delivery_failed", f"{name} did not accept certificate {cert.name}."))
            if h["foreign"] and not was.get("foreign") and ev.get("cert_foreign_writer"):
                out.append(("bad", "cert_foreign_writer", f"Something else writes the certificate files on {name}; they were not overwritten."))
            if _RANK[h["level"]] > _RANK[was.get("level", "none")] and _RANK[exp["state"]] < _RANK[h["level"]] and ev.get("cert_expiring"):
                away = " The host is offline." if a.delivery_state == "offline" else ""
                out.append(("bad", "cert_expiring", f"{name} still has an older certificate {cert.name} that expires soon or has expired.{away}"))
            hosts[str(a.id)] = h
        rec["hosts"] = hosts
    for key in list(seen):
        if key not in live:
            del seen[key]
    return out
