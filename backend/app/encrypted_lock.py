"""The R6.3 release lock for encrypted DNS (L1).

R6.3 ships managed Unbound and ordinary DNS management. DoT, DoH, DoQ and certificate activation are deferred
(R6.4 to R6.6) and must be demonstrably out of reach. Two things are kept apart here on purpose:

* **Issuance is refused.** With the lock on, no new authorization can be created by any path
  (``encrypted.authorize`` is the only function that creates one).
* **Existing state is reported, never silently changed.** A grant that already exists, a grant a host holds that
  the manager does not know about, a grant nobody can confirm, an enabled encrypted configuration or a
  running encrypted service makes the release **ineligible**. Nothing is revoked: the manager's push of grants
  to agents (``encrypted.activation_spec``) is untouched, so a host that holds a grant keeps it until an
  administrator revokes it explicitly (the revoke endpoint stays available and is the only way out).

This module reads and reports. It writes nothing, contacts no agent, and changes neither management TLS nor
plain DNS. The result is computed on demand from the current database, so a restored backup, a manual database
edit or an agent that changed its own state is seen the next time it is asked.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlmodel import Session, select

from . import encrypted
from .config import get_settings
from .models import Agent, EncryptedActivation, EncryptedZoneConfig, LoadBalancer, Server, SyncStatus, UnboundConfig


def is_locked() -> bool:
    """True unless the deployment explicitly turned the lock off (``ENCRYPTED_DNS_RELEASE_LOCK=false``).

    The switch is a deployment setting, not an API: no request can change it. It exists for TEST and development
    environments; a release check reports a deployment that turned it off as a blocker.
    """
    return bool(get_settings().encrypted_dns_release_lock)


LOCKED_MESSAGE = ("Encrypted DNS is locked in this release (R6.3). DoT, DoH and DoQ are deferred to a later release; "
                  "no authorization can be issued.")


class Locked(ValueError):
    """Raised by ``encrypted.authorize`` while the lock is on."""


# An observation older than this is not an observation. The manager polls every host on each reconcile pass; ten
# minutes is several missed passes. A host that has not answered for that long is "unknown", never "clear".
OBSERVATION_STALE_SECONDS = 600
# Roles whose last answer must be present and readable whenever the agent holds a desired spec for them.
OBSERVED_ROLES = (("certificates", "certificates"), ("dohgateway", "doh_gateway"))


def _age(value, now: datetime) -> float | None:
    """Seconds since an ISO timestamp or datetime; None when it is missing or unreadable."""
    if value is None or value == "":
        return None
    try:
        dt = value if isinstance(value, datetime) else datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    dt = _naive(dt)
    return None if dt is None else (now - dt).total_seconds()


def _stale(value, now: datetime) -> str | None:
    """None when the timestamp is fresh; otherwise the reason it cannot be relied on."""
    age = _age(value, now)
    if age is None:
        return "it carries no readable time"
    if age < -60:
        return "its time is in the future"
    if age > OBSERVATION_STALE_SECONDS:
        return f"its last answer is {int(age // 60)} minutes old"
    return None


def _blocker(code: str, subject: str, detail: str) -> dict:
    return {"code": code, "subject": subject, "detail": detail}


def _kinds(value) -> list[str]:
    return sorted({str(g.get("kind")) for g in value if isinstance(g, dict) and g.get("kind")}) if isinstance(value, list) else []


def _naive(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt


def _dot_listener(session: Session, cfg: UnboundConfig, who: str, now: datetime, blockers: list[dict]) -> None:
    """The ACTUAL state of the local DoT listener, as the host last reported it (not only what the manager wants).

    Clear only when the agent answered, recently, with state ``off`` and no listener, no enabled role and no live
    grant. A missing, failed, stale or unreadable answer is "unknown", which blocks. A configuration that never
    asked for DoT has nothing to report (the held-spec check above covers a host that holds one anyway).
    """
    from . import unbound_dot
    if not cfg.dot:
        return
    doc = unbound_dot._doc(cfg)
    st = doc.get("status")
    if not isinstance(st, dict):
        blockers.append(_blocker("dot_unconfirmed", who, "the host has not reported the state of its local DoT listener"
                                 + (f" (last push error: {str(doc.get('push_error'))[:120]})" if doc.get("push_error") else "")))
        return
    if (why := _stale(doc.get("status_at"), now)):
        blockers.append(_blocker("dot_unconfirmed", who, f"the reported state of the local DoT listener cannot be relied on: {why}"))
    if doc.get("push_error"):
        blockers.append(_blocker("dot_unconfirmed", who, f"the last attempt to reach the host about DoT failed: {str(doc['push_error'])[:120]}"))
    if st.get("state") == "error":
        blockers.append(_blocker("dot_error", who, f"the DoT role reports an error: {str(st.get('message') or 'no message')[:160]}"))
    if st.get("listening") or st.get("live") or st.get("enabled") or st.get("authorized") or st.get("state") not in ("off", "error"):
        blockers.append(_blocker("dot_listening", who,
                                 f"the host reports the local DoT role as {st.get('state') or 'unknown'} "
                                 f"(listening={bool(st.get('listening'))}, enabled={bool(st.get('enabled'))}, live={bool(st.get('live'))})"))


def release_eligibility(session: Session, now: datetime | None = None) -> dict:
    """Whether this deployment may be released with encrypted DNS locked, and exactly what stands in the way.

    ``eligible`` is True only when there is nothing to report. A fact that cannot be confirmed (an agent that is
    offline, has never reported, or does not report its grants; a grant row with no readable expiry) is a
    blocker, never an assumption of "none".
    """
    now = _naive(now) or encrypted._now()
    blockers: list[dict] = []
    inert: list[dict] = []

    if not is_locked():
        blockers.append(_blocker("lock_off", "deployment", "ENCRYPTED_DNS_RELEASE_LOCK is off: this deployment can still issue encrypted-DNS authorizations"))

    # 1. the manager's own grants (this is also what a restored backup brings back)
    for row in session.exec(select(EncryptedActivation)).all():
        label = f"{row.protocol} ({row.scope}, {row.grant_id or 'no id'})"
        exp = _naive(row.expires_at)
        if row.protocol not in encrypted.PROTOCOLS:
            blockers.append(_blocker("grant_unconfirmed", row.protocol, f"authorization for an unknown protocol {row.protocol!r}"))
        elif not row.enabled:
            inert.append(_blocker("grant_revoked", label, "revoked"))
        elif exp is None:
            blockers.append(_blocker("grant_unconfirmed", label, "an enabled authorization with no readable expiry"))
        elif exp > now:
            blockers.append(_blocker("grant_live", label, f"a live authorization until {exp.isoformat()}Z; revoke it explicitly"))
        else:
            inert.append(_blocker("grant_expired", label, f"expired {exp.isoformat()}Z"))

    # 2. configuration that would activate the moment a grant exists
    zones = {z.id: z.name for z in session.exec(select(encrypted.Zone)).all()}
    for c in session.exec(select(EncryptedZoneConfig)).all():
        if c.enabled:
            blockers.append(_blocker("config_enabled", f"{zones.get(c.zone_id, c.zone_id)}/{c.protocol}",
                                     "an encrypted service is enabled in the configuration"))

    # 3. the local DoT wish and a DoT upstream of AdGuard Home (C5 over plain loopback is not touched)
    from . import unbound_dot
    servers = {s.id: s.name for s in session.exec(select(Server)).all()}
    for cfg in session.exec(select(UnboundConfig)).all():
        who = servers.get(cfg.server_id, str(cfg.server_id))
        if unbound_dot.desired(cfg)["enabled"]:
            blockers.append(_blocker("dot_wish_enabled", who, "the local DoT upstream is enabled in the Unbound configuration"))
        if unbound_dot.upstream_uses_dot(cfg):
            blockers.append(_blocker("dot_upstream", who, "AdGuard Home's Unbound integration uses DoT"))
        _dot_listener(session, cfg, who, now, blockers)

    # a host that holds a DoT spec the manager has no record of asking for (restored backup, fresh manager): its listener is unknown
    wished = {c.server_id for c in session.exec(select(UnboundConfig)).all() if c.dot}
    for srv in session.exec(select(Server)).all():
        ag = session.get(Agent, srv.agent_id) if srv.agent_id else None
        held = ((ag.info or {}).get("desired_hashes") or {}).get("unbound_dot") if ag and isinstance(ag.info, dict) else None
        if held and srv.id not in wished:
            blockers.append(_blocker("dot_unconfirmed", srv.name,
                                     "the host holds a DoT role spec but the manager has no DoT configuration for it, so the local listener state is unknown"))

    # 4. what each host reports right now (persisted grants and effective state)
    for ag in session.exec(select(Agent)).all():
        info = ag.info if isinstance(ag.info, dict) else None
        if ag.status != SyncStatus.online:
            blockers.append(_blocker("agent_unconfirmed", ag.name, f"the host is {ag.status.value if ag.status else 'unknown'}: its persisted grants and encrypted roles cannot be confirmed"))
        elif (why := _stale(ag.last_seen, now)):
            blockers.append(_blocker("agent_stale", ag.name, f"the host is marked online but {why}: its grants and encrypted roles are not confirmed"))
        if not info:
            if ag.status == SyncStatus.online:
                blockers.append(_blocker("agent_unconfirmed", ag.name, "the host has not reported its state"))
            continue
        held = info.get("activation")
        if not isinstance(held, list):
            blockers.append(_blocker("agent_unconfirmed", ag.name, "the agent does not report the grants it holds (upgrade it)"))
        elif held:
            blockers.append(_blocker("agent_grant_held", ag.name,
                                     f"the host holds a persisted grant for {', '.join(_kinds(held)) or 'an unknown protocol'}; "
                                     "it stays until an administrator revokes it"))
        enc = ag.encrypted_state if isinstance(ag.encrypted_state, dict) else {}
        if ag.encrypted_state is not None and not isinstance(ag.encrypted_state, dict):
            blockers.append(_blocker("agent_role_unreadable", ag.name, "the stored encrypted-role observation is not readable"))
        for role, body in enc.items():
            if not isinstance(body, dict):
                blockers.append(_blocker("agent_role_unreadable", f"{ag.name}/{role}", "the role status is not readable"))
            elif str(body.get("state") or "") == "error":
                blockers.append(_blocker("agent_role_error", f"{ag.name}/{role}",
                                         f"the role could not be observed: {str(body.get('message') or 'no message')[:160]}"))
            elif body.get("checked_at") and (why := _stale(body.get("checked_at"), now)):
                blockers.append(_blocker("agent_role_stale", f"{ag.name}/{role}", f"the role status is stale: {why}"))
        held_roles = info.get("desired_hashes") if isinstance(info.get("desired_hashes"), dict) else {}
        for key, role in OBSERVED_ROLES:
            if held_roles.get(role) and key not in enc:
                blockers.append(_blocker("agent_role_unobserved", f"{ag.name}/{key}",
                                         "the host holds a spec for this role but no status of it has been observed"))
        cert = ((enc.get("certificates") or {}).get("certificate") or {}) if isinstance(enc.get("certificates"), dict) else {}
        if cert:
            blockers.append(_blocker("agent_certificate", ag.name, "the certificate role holds a certificate"))
        gw = enc.get("dohgateway") if isinstance(enc.get("dohgateway"), dict) else {}
        if gw.get("ready") or gw.get("state") in ("ready", "active", "enabled"):
            blockers.append(_blocker("agent_doh_gateway", ag.name, "the DoH gateway role is active"))

    for s in session.exec(select(Server)).all():
        st = s.agent_state if isinstance(s.agent_state, dict) else {}
        if st.get("tls_listeners") or st.get("doh_backend"):
            blockers.append(_blocker("backend_listeners", s.name, "AdGuard Home has encrypted listeners or a DoH backend configured by the agent"))
    agents = {a.id: a.name for a in session.exec(select(Agent)).all()}
    for lb in session.exec(select(LoadBalancer)).all():
        ks = lb.keepalived_state if isinstance(lb.keepalived_state, dict) else {}
        applied = [p for p in encrypted.PROTOCOLS if encrypted.service_id(p) in (ks.get("applied_services") or [])]
        if applied:
            blockers.append(_blocker("director_serving", lb.name or agents.get(lb.agent_id, str(lb.agent_id)),
                                     f"the director serves {', '.join(applied)}"))

    return {"locked": is_locked(), "eligible": not blockers, "blockers": blockers, "inert": inert,
            "checked_at": now.isoformat() + "Z",
            "note": ("Computed from the current database and the last state each host reported. "
                     "Nothing is revoked or changed by this check. A host that is offline, silent for over "
                     f"{OBSERVATION_STALE_SECONDS // 60} minutes, reports an error or reports nothing counts as unconfirmed, not as clear."),
            "restore_behaviour": ("Existing behaviour, unchanged: the manager sends each host the grants in ITS database at every reconcile. "
                                  "A manager restored from a backup that predates a grant, or a new manager pointed at existing hosts, therefore "
                                  "withdraws a grant a host still holds. The release lock neither adds to nor prevents this.")}
