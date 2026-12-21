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


def _blocker(code: str, subject: str, detail: str) -> dict:
    return {"code": code, "subject": subject, "detail": detail}


def _kinds(value) -> list[str]:
    return sorted({str(g.get("kind")) for g in value if isinstance(g, dict) and g.get("kind")}) if isinstance(value, list) else []


def _naive(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt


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

    # 4. what each host reports right now (persisted grants and effective state)
    for ag in session.exec(select(Agent)).all():
        info = ag.info if isinstance(ag.info, dict) else None
        if ag.status != SyncStatus.online:
            blockers.append(_blocker("agent_unconfirmed", ag.name, f"the host is {ag.status.value if ag.status else 'unknown'}: its persisted grants and encrypted roles cannot be confirmed"))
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
                     "Nothing is revoked or changed by this check.")}
