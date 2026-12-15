"""Encrypted DNS (DoT, DoH, DoQ): per-zone settings, operator authorization and live status (R6.1-R6.3).

Nothing here returns key material or credentials: the status is built from what the agents
report about themselves (fingerprints, expiry, states), and the certificate store never leaves a
backend. Authorizing a protocol needs an administrator; the per-zone settings need the
``load_balancers`` permission, like the rest of the load balancer setup.
"""
from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from sqlmodel import select

from .. import audit, encrypted
from ..capabilities import KIND_CAPABILITY, agent_capabilities
from ..deps import CurrentUser, RequireAdmin, SessionDep, cap_dep
from ..hosts import backend_address6
from ..models import Agent, EncryptedActivation, EncryptedZoneConfig, LoadBalancer, Server, Zone

RequireCap = cap_dep("load_balancers")
router = APIRouter(prefix="/api/encrypted-dns", tags=["encrypted-dns"])

# Anything that looks like key material or a credential is dropped from agent-reported status
# before it can reach a client, whatever an agent version may add to its reports in future.
_SECRET_KEYS = ("key", "password", "secret", "token", "pem", "credential")
_SAFE_KEYS = {"key_type", "fingerprint", "gateway_fingerprint"}


def scrub(value):
    if isinstance(value, dict):
        return {k: scrub(v) for k, v in value.items()
                if k in _SAFE_KEYS or not any(w in k.lower() for w in _SECRET_KEYS)}
    if isinstance(value, list):
        return [scrub(v) for v in value]
    return value


class ConfigIn(BaseModel):
    enabled: bool = False
    service_hostname: str = ""
    port: int = Field(default=0, ge=0, le=65535)
    cert_warn_days: int = encrypted.DEFAULT_WARN_DAYS
    cert_critical_days: int = encrypted.DEFAULT_CRITICAL_DAYS
    # "test" lets a TEST-scope authorization cover this zone; omitted keeps what the zone has
    # (a new one is "production").
    environment: str | None = None


class AuthorizeIn(BaseModel):
    scope: str = "test"
    days: int = 7


def _zone(session, zone_id: int) -> Zone:
    zone = session.get(Zone, zone_id)
    if zone is None:
        raise HTTPException(404, "Zone not found")
    return zone


def _management_ports(session, zone: Zone) -> set[int]:
    ports = set()
    for s in session.exec(select(Server).where(Server.zone_id == zone.id)).all():
        for v in (s.web_port, s.dns_port):
            if v:
                ports.add(int(v))
    return ports


def _config_read(c: EncryptedZoneConfig | None, proto: str) -> dict:
    if c is None:
        return {"protocol": proto, "enabled": False, "service_hostname": "", "port": encrypted.DEFAULT_PORT[proto],
                "cert_warn_days": encrypted.DEFAULT_WARN_DAYS, "cert_critical_days": encrypted.DEFAULT_CRITICAL_DAYS,
                "configured": False, "environment": "production"}
    return {"protocol": proto, "enabled": c.enabled, "service_hostname": c.service_hostname,
            "port": c.port or encrypted.DEFAULT_PORT[proto], "cert_warn_days": c.cert_warn_days,
            "cert_critical_days": c.cert_critical_days, "configured": True,
            "environment": c.environment or "production"}


def _agent_view(ag: Agent | None) -> dict:
    info = (ag.info if ag else None) or {}
    caps = sorted(agent_capabilities(info))
    art = [c for c in (info.get("artifact_capabilities") or []) if isinstance(c, str)]
    build = info.get("build") if isinstance(info.get("build"), dict) else {}
    upgrade = info.get("upgrade") if isinstance(info.get("upgrade"), dict) else None
    from ..agent_bin import shipped_version
    shipped = shipped_version()
    return {
        "agent": ag.name if ag else None, "online": bool(ag and ag.status.value == "online"),
        "version": ag.version if ag else None, "arch": ag.arch if ag else None,
        "build_commit": build.get("commit"), "go_version": build.get("go_version"),
        "capabilities": caps, "artifact_capabilities": sorted(art),
        "authorized": sorted(g.get("kind") for g in (info.get("activation") or []) if isinstance(g, dict)),
        "upgrade": scrub(upgrade),
        "shipped_version": shipped,
        # "unknown" for an agent that has never reported (or reports no capabilities at all).
        "compatibility": ("unknown" if not info else
                          "current" if shipped and ag and ag.version == shipped else
                          "upgrade_available" if shipped else "no_release_shipped"),
        "supports_encrypted": {p: KIND_CAPABILITY[p] in caps for p in encrypted.PROTOCOLS},
    }


def zone_status(session, zone: Zone) -> dict:
    grants = encrypted.active_grants(session)
    obs = encrypted.observe(session, zone)
    configs = {c.protocol: c for c in session.exec(select(EncryptedZoneConfig).where(EncryptedZoneConfig.zone_id == zone.id)).all()}
    protos = []
    for p in encrypted.PROTOCOLS:
        c = configs.get(p)
        item = _config_read(c, p)
        if c is not None:
            item["status"] = scrub(encrypted.evaluate(c, grants, obs))
        else:
            item["status"] = {"protocol": p, "desired": False, "state": "off", "applied": False, "verified": False,
                              "stages": [], "blockers": [], "certificates": [], "directors_serving": []}
        protos.append(item)
    dirs = obs.directors
    availability = encrypted.zone_availability(obs)
    views = {x["name"]: x for x in availability["directors"]}
    directors, backends = [], []
    for lb in session.exec(select(LoadBalancer).where(LoadBalancer.zone_id == zone.id)).all():
        v = _agent_view(session.get(Agent, lb.agent_id))
        ks = lb.keepalived_state or {}
        v.update({"name": lb.name, "enabled": lb.enabled,
                  "eligible": next((x["gate_ok"] for x in dirs if x["name"] == lb.name), None) if ks.get("service_model") == "explicit" else None,
                  "runtime": scrub(views.get(lb.name)),
                  "kernel_services_verified": (ks.get("service_verification") or {}).get("state") == "verified" if ks.get("service_model") == "explicit" else None,
                  "applied_services": ks.get("applied_services") or [],
                  "service_verification": scrub(ks.get("service_verification"))})
        directors.append(v)
    for s in session.exec(select(Server).where(Server.zone_id == zone.id)).all():
        ag = session.get(Agent, s.agent_id) if s.agent_id else None
        enc = (ag.encrypted_state if ag else None) or {}
        gw = enc.get("dohgateway") or {}
        v = _agent_view(ag)
        v.update({"name": s.name, "enabled": s.enabled, "state": (s.agent_state or {}).get("state"),
                  "status": s.status.value if s.status else None,
                  "gateway": scrub({"ready": gw.get("ready"), "state": gw.get("state"), "reasons": gw.get("reasons"),
                                    "listening": gw.get("listening"), "certificate": gw.get("certificate")}) if gw else None,
                  "tls_listeners": bool((s.agent_state or {}).get("tls_listeners")),
                  "doh_backend": bool((s.agent_state or {}).get("doh_backend")),
                  "ipv4": bool(ag and ag.address), "ipv6": bool(backend_address6(s, ag, zone))})
        backends.append(v)
    return {
        "zone": {"id": zone.id, "name": zone.name, "vip": zone.vip, "vip6": zone.vip6,
                 "ipv4_ready": bool(zone.vip), "ipv6_ready": bool(zone.vip6)},
        "protocols": protos, "directors": directors, "backends": backends,
        "plain_dns": encrypted.plain_dns_risk(dirs, availability),
        "availability": scrub(availability),
        "conflicts": encrypted.check_conflicts(list(configs.values())),
    }


@router.get("")
def overview(_: CurrentUser, session: SessionDep):
    grants = encrypted.active_grants(session)
    rows = {r.protocol: r for r in session.exec(select(EncryptedActivation)).all()}
    authz = []
    for p in encrypted.PROTOCOLS:
        g = grants.get(p)
        authz.append({"protocol": p, "capability": KIND_CAPABILITY[p], "authorized": g is not None,
                      # none / active / revoked / expired: a disabled desired setting is a different thing
                      "state": encrypted.authorization_state(rows.get(p)),
                      "scope": g.scope if g else None, "expires_at": g.expires_at.isoformat() if g else None,
                      "authorized_by": g.authorized_by if g else None})
    zones = session.exec(select(Zone).order_by(Zone.name)).all()
    return {"authorization": authz, "zones": [zone_status(session, z) for z in zones],
            "limits": {"test_days": encrypted.MAX_DAYS["test"], "release_days": encrypted.MAX_DAYS["release"]}}


@router.get("/zones/{zone_id}")
def zone_detail(zone_id: int, _: CurrentUser, session: SessionDep):
    return zone_status(session, _zone(session, zone_id))


@router.put("/zones/{zone_id}/{protocol}")
def put_config(zone_id: int, protocol: str, payload: ConfigIn, request: Request, user: RequireCap, session: SessionDep):
    zone = _zone(session, zone_id)
    if protocol not in encrypted.PROTOCOLS:
        raise HTTPException(404, "Unknown protocol")
    try:
        vals = encrypted.validate_config(
            protocol, hostname=payload.service_hostname, port=payload.port, warn_days=payload.cert_warn_days,
            critical_days=payload.cert_critical_days, management_ports=_management_ports(session, zone))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    row = session.exec(select(EncryptedZoneConfig).where(
        EncryptedZoneConfig.zone_id == zone.id, EncryptedZoneConfig.protocol == protocol)).first() or EncryptedZoneConfig(zone_id=zone.id, protocol=protocol)
    if payload.environment is not None and payload.environment not in encrypted.ENVIRONMENTS:
        raise HTTPException(422, "the environment must be production or test")
    row.enabled = payload.enabled
    if payload.environment is not None:
        row.environment = payload.environment
    for k, v in vals.items():
        setattr(row, k, v)
    row.updated_at = datetime.utcnow()
    others = [c for c in session.exec(select(EncryptedZoneConfig).where(EncryptedZoneConfig.zone_id == zone.id)).all() if c.protocol != protocol]
    clash = encrypted.check_conflicts(others + [row])
    if clash:
        raise HTTPException(422, "; ".join(clash))
    session.add(row)
    session.commit()
    audit.record(user.username, "encrypted.config", f"{zone.name}/{protocol}", f"enabled={row.enabled} host={row.service_hostname} environment={row.environment}", request)
    return _config_read(row, protocol)


@router.post("/authorization/{protocol}")
def authorize(protocol: str, payload: AuthorizeIn, request: Request, admin: RequireAdmin, session: SessionDep):
    try:
        row = encrypted.authorize(session, protocol, scope=payload.scope, days=payload.days, by=admin.username)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    audit.record(admin.username, "encrypted.authorize", protocol, f"{row.scope} for {payload.days} days", request)
    return {"protocol": protocol, "authorized": True, "scope": row.scope, "expires_at": row.expires_at.isoformat()}


@router.delete("/authorization/{protocol}")
def revoke(protocol: str, request: Request, admin: RequireAdmin, session: SessionDep):
    if protocol not in encrypted.PROTOCOLS:
        raise HTTPException(404, "Unknown protocol")
    row = session.exec(select(EncryptedActivation).where(EncryptedActivation.protocol == protocol)).first()
    was = encrypted.authorization_state(row)
    encrypted.revoke(session, protocol)          # idempotent: revoking again changes nothing
    audit.record(admin.username, "encrypted.revoke", protocol, f"was {was}", request)
    # What the revocation means for each zone: withdrawal starts at the directors and finishes only once
    # every director confirmed it. The response says where it stands, never that it is already done.
    grants = encrypted.active_grants(session)
    teardown = []
    for z in session.exec(select(Zone)).all():
        obs = encrypted.observe(session, z)
        for c in session.exec(select(EncryptedZoneConfig).where(EncryptedZoneConfig.zone_id == z.id, EncryptedZoneConfig.protocol == protocol)).all():
            teardown.append({"zone": z.name, **encrypted.teardown_status(c, grants, obs)})
    return {"protocol": protocol, "authorized": False, "state": "revoked", "was": was, "teardown": teardown}
