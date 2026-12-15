"""Encrypted DNS (DoT, DoH, DoQ): per-zone configuration, operator authorization and the
staged, fail-closed provisioning gate (R6.1, R6.3).

Three things are kept apart on purpose, and an artifact never turns any of them on:

* artifact capability: what the agent binary contains (``/v1/info`` ``artifact_capabilities``);
* operator authorization: an explicit, per-protocol, expiring grant (``EncryptedActivation``);
* runtime readiness: what the hosts report right now.

Provisioning is staged, strictly in this order, and a stage is attempted only when every
earlier one is *verified* from fresh runtime status:

    1 activation   every director and backend holds the grant for the protocol
    2 certificates every backend holds a valid certificate for the service hostname
    3 backends     AdGuard listeners / the restricted DoH gateway are applied
    4 readiness    backends report ready (listener up, DoH exposure guard clean)
    5 directors    only now do the directors receive the encrypted service specs

Teardown is the reverse: directors stop serving the service first, and a backend is
touched only once no director serves it. Plain DNS (UDP/TCP 53) is never removed by any of
this; if a gate fails the director's VRRP eligibility check fails closed, which is why the
status reports the plain-DNS risk of each zone explicitly.
"""
from __future__ import annotations

import ipaddress
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from sqlmodel import Session, select

from .capabilities import KIND_CAPABILITY, agent_capabilities
from .models import Agent, EncryptedActivation, EncryptedZoneConfig, LoadBalancer, Server, SyncStatus, Zone

PROTOCOLS = ("dot", "doh", "doq")
DEFAULT_PORT = {"dot": 853, "doh": 443, "doq": 853}
FIXED_PORT = {"dot": None, "doh": None, "doq": 853}     # native DoQ stays on UDP 853 (RFC 9250)
SCOPES = ("test", "release")
MAX_DAYS = {"test": 30, "release": 365}
STAGES = ("activation", "certificates", "backends", "readiness", "directors")
DEFAULT_WARN_DAYS, DEFAULT_CRITICAL_DAYS = 14, 5
# Ports that must never carry an encrypted listener: plain DNS and the usual management ports.
RESERVED_PORTS = {53, 22, 80, 3000, 3001, 8080, 8443, 9090}

_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _naive(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt


# ------------------------------------------------------------------ validation
def validate_hostname(name: str) -> str:
    n = (name or "").strip().lower()
    if not n:
        raise ValueError("the service hostname is required")
    if len(n) > 253 or n.endswith("."):
        raise ValueError("the service hostname must be a DNS name without a trailing dot")
    try:
        ipaddress.ip_address(n.strip("[]"))
    except ValueError:
        pass
    else:
        raise ValueError("the service hostname must be a DNS name, not an IP address")
    if "*" in n:
        raise ValueError("the service hostname cannot be a wildcard")
    for label in n.split("."):
        if not _LABEL.match(label):
            raise ValueError(f"the service hostname has an invalid label {label!r}")
    return n


def validate_config(protocol: str, *, hostname: str, port: int, warn_days: int, critical_days: int,
                    management_ports: set[int] | None = None) -> dict:
    """Validate one protocol's settings; return the normalised values or raise ValueError."""
    if protocol not in PROTOCOLS:
        raise ValueError(f"unknown protocol {protocol!r}")
    host = validate_hostname(hostname)
    port = port or DEFAULT_PORT[protocol]
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError("the port must be between 1 and 65535")
    if FIXED_PORT[protocol] and port != FIXED_PORT[protocol]:
        raise ValueError(f"{protocol} stays on port {FIXED_PORT[protocol]}")
    taken = RESERVED_PORTS | set(management_ports or ())
    if port in taken:
        raise ValueError(f"port {port} is used by plain DNS or a management interface and cannot carry {protocol}")
    for name, v in (("warning", warn_days), ("critical", critical_days)):
        if not isinstance(v, int) or isinstance(v, bool) or not 1 <= v <= 365:
            raise ValueError(f"the {name} threshold must be between 1 and 365 days")
    if critical_days >= warn_days:
        raise ValueError("the critical threshold must be lower than the warning threshold")
    return {"service_hostname": host, "port": port, "cert_warn_days": warn_days, "cert_critical_days": critical_days}


def check_conflicts(configs: list[EncryptedZoneConfig]) -> list[str]:
    """Listener conflicts between the enabled protocols of one zone."""
    out = []
    seen: dict[tuple[str, int], str] = {}
    for c in configs:
        if not c.enabled:
            continue
        proto = "udp" if c.protocol == "doq" else "tcp"
        key = (proto, c.port or DEFAULT_PORT[c.protocol])
        if key in seen:
            out.append(f"{c.protocol} and {seen[key]} both use {key[0]} port {key[1]}")
        seen[key] = c.protocol
    return out


def classify_cert(days_left: float | None, warn: int, critical: int) -> str:
    if days_left is None:
        return "unknown"
    if days_left <= 0:
        return "expired"
    if days_left <= critical:
        return "critical"
    if days_left <= warn:
        return "warning"
    return "ok"


# ------------------------------------------------------------------ activation
def active_grants(session: Session, now: datetime | None = None) -> dict[str, EncryptedActivation]:
    """Protocols with a live (enabled, unexpired) authorization."""
    now = now or _now()
    out = {}
    for row in session.exec(select(EncryptedActivation)).all():
        exp = _naive(row.expires_at)
        if row.enabled and row.protocol in PROTOCOLS and exp is not None and exp > now:
            out[row.protocol] = row
    return out


def authorize(session: Session, protocol: str, *, scope: str, days: int, by: str, now: datetime | None = None) -> EncryptedActivation:
    if protocol not in PROTOCOLS:
        raise ValueError(f"unknown protocol {protocol!r}")
    if scope not in SCOPES:
        raise ValueError("the scope must be test or release")
    if not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= MAX_DAYS[scope]:
        raise ValueError(f"a {scope} authorization lasts 1 to {MAX_DAYS[scope]} days")
    if not by.strip():
        raise ValueError("an authorization names who gave it")
    now = now or _now()
    row = session.exec(select(EncryptedActivation).where(EncryptedActivation.protocol == protocol)).first() or EncryptedActivation(protocol=protocol)
    row.enabled, row.scope, row.authorized_by, row.authorized_at = True, scope, by.strip()[:100], now
    row.expires_at = now + timedelta(days=days)
    row.grant_id = f"{scope}-{protocol}-{secrets.token_hex(4)}"
    session.add(row)
    session.commit()
    return row


def revoke(session: Session, protocol: str) -> None:
    row = session.exec(select(EncryptedActivation).where(EncryptedActivation.protocol == protocol)).first()
    if row is not None:
        row.enabled = False
        session.add(row)
        session.commit()


ENVIRONMENTS = ("production", "test")


def grant_refusal(config: EncryptedZoneConfig, grants: dict[str, EncryptedActivation]) -> str | None:
    """Why the live authorizations do not cover this zone's protocol, or None when they do.

    A TEST-scope authorization covers only a zone the operator marked ``test``; a production
    zone needs a release-scope one. This is checked wherever a grant is used, so a change of
    the zone's environment withdraws a service that no longer has a covering authorization.
    """
    g = grants.get(config.protocol)
    if g is None:
        return f"{config.protocol} is not authorized by the operator (or the authorization expired)"
    if g.scope == "test" and (config.environment or "production") != "test":
        return (f"{config.protocol} has only a TEST-scope authorization, which cannot activate a "
                f"production zone (mark the zone as a test zone, or give a release-scope authorization)")
    return None


def agent_grants(session: Session, now: datetime | None = None) -> list[dict]:
    """The ``activation`` role spec's grants: exactly what the operator authorized, nothing more."""
    out = []
    for proto, row in sorted(active_grants(session, now).items()):
        out.append({"kind": proto, "scope": row.scope, "id": row.grant_id,
                    "expires": _naive(row.expires_at).strftime("%Y-%m-%dT%H:%M:%SZ"), "by": row.authorized_by})
    return out


def activation_spec(session: Session, now: datetime | None = None) -> dict:
    return {"grants": agent_grants(session, now)}


# ------------------------------------------------------------------ staged gate
@dataclass
class Stage:
    name: str
    state: str = "pending"          # pending | done | blocked | failed
    detail: list[str] = field(default_factory=list)


def _granted(info: dict | None, protocol: str) -> bool:
    return any(isinstance(g, dict) and g.get("kind") == protocol for g in ((info or {}).get("activation") or []))


def _cert_days(state: dict | None, tls_name: str, now: datetime) -> tuple[float | None, str | None, list[str]]:
    cert = ((state or {}).get("certificates") or {}).get("certificate") or {}
    problems = []
    names = cert.get("names") or []
    if names and tls_name not in names and not any(n.startswith("*.") and tls_name.endswith(n[1:]) and tls_name.count(".") == n.count(".") for n in names):
        problems.append(f"the certificate does not cover {tls_name}")
    na = cert.get("not_after")
    if not na:
        return None, cert.get("fingerprint"), problems or ["no certificate is installed yet"]
    try:
        dt = _naive(datetime.fromisoformat(str(na).replace("Z", "+00:00")))
    except ValueError:
        return None, cert.get("fingerprint"), problems + ["the certificate expiry is unreadable"]
    return (dt - now).total_seconds() / 86400, cert.get("fingerprint"), problems


@dataclass
class Observed:
    """Fresh runtime status of one zone, as the reconcile pass recorded it."""
    directors: list[dict]        # {"name","online","info","applied_services":[...], "gate_ok": bool|None}
    backends: list[dict]         # {"name","online","info","adguard":{...},"encrypted":{...}}


def evaluate(config: EncryptedZoneConfig, grants: dict[str, EncryptedActivation], obs: Observed,
             now: datetime | None = None) -> dict:
    """Where one protocol of one zone stands. Pure: no I/O, easy to test."""
    now = now or _now()
    proto = config.protocol
    stages = {n: Stage(n) for n in STAGES}
    blockers: list[str] = []
    cap = KIND_CAPABILITY[proto]
    certs: list[dict] = []

    if not config.enabled:
        serving = [d["name"] for d in obs.directors if proto in d.get("serving", [])]
        return {"protocol": proto, "desired": False, "state": "off" if not serving else "draining",
                "applied": bool(serving), "verified": False, "stages": [vars(s) for s in stages.values()],
                "blockers": [], "certificates": [], "directors_serving": serving,
                "teardown": "directors first" if serving else None}

    # 1 activation
    st = stages["activation"]
    refusal = grant_refusal(config, grants)
    if refusal:
        st.state = "blocked"
        st.detail.append(refusal)
    else:
        missing = [h["name"] for h in obs.directors + obs.backends if not _granted(h.get("info"), proto)]
        if missing:
            st.state = "pending"
            st.detail.append("authorization not yet applied on: " + ", ".join(missing))
        else:
            st.state = "done"

    # 2 certificates (backends only)
    st = stages["certificates"]
    if stages["activation"].state != "done":
        st.state = "blocked"
    else:
        bad = []
        for b in obs.backends:
            days, fp, problems = _cert_days(b.get("encrypted"), config.service_hostname, now)
            klass = classify_cert(days, config.cert_warn_days, config.cert_critical_days)
            certs.append({"backend": b["name"], "days_left": None if days is None else round(days, 1),
                          "class": klass, "fingerprint": fp,
                          # A failed renewal while the live certificate is still valid means the
                          # last known good one is what clients get.
                          "lkg_retained": bool(((b.get("encrypted") or {}).get("certificates") or {}).get("certificate", {}).get("renewal_failure")) and days is not None and days > 0,
                          "renewal_failure": ((b.get("encrypted") or {}).get("certificates") or {}).get("certificate", {}).get("renewal_failure"),
                          "problems": problems})
            if problems or klass in ("unknown", "expired", "critical"):
                bad.append(f"{b['name']}: " + ("; ".join(problems) or f"certificate is {klass}"))
        if not obs.backends:
            bad.append("the zone has no enabled backend")
        st.state, st.detail = ("pending", bad) if bad else ("done", [])

    # 3 backends applied, 4 readiness
    for name in ("backends", "readiness"):
        st = stages[name]
        prev = STAGES[STAGES.index(name) - 1]
        if stages[prev].state != "done":
            st.state = "blocked"
            continue
        bad = []
        for b in obs.backends:
            ag = b.get("adguard") or {}
            if name == "backends":
                if ag.get("state") != "ready":
                    bad.append(f"{b['name']}: AdGuard role is {ag.get('state') or 'unknown'}")
                elif proto in ("dot", "doq") and not ag.get("tls_listeners"):
                    bad.append(f"{b['name']}: the encrypted listeners are not applied")
                elif proto == "doh" and not ag.get("doh_backend"):
                    bad.append(f"{b['name']}: AdGuard is not prepared for the DoH gateway")
            else:
                if not b.get("online"):
                    bad.append(f"{b['name']}: not reachable")
                if proto == "doh":
                    gw = (b.get("encrypted") or {}).get("dohgateway") or {}
                    if not gw.get("ready"):
                        bad.append(f"{b['name']}: the DoH gateway is not ready ({gw.get('state') or 'no status'})")
                    elif gw.get("reasons"):
                        bad.append(f"{b['name']}: " + "; ".join(gw["reasons"]))
        st.state, st.detail = ("pending", bad) if bad else ("done", [])

    # 5 directors: fresh capabilities everywhere, listener conflicts, VRRP gate
    st = stages["directors"]
    serving = [d["name"] for d in obs.directors if proto in d.get("serving", [])]
    if stages["readiness"].state != "done":
        st.state = "blocked"
    else:
        bad = []
        for d in obs.directors:
            if not d.get("online"):
                bad.append(f"{d['name']}: not reachable, so its capabilities are unknown")
            elif cap not in agent_capabilities(d.get("info")):
                bad.append(f"{d['name']}: does not offer {cap}")
        if not obs.directors:
            bad.append("the zone has no enabled director")
        if bad:
            st.state, st.detail = "pending", bad
        elif len(serving) == len(obs.directors) and all(d.get("gate_ok") is True for d in obs.directors):
            st.state = "done"
        else:
            st.state = "pending"
            st.detail = ["waiting for every director to apply the service and pass its eligibility check"]

    stage_list = [stages[n] for n in STAGES]
    failed = [s for s in stage_list if s.state == "failed"]
    done = all(s.state == "done" for s in stage_list)
    blockers = [f"{s.name}: {m}" for s in stage_list if s.state in ("blocked", "pending", "failed") for m in s.detail]
    if stages["activation"].state == "blocked":
        state = "blocked"
    elif failed:
        state = "failed"
    elif done:
        state = "verified"
    elif serving and any(s.state == "pending" for s in stage_list[:4]):
        state = "degraded"      # was serving, a prerequisite regressed
    elif serving:
        state = "degraded"
    else:
        state = "provisioning"
    return {
        "protocol": proto, "desired": True, "applied": bool(serving), "verified": done, "state": state,
        "stages": [vars(s) for s in stage_list], "blockers": blockers, "certificates": certs,
        "directors_serving": serving,
    }


def directors_may_serve(result: dict) -> bool:
    """The only gate that lets an encrypted service spec reach a director."""
    st = {s["name"]: s["state"] for s in result["stages"]}
    return bool(result["desired"]) and all(st[n] == "done" for n in STAGES[:4])


def plain_dns_risk(directors: list[dict]) -> dict:
    """Whether a failing encrypted-service eligibility gate can cost the zone its plain DNS.

    The gate is fail-closed on purpose: a director that cannot serve every configured service
    drops its VIPs, so its plain DNS goes with it. The zone loses plain DNS only when every
    director is ineligible; one remaining eligible director keeps it.
    """
    eligible = [d["name"] for d in directors if d.get("online") and d.get("gate_ok") is not False]
    ineligible = [d["name"] for d in directors if d["name"] not in eligible]
    return {"directors": len(directors), "eligible": eligible, "ineligible": ineligible,
            "plain_dns_at_risk": bool(directors) and not eligible,
            "note": ("every director is ineligible: the zone's VIPs, and with them plain DNS, are down until a gate passes"
                     if directors and not eligible else
                     ("some directors are ineligible; plain DNS is served by the others" if ineligible else ""))}


# ------------------------------------------------------------------ observation + service list
def observe(session: Session, zone: Zone) -> Observed:
    lbs = session.exec(select(LoadBalancer).where(LoadBalancer.zone_id == zone.id, LoadBalancer.enabled == True)).all()  # noqa: E712
    directors = []
    for lb in lbs:
        ag = session.get(Agent, lb.agent_id)
        ks = lb.keepalived_state or {}
        applied = ks.get("applied_services") or []
        serving = [p for p in PROTOCOLS if service_id(p) in applied]
        # The agent reports services only while its runtime verification matches (R3); an
        # unverified director therefore serves nothing and is not eligible.
        verification = (ks.get("service_verification") or {}).get("state")
        gate = (verification == "verified") if verification else None
        directors.append({"name": lb.name, "online": bool(ag and ag.status == SyncStatus.online), "info": ag.info if ag else None,
                          "serving": serving, "gate_ok": gate})
    backends = []
    for s in session.exec(select(Server).where(Server.zone_id == zone.id, Server.enabled == True)).all():  # noqa: E712
        if s.agent_id is None:
            continue
        ag = session.get(Agent, s.agent_id)
        backends.append({"name": s.name, "online": bool(ag and ag.status == SyncStatus.online), "info": ag.info if ag else None,
                         "adguard": s.agent_state or {}, "encrypted": (ag.encrypted_state if ag else None) or {}})
    return Observed(directors=directors, backends=backends)


def service_id(proto: str) -> str:
    return proto


def holds_service(config: EncryptedZoneConfig, grants: dict[str, EncryptedActivation], obs: Observed, result: dict) -> bool:
    """Whether an already-applied service stays in the director spec although a prerequisite regressed.

    A service the directors already serve is withdrawn only by an explicit act: the operator
    disabling it, revoking or letting the authorization expire, a scope that no longer covers
    the zone, or a director that is reachable and no longer offers the capability (the agent
    could not serve it, and withdrawing it keeps plain DNS). A backend that is unreachable, a
    status request that failed, a certificate warning or a readiness regression is a temporary
    condition: the zone is reported ``degraded`` and the spec is left alone, so one failed
    status poll cannot silently remove a working service. A service that was never applied is
    not "held": it still has to pass the full gate first.
    """
    if not config.enabled or grant_refusal(config, grants) is not None:
        return False
    return bool(result.get("directors_serving")) and not lost_capability(config, obs)


def lost_capability(config: EncryptedZoneConfig, obs: Observed) -> list[str]:
    """Reachable directors that no longer offer the capability this protocol needs."""
    cap = KIND_CAPABILITY[config.protocol]
    return [d["name"] for d in obs.directors if d.get("online") and cap not in agent_capabilities(d.get("info"))]


def director_services(session: Session, zone: Zone) -> list[dict] | None:
    """The explicit service list for the zone's directors, or None for the legacy plain-DNS spec.

    None unless at least one protocol's gate (``directors_may_serve``) passes right now, so a
    zone nobody configured keeps its legacy spec and hash, and an encrypted service never
    reaches a director before its backends are verified.
    """
    configs = session.exec(select(EncryptedZoneConfig).where(EncryptedZoneConfig.zone_id == zone.id)).all()
    if not any(c.enabled for c in configs):
        return None
    grants = active_grants(session)
    obs = observe(session, zone)
    out: list[dict] = []
    for c in configs:
        if not c.enabled:
            continue
        res = evaluate(c, grants, obs)
        if res["directors_serving"] and lost_capability(c, obs):
            continue    # applied, but a reachable director cannot serve it any more: withdraw, keeping plain DNS
        if not directors_may_serve(res) and not holds_service(c, grants, obs, res):
            continue
        port = c.port or DEFAULT_PORT[c.protocol]
        svc = {"id": service_id(c.protocol), "kind": c.protocol, "proto": "udp" if c.protocol == "doq" else "tcp",
               "port": port, "enabled": True, "tls_name": c.service_hostname}
        out.append(svc)
    if not out:
        return None
    plain = [{"id": "dns-udp", "kind": "dns", "proto": "udp", "port": 53, "enabled": True},
             {"id": "dns-tcp", "kind": "dns", "proto": "tcp", "port": 53, "enabled": True}]
    return plain + out


def backend_roles(session: Session, zone: Zone, server: Server) -> dict[str, dict]:
    """Role specs a backend should hold for this zone's encrypted DNS, in provisioning order.

    Empty (so nothing changes on the host) until the operator authorized a protocol AND the
    activation grant is present on every host of the zone, and, for the listener roles,
    until the certificate stage is done. Teardown keeps a role in place while any director
    still serves the protocol.
    """
    configs = {c.protocol: c for c in session.exec(select(EncryptedZoneConfig).where(EncryptedZoneConfig.zone_id == zone.id)).all()}
    grants = active_grants(session)
    obs = observe(session, zone)
    roles: dict[str, dict] = {}
    for proto in PROTOCOLS:
        c = configs.get(proto)
        if c is None:
            continue
        res = evaluate(c, grants, obs)
        st = {s["name"]: s["state"] for s in res["stages"]}
        keep = bool(res["directors_serving"])
        covered = grant_refusal(c, grants) is None
        if not (c.enabled and covered) and not keep:
            continue
        if c.enabled and covered and st["activation"] == "done" or keep:
            roles["certificates"] = {"enabled": True, "tls_name": c.service_hostname,
                                     "warn_days": c.cert_warn_days, "critical_days": c.cert_critical_days}
        if (c.enabled and st["certificates"] == "done") or keep:
            roles.setdefault("adguard_tls", {})
            if proto in ("dot", "doq"):
                t = roles["adguard_tls"].setdefault("tls_listeners", {"server_name": c.service_hostname})
                if proto == "dot":
                    t["dot_port"] = c.port or DEFAULT_PORT["dot"]
                else:
                    t["doq_port"] = 853
            else:
                roles["adguard_tls"]["doh_backend"] = True
                roles["dohgateway"] = {"enabled": True, "tls_name": c.service_hostname, "port": c.port or DEFAULT_PORT["doh"]}
    return roles
