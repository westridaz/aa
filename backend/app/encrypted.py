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
    from . import encrypted_lock  # late: encrypted_lock imports this module
    if encrypted_lock.is_locked():     # L1: the single place an authorization is created; refused whatever the protocol and scope
        raise encrypted_lock.Locked(encrypted_lock.LOCKED_MESSAGE)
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
    directors: list[dict]        # {"name","online","info","applied_services":[...], "gate_ok": bool|None, "runtime": {...}|None}
    backends: list[dict]         # {"name","online","info","adguard":{...},"encrypted":{...}}
    # Address families the zone must serve ("ipv4", "ipv6"). Empty: taken from what the directors report.
    families: tuple = ()


# ------------------------------------------------------------------ zone availability (R6.2)
# A director's "gate_ok" is the result of the STANDALONE verification the agent runs the way keepalived
# does (a separate process that loads the persisted authorization), not of any in-process check. VIP
# ownership and the VRRP state come from the same fresh runtime observation. An observation older than
# this is stale: the director's state is unknown, never assumed healthy.
RUNTIME_STALE_SECONDS = 180
FAMILIES = ("ipv4", "ipv6")


def _runtime_age(runtime: dict | None, now: datetime) -> float | None:
    at = (runtime or {}).get("checked_at")
    if not at:
        return None
    try:
        return (now - _naive(datetime.fromisoformat(str(at).replace("Z", "+00:00")))).total_seconds()
    except ValueError:
        return None


def director_view(d: dict, now: datetime) -> dict:
    """One director as the twelve distinct facts the interface needs, none inferred from another.

    kernel_services_ok  the IPVS services this agent applied are in the kernel (its own process's view)
    eligibility         the standalone gate: "eligible" / "ineligible" / "unknown"
    vrrp_state          derived from the gate result, the unit and the VIPs ("master", "backup", "fault", ...)
    role                that, combined with freshness: also "offline" and "stale"
    """
    rt = d.get("runtime") or {}
    age = _runtime_age(rt, now)
    fresh = bool(d.get("online")) and age is not None and 0 <= age <= RUNTIME_STALE_SECONDS if rt else False
    elig = (rt.get("eligibility") or {}).get("state") if fresh else None
    vip = rt.get("vip") or {}
    role = ("offline" if not d.get("online") else "stale" if not fresh else rt.get("vrrp_state") or "unknown")
    owns = {f: bool(fresh and (vip.get(f) or {}).get("owner")) for f in FAMILIES}
    configured = {f: bool((vip.get(f) or {}).get("configured")) for f in FAMILIES}
    healthy_standby = fresh and elig == "eligible" and role == "backup"
    return {"name": d["name"], "online": bool(d.get("online")), "fresh": fresh,
            "observed_age_seconds": None if age is None else round(age),
            "services_applied": list(d.get("serving", [])), "kernel_services_ok": d.get("kernel_ok"),
            "eligibility": elig or "unknown", "eligibility_reason": (rt.get("eligibility") or {}).get("reason") if fresh else None,
            "vrrp_state": role, "vrrp_state_source": rt.get("vrrp_state_source") if fresh else None,
            "vip_owner": owns, "vip_configured": configured, "healthy_standby": healthy_standby,
            "owns_vips": fresh and elig == "eligible" and role == "master"}


def zone_availability(obs: Observed, now: datetime | None = None) -> dict:
    """Whether clients can reach the zone's VIPs right now, from per-director runtime evidence.

    A confirmed owner of a family is a FRESH, ELIGIBLE director in VRRP state master that holds that
    family's VIP. A healthy BACKUP need not hold it. Keepalived running, an IPVS table or an in-process
    check is never evidence by itself. No end-to-end client query is performed here, so none is claimed.
    """
    now = now or _now()
    views = [director_view(d, now) for d in obs.directors]
    fams = list(obs.families) or [f for f in FAMILIES if any(v["vip_configured"][f] for v in views)] or list(FAMILIES)
    out_f: dict[str, dict] = {}
    for f in FAMILIES:
        if f not in fams:
            out_f[f] = {"required": False, "state": "not_required", "owners": []}
            continue
        owners = [v["name"] for v in views if v["owns_vips"] and v["vip_owner"][f]]
        unsure = [v["name"] for v in views if v["eligibility"] == "unknown" or not v["fresh"]]
        out_f[f] = {"required": True, "owners": owners, "uncertain": unsure,
                    "state": "owned" if owners else ("unknown" if unsure or not views else "unowned")}
    req = [f for f in FAMILIES if out_f[f]["required"]]
    owned = [f for f in req if out_f[f]["state"] == "owned"]
    unowned = [f for f in req if out_f[f]["state"] == "unowned"]
    unknown = [f for f in req if out_f[f]["state"] == "unknown"]
    if req and len(owned) == len(req):
        broken = [v["name"] for v in views if not (v["owns_vips"] or v["healthy_standby"])]
        state = "degraded" if broken else "available"
    elif owned:
        state = "partial"
    elif unowned and not unknown:
        state = "outage"
    elif unowned or unknown:
        state = "outage" if unowned and len(unowned) == len(req) else "unknown"
    else:
        state = "unknown"
    notes = []
    for f in unowned:
        notes.append(f"no director is a confirmed eligible owner of the {f.replace('ipv', 'IPv')} VIP")
    for f in unknown:
        notes.append(f"the {f.replace('ipv', 'IPv')} VIP owner is unknown: no fresh observation of "
                     + (", ".join(out_f[f]["uncertain"]) or "any director"))
    return {"state": state, "families": out_f, "directors": views, "notes": notes,
            "healthy_standby": [v["name"] for v in views if v["healthy_standby"]],
            # Honest by construction: the manager does not run client queries.
            "end_to_end": {"measured": False, "result": None,
                           "note": "no end-to-end client query was performed; this is runtime evidence from the directors"}}


# Legacy AdGuard Home installs that predate the DoH gateway are refused, on purpose, until the operator
# changes two things the agent will never change on its own (R6.2 live finding). The refusal text comes from
# the agent; this turns it into the steps. The protections are not relaxed: nothing here overrides them.
MIGRATION_HINTS = (
    ("listens on", "AdGuard's admin interface listens on a client-facing address. Turn off \"Expose web UI\" for this server "
                   "(or move its admin address to 127.0.0.1) so only the DoH gateway can reach it; the agent will not do this for you."),
    ("tls.port_https is set", "AdGuard has its own HTTPS listener (tls.port_https). The agent will not change an existing listener. "
                              "Back up AdGuardHome.yaml, stop AdGuard Home, set tls.port_https to 0, start it again, then refresh this page."),
)


def migration_hint(message: str | None) -> str | None:
    text = message or ""
    for needle, hint in MIGRATION_HINTS:
        if needle in text:
            return hint
    return None


# ------------------------------------------------------------------ failures and progress (R6.2.2)
# The agent holds a deterministic failure instead of retrying it every 30 seconds (it says so in its
# status: ``retry``). This turns what the agents report into what an operator needs: which server, which
# component, why, whether the previous configuration was restored, and what to do. The words come from
# here and from the agent's own message; the interface only translates the ``code``.
# Stored in LoadBalancer.last_error when the manager could not build a valid desired director spec (R6.2.3).
DESIRED_INVALID = "desired configuration rejected by the manager: "
DIRECTOR_SPEC_TITLE = "The manager rejected the desired director configuration"
DIRECTOR_SPEC_INSTRUCTIONS = ("Nothing was sent: the director keeps the configuration it already runs, and its runtime is still observed. "
                              "Correct what the message names (for example the service hostname or port) and the manager applies it on its next pass by itself.")

FAILURE_TITLES = {
    "schema_unsupported": "AdGuard Home configuration schema rejected",
    "policy_violation": "AdGuard Home configuration violates a protected policy",
    "config_rewritten": "AdGuard Home rewrote its configuration without the DoH policy",
    "persistent_rejection": "AdGuard Home rejected the configuration",
    "certificate": "The certificate cannot be used",
    "prerequisite_blocked": "Waiting for AdGuard Home's DoH policy",
    "transient": "The agent could not apply the configuration yet",
}
GATEWAY_TITLES = {
    "persistent_rejection": "The DoH gateway did not become ready",
    "policy_violation": "The DoH gateway configuration was refused",
    "certificate": "The DoH gateway certificate was refused",
    "prerequisite_blocked": "The DoH gateway is waiting for AdGuard Home's DoH policy",
    "transient": "The DoH gateway could not be applied yet",
}
FAILURE_INSTRUCTIONS = {
    "schema_unsupported": "This agent edits AdGuardHome.yaml at schema_version 23 to 35 (checked against AdGuard Home v0.107.73 and v1.0.2). "
                          "Correct the file or upgrade the agent, then press Retry. The agent keeps AdGuard Home running unchanged.",
    "policy_violation": "Fix what the message names; the agent will not weaken this protection. It tries again by itself when the configuration "
                        "changes, or press Retry.",
    "config_rewritten": "AdGuard Home accepted the edit and then rewrote AdGuardHome.yaml without it, so the previous configuration was restored "
                        "and AdGuard Home keeps serving. Check the AdGuard Home version and its schema_version. The agent tries again by itself "
                        "when the AdGuard Home build, the schema or the certificate changes, or press Retry.",
    "persistent_rejection": "AdGuard Home would not run with the edited configuration, so the previous one was restored. Read the AdGuard Home log "
                            "on this server, correct the cause, then press Retry.",
    "certificate": "Install or renew a certificate that covers the service hostname, then press Retry.",
    "prerequisite_blocked": "Resolve the AdGuard Home failure on this server first; the gateway continues by itself afterwards.",
    "transient": "The agent retries every 30 seconds; nothing is held.",
}


def _failure(server: str, component: str, role: dict, titles: dict) -> dict | None:
    state = role.get("state")
    retry = role.get("retry") if isinstance(role.get("retry"), dict) else None
    message = role.get("message") or (retry or {}).get("reason") or ""
    if not retry and state != "error":
        return None
    klass = (retry or {}).get("class") or "transient"
    code = klass if klass in titles else "transient"
    hint = migration_hint(message) if code == "policy_violation" and component == "adguard" else None
    return {
        "server": server, "component": component, "class": klass, "code": code,
        "title": titles.get(code) or FAILURE_TITLES["transient"],
        "reason": message,
        "restored": "was restored" in message or "last known good configuration was restored" in message,
        "held": bool(retry and retry.get("blocked")),
        "waiting_for": (retry or {}).get("waiting_for"),
        "scope": (retry or {}).get("scope"),
        "attempts": (retry or {}).get("attempts", 0),
        "manual_retries": (retry or {}).get("manual_retries", 0),
        "since": (retry or {}).get("since"),
        "last_attempt": (retry or {}).get("last_attempt"),
        "next_auto_retry": (retry or {}).get("next_auto_retry"),
        "instructions": hint or FAILURE_INSTRUCTIONS.get(code, ""),
    }


def director_failures(obs: "Observed", proto: str) -> list[dict]:
    """Directors whose DESIRED spec the manager refused to build, for a protocol they do not serve yet.

    A protocol a director already serves is not reported as failed: its healthy deployment stays
    distinguishable from the new operation that is blocked.
    """
    out = []
    for d in obs.directors:
        err = d.get("desired_error")
        if not err or proto in d.get("serving", []):
            continue
        out.append({
            "server": d["name"], "component": "director_spec", "class": "desired_invalid", "code": "desired_invalid",
            "title": DIRECTOR_SPEC_TITLE, "reason": err, "restored": False, "held": True, "retryable": False,
            "waiting_for": None, "scope": "director_spec", "attempts": 0, "manual_retries": 0, "since": None,
            "last_attempt": None, "next_auto_retry": None, "instructions": DIRECTOR_SPEC_INSTRUCTIONS,
        })
    return out


def backend_failures(obs: "Observed", proto: str) -> list[dict]:
    """What is failing on the backends, relevant to this protocol, with the server named."""
    out = []
    for b in obs.backends:
        ag = b.get("adguard") or {}
        f = _failure(b["name"], "adguard", ag, FAILURE_TITLES)
        if f:
            out.append(f)
        if proto == "doh":
            gw = (b.get("encrypted") or {}).get("dohgateway") or {}
            f = _failure(b["name"], "doh_gateway", gw, GATEWAY_TITLES)
            if f:
                out.append(f)
    return out


def progress(stage_list: list[Stage]) -> dict:
    """Stage completion, nothing more: no estimate of time, no smoothing."""
    names = [s.name for s in stage_list]
    done = [s.name for s in stage_list if s.state == "done"]
    current = next((s for s in stage_list if s.state != "done"), None)
    total = len(stage_list)
    return {"done": len(done), "total": total, "percent": round(100 * len(done) / total) if total else 0,
            "completed": done, "current": current.name if current else None,
            "current_state": current.state if current else "done", "stages": names}


def teardown_status(config: EncryptedZoneConfig, grants: dict[str, EncryptedActivation], obs: Observed) -> dict:
    """Where the withdrawal of an encrypted service stands (R6.2).

    A service is withdrawn by an explicit act: the operator disabling the desired setting, revoking
    the authorization, letting it expire, or a scope that no longer covers the zone. Directors come
    first; backend listeners and certificate dependencies stay until every director that served it has
    CONFIRMED the removal. A director that cannot be reached cannot confirm, so the teardown is
    "blocked" on it (and the backends keep their roles), never silently "complete".

    state: none (nothing to withdraw) | in_progress | blocked | complete
    """
    proto = config.protocol
    why = None
    if not config.enabled:
        why = "the desired setting was turned off"
    else:
        refusal = grant_refusal(config, grants)
        if refusal:
            why = refusal
    if why is None:
        return {"state": "none", "reason": None, "waiting_on": [], "unreachable": []}
    serving = [d for d in obs.directors if proto in d.get("serving", [])]
    unreachable = [d["name"] for d in obs.directors if not d.get("online")]
    waiting = [d["name"] for d in serving]
    if serving:
        stuck = [d["name"] for d in serving if not d.get("online")]
        return {"state": "blocked" if stuck else "in_progress", "reason": why, "waiting_on": waiting, "unreachable": stuck,
                "detail": ("blocked: " + ", ".join(stuck) + " cannot be reached, so it cannot confirm the removal; the backends keep their listeners until it does"
                           if stuck else "directors are withdrawing the service first; the backends follow once every director confirms")}
    if unreachable:
        return {"state": "blocked", "reason": why, "waiting_on": [], "unreachable": unreachable,
                "detail": "no reachable director serves it, but " + ", ".join(unreachable) + " cannot confirm: removal is not confirmed everywhere"}
    return {"state": "complete", "reason": why, "waiting_on": [], "unreachable": [], "detail": "every director confirmed the service is withdrawn"}


def authorization_state(row: EncryptedActivation | None, now: datetime | None = None) -> str:
    """none (never authorized) | active | revoked | expired. A revoked grant stays revoked after its expiry."""
    now = now or _now()
    if row is None or row.expires_at is None:
        return "none"
    if not row.enabled:
        return "revoked"
    exp = _naive(row.expires_at)
    return "active" if exp is not None and exp > now else "expired"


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
                "teardown": "directors first" if serving else None,
                "withdrawal": teardown_status(config, grants, obs),
                "failures": [], "progress": progress([stages[n] for n in STAGES])}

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

    failures = backend_failures(obs, proto) + director_failures(obs, proto)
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
                    msg = ag.get("message") or ""
                    bad.append(f"{b['name']}: AdGuard role is {ag.get('state') or 'unknown'}" + (f": {msg}" if msg else ""))
                    hint = migration_hint(msg)
                    if hint:
                        bad.append(f"{b['name']}: what to do: {hint}")
                elif proto in ("dot", "doq") and not ag.get("tls_listeners"):
                    bad.append(f"{b['name']}: the encrypted listeners are not applied")
                elif proto == "doh" and not ag.get("doh_backend"):
                    bad.append(f"{b['name']}: AdGuard is not prepared for the DoH gateway")
                for f in failures:
                    if f["server"] == b["name"] and f["component"] == "adguard" and f["held"]:
                        bad.append(f"{b['name']}: {f['title']}" + ("; the previous configuration was restored" if f["restored"] else ""))
                        if f["instructions"] and not migration_hint(f["reason"]):
                            bad.append(f"{b['name']}: what to do: {f['instructions']}")
            else:
                if not b.get("online"):
                    bad.append(f"{b['name']}: not reachable")
                if proto == "doh":
                    gw = (b.get("encrypted") or {}).get("dohgateway") or {}
                    if not gw.get("ready"):
                        bad.append(f"{b['name']}: the DoH gateway is not ready ({gw.get('state') or 'no status'})")
                    elif gw.get("reasons"):
                        bad.append(f"{b['name']}: " + "; ".join(gw["reasons"]))
                    for f in failures:
                        if f["server"] == b["name"] and f["component"] == "doh_gateway":
                            bad.append(f"{b['name']}: {f['title']}" + ("; the last known good configuration was restored" if f["restored"] else ""))
        st.state, st.detail = ("pending", bad) if bad else ("done", [])

    # 5 directors: fresh capabilities everywhere, listener conflicts, VRRP gate
    avail = zone_availability(obs, now)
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
        spec_bad = [f"{f['server']}: {DIRECTOR_SPEC_TITLE}: {f['reason']}" for f in failures if f["component"] == "director_spec"]
        if spec_bad:
            # The manager could not build the director spec for this service: the stage failed, with the exact reason.
            st.state, st.detail = "failed", spec_bad + bad
        elif bad:
            st.state, st.detail = "pending", bad
        elif len(serving) == len(obs.directors) and all(d.get("gate_ok") is True for d in obs.directors):
            # Eligible is not enough: someone must actually hold each required VIP (R6.2).
            if avail["state"] in ("available", "degraded"):
                st.state = "done"
            else:
                st.state = "pending"
                st.detail = avail["notes"] or ["no director is a confirmed eligible owner of the zone's VIPs"]
        else:
            st.state = "pending"
            st.detail = ["waiting for every director to apply the service and pass the standalone eligibility check"]
            for v in avail["directors"]:
                if v["eligibility"] != "eligible":
                    st.detail.append(f"{v['name']}: eligibility is {v['eligibility']}"
                                     + (f" ({v['eligibility_reason']})" if v.get("eligibility_reason") else "")
                                     + f"; VRRP state {v['vrrp_state']}")
            st.detail += avail["notes"]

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
    elif serving and avail["state"] == "outage":
        state = "outage"        # confirmed: no eligible director owns a required VIP
    elif serving and any(s.state == "pending" for s in stage_list[:4]):
        state = "degraded"      # was serving, a prerequisite regressed
    elif serving:
        state = "degraded"
    else:
        state = "provisioning"
    return {
        "protocol": proto, "desired": True, "applied": bool(serving), "verified": done, "state": state,
        "stages": [vars(s) for s in stage_list], "blockers": blockers, "certificates": certs,
        "directors_serving": serving, "availability": avail,
        "withdrawal": teardown_status(config, grants, obs),
        "failures": failures, "progress": progress(stage_list),
    }


def directors_may_serve(result: dict) -> bool:
    """The only gate that lets an encrypted service spec reach a director."""
    st = {s["name"]: s["state"] for s in result["stages"]}
    return bool(result["desired"]) and all(st[n] == "done" for n in STAGES[:4])


def plain_dns_risk(directors: list[dict], availability: dict | None = None) -> dict:
    """Whether a failing encrypted-service eligibility gate can cost the zone its plain DNS.

    The gate is fail-closed on purpose: a director that cannot serve every configured service
    drops its VIPs, so its plain DNS goes with it. The zone loses plain DNS only when every
    director is ineligible; one remaining eligible director keeps it.
    """
    eligible = [d["name"] for d in directors if d.get("online") and d.get("gate_ok") is not False]
    ineligible = [d["name"] for d in directors if d["name"] not in eligible]
    # R6.2: with runtime evidence, a zone whose VIPs nobody owns is a plain-DNS outage whatever the
    # gates say; the warning stays until a fresh, eligible owner is confirmed again.
    outage = bool(availability) and availability.get("state") == "outage"
    unknown = bool(availability) and availability.get("state") == "unknown"
    at_risk = (bool(directors) and not eligible) or outage
    if outage:
        note = "no director is a confirmed eligible owner of the zone's VIPs: plain DNS is down until one is"
    elif unknown:
        note = "the VIP owner cannot be confirmed from fresh observations; plain DNS may be unavailable"
    elif directors and not eligible:
        note = "every director is ineligible: the zone's VIPs, and with them plain DNS, are down until a gate passes"
    else:
        note = "some directors are ineligible; plain DNS is served by the others" if ineligible else ""
    return {"directors": len(directors), "eligible": eligible, "ineligible": ineligible,
            "plain_dns_at_risk": at_risk, "plain_dns_outage": outage, "plain_dns_unknown": unknown, "note": note}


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
        kernel_ok = (verification == "verified") if verification else None
        # R6.2: eligibility is the STANDALONE gate result the agent reports from a separate process, and it
        # counts only while the observation is fresh. The agent's in-process verification (kernel_ok) is a
        # different, weaker fact and no longer stands in for it: an agent that reports no runtime evidence
        # (an older build) is unknown, not eligible.
        runtime = ks.get("runtime") if isinstance(ks.get("runtime"), dict) else None
        view = director_view({"name": lb.name, "online": bool(ag and ag.status == SyncStatus.online), "runtime": runtime}, _now())
        gate = {"eligible": True, "ineligible": False}.get(view["eligibility"])
        desired_error = (lb.last_error or "")[len(DESIRED_INVALID):] if (lb.last_error or "").startswith(DESIRED_INVALID) else None
        directors.append({"name": lb.name, "online": bool(ag and ag.status == SyncStatus.online), "info": ag.info if ag else None,
                          "serving": serving, "gate_ok": gate, "kernel_ok": kernel_ok, "runtime": runtime,
                          "desired_error": desired_error})
    backends = []
    for s in session.exec(select(Server).where(Server.zone_id == zone.id, Server.enabled == True)).all():  # noqa: E712
        if s.agent_id is None:
            continue
        ag = session.get(Agent, s.agent_id)
        backends.append({"name": s.name, "online": bool(ag and ag.status == SyncStatus.online), "info": ag.info if ag else None,
                         "adguard": s.agent_state or {}, "encrypted": (ag.encrypted_state if ag else None) or {}})
    families = tuple(f for f, vip in (("ipv4", zone.vip), ("ipv6", zone.vip6)) if vip)
    return Observed(directors=directors, backends=backends, families=families)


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


def host_keeps(session: Session, server: Server, proto: str) -> bool:
    """Whether this host itself reports the listener kind ``proto`` needs, a certificate (even one that expired: then a new one has to
    reach the listener all the more), and the operator's grant."""
    agent = session.get(Agent, server.agent_id) if server.agent_id else None
    if agent is None or not (server.agent_state or {}).get("doh_backend" if proto == "doh" else "tls_listeners"):
        return False
    return _granted(agent.info, proto) and _cert_days(agent.encrypted_state, "", _now())[0] is not None


def backend_roles(session: Session, zone: Zone, server: Server) -> dict[str, dict]:
    """Role specs a backend should hold for this zone's encrypted DNS, in provisioning order.

    Empty (so nothing changes on the host) until the operator authorized a protocol AND the
    activation grant is present on every host of the zone, and, for the listener roles,
    until the certificate stage is done. Teardown keeps a role in place while any director
    still serves the protocol.

    R6.4.5: the gate of the whole zone decides when a listener is ADDED. A listener this host already has stays in its
    settings while the operator wants and authorizes it (``host_keeps``): another host that is offline must not take it
    away here. The agent looks at those settings to know what a new certificate has to reach, so losing them would leave
    AdGuard Home serving the old certificate after a renewal, without anybody noticing.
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
        hold = c.enabled and covered and host_keeps(session, server, proto)
        if c.enabled and covered and st["activation"] == "done" or keep or hold:
            roles["certificates"] = {"enabled": True, "tls_name": c.service_hostname,
                                     "warn_days": c.cert_warn_days, "critical_days": c.cert_critical_days}
        if (c.enabled and st["certificates"] == "done") or keep or hold:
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
