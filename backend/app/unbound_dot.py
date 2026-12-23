"""R6.3 C6: the local DNS-over-TLS listener of a managed Unbound, and the proof AdGuard Home needs before it may use it.

What this module holds
  * the operator's wish (``UnboundConfig.dot``): enabled (OFF by default), the name AdGuard Home dials, the minimum remaining validity;
  * the push of that wish to the agent, together with the manager's own authorization (an agent only runs DoT under a live ``dot`` grant,
    and the grant never enables DoH or DoQ);
  * the FRESH evidence the AdGuard upstream flow requires: the agent measures the listener, the certificate (strict chain, name, validity),
    plain DNS and the effective Unbound configuration NOW, and proves that the DoT name leads only to loopback from AdGuard Home's own
    environment (its hosts file and its bootstrap servers).

R6.4.4
  * every host has a name of its own directly below ``mgmt_pki.DOT_NAMESPACE``, checked and kept unique here, and a certificate of its own:
    the key is made on the host, this manager signs it with the private DoT CA. The public (wildcard) certificate has no part in this;
  * AdGuard Home, and only AdGuard Home, is made to trust that CA. That needs one restart of AdGuard Home, so it is a separate step the
    operator previews and approves, for one host at a time, never something a pass does.

What it never does: edit AdGuard Home's settings, switch an upstream, touch the system trust store or the hosts file, or turn DoT off
while AdGuard Home still uses it. Withdrawal is two explicit steps: the operator withdraws the upstream (the C5 restore, previewed and
approved), and only then DoT can be switched off.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm.attributes import flag_modified
from sqlmodel import Session, select

from . import audit, encrypted, mgmt_pki, unbound
from .agent_client import AgentClient, AgentError
from .capabilities import agent_capabilities
from .models import Agent, InstallMethod, Server, UnboundConfig, utcnow
from .pki import PkiError

logger = logging.getLogger("adguard_admin.unbound_dot")

CAP_DOT = "resolver.unbound.dot.v2"   # v1 agents copied the public certificate for Unbound: never offered again
DOT_PORT = 8535
MIN_REMAINING_H = 1            # the floor, never lowered (the agent enforces it too)
DEFAULT_REMAINING_H = 24
FRESH_SECONDS = 120            # a live check older than this is not evidence
MAX_SKEW = 300                 # the agent's clock and ours may differ by this much
STATUS_STALE_SECONDS = 600     # a remembered status older than this is shown as stale
PROOF_TIMEOUT = 70.0
TRUST_TIMEOUT = 300.0          # one restart of AdGuard Home and, if it fails, the way back


class Invalid(ValueError):
    """A refusal with a reason that is safe to show."""


class Conflict(Invalid):
    """The request is valid but the current state forbids it (shown as 409)."""


# --------------------------------------------------------------------------- #
# desired state
# --------------------------------------------------------------------------- #
def _doc(cfg: UnboundConfig | None) -> dict:
    return json.loads(json.dumps((cfg.dot or {}) if cfg else {}))


def desired(cfg: UnboundConfig | None) -> dict:
    d = _doc(cfg)
    return {"enabled": bool(d.get("enabled")), "tls_name": d.get("tls_name"), "min_remaining_hours": int(d.get("min_remaining_hours") or DEFAULT_REMAINING_H)}


def _save(session: Session, cfg: UnboundConfig, doc: dict) -> None:
    cfg.dot = doc
    flag_modified(cfg, "dot")
    cfg.updated_at = utcnow()
    session.add(cfg)
    session.commit()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse(ts: Any) -> datetime | None:
    if not isinstance(ts, str) or not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _age(ts: Any) -> float | None:
    dt = _parse(ts)
    return None if dt is None else (_now() - dt).total_seconds()


def upstream_uses_dot(cfg: UnboundConfig | None) -> bool:
    """True while AdGuard Home's integration is, or is being made, a DoT one (an open operation counts: its outcome is not known yet)."""
    up = (cfg.upstream or {}) if cfg else {}
    if (up.get("mode") or "off") != "off" and up.get("transport") == "dot":
        return True
    op = up.get("operation") or {}
    return op.get("state") in ("started", "writing", "ambiguous") and op.get("transport") == "dot" and op.get("action") != "restore"


def refusal(session: Session, server: Server, cfg: UnboundConfig | None) -> str | None:
    if server.agent_id is None:
        return "This server has no agent, so there is no Unbound to run DoT on."
    agent = session.get(Agent, server.agent_id)
    if agent is None or CAP_DOT not in agent_capabilities(agent.info or {}):
        return f"The agent on this host does not list {CAP_DOT}; update the agent first."
    if cfg is None or not cfg.managed:
        return "DoT is only offered for an Unbound that AdGuard Admin installed and manages."
    if cfg.state in ("not_installed", "unknown"):
        return "There is no Unbound known on this server yet."
    if server.install_method != InstallMethod.bare_metal:
        return "Local DNS-over-TLS supports a native AdGuard Home only for now; this one runs in a container."
    return None


def suggested_name(server: Server) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (server.name or "").lower()).strip("-")[:40].strip("-") or "host"
    return f"{slug}-{server.id}.{mgmt_pki.DOT_NAMESPACE}"


def _authorize_name(session: Session, server: Server, name: str) -> None:
    """A name is one host's alone, directly below the DoT CA's namespace."""
    if not mgmt_pki.valid_dot_name(name):
        raise Invalid(f"The name must be one label directly below {mgmt_pki.DOT_NAMESPACE}, for example {suggested_name(server)}.")
    for other in session.exec(select(UnboundConfig).where(UnboundConfig.server_id != server.id)).all():
        if (other.dot or {}).get("tls_name") == name:
            raise Conflict("Another host already has this name. Every host needs a name of its own.")


def set_desired(session: Session, server: Server, *, enabled: bool, tls_name: str | None, min_remaining_hours: int | None, actor: str) -> dict:
    cfg = unbound.get_config(session, server.id)
    cur = desired(cfg)
    if not enabled:
        if cur["enabled"] and upstream_uses_dot(cfg):
            raise Conflict("AdGuard Home still uses this DoT listener as an upstream. Withdraw that upstream first (Withdraw in the upstream panel, "
                           "previewed and approved by you); AdGuard Admin never switches AdGuard Home's upstreams by itself. Nothing was changed.")
        if cfg is None or not cfg.dot:
            return {"changed": False}
        doc = _doc(cfg)
        doc.update(enabled=False, updated_at=utcnow().isoformat(), updated_by=actor)
        _save(session, cfg, doc)
        return {"changed": cur["enabled"]}
    why = refusal(session, server, cfg)
    if why:
        raise Invalid(why)
    try:
        name = encrypted.validate_hostname((cur["tls_name"] or suggested_name(server)) if tls_name is None else tls_name)
    except ValueError as exc:
        raise Invalid(str(exc)) from exc
    _authorize_name(session, server, name)
    hours = DEFAULT_REMAINING_H if min_remaining_hours is None else min_remaining_hours
    if isinstance(hours, bool) or not isinstance(hours, int) or not MIN_REMAINING_H <= hours <= 24 * 30:
        raise Invalid(f"The minimum remaining validity is {MIN_REMAINING_H} to {24 * 30} hours; it can never be lower.")
    if "dot" not in encrypted.active_grants(session):
        raise Invalid("DNS-over-TLS is not authorized by the operator (or the authorization expired). It stays off until a DoT authorization exists; "
                      "it never enables DoH or DoQ.")
    if cur["enabled"] and cur["tls_name"] != name and upstream_uses_dot(cfg):
        raise Conflict("AdGuard Home uses the current DoT name as an upstream. Withdraw that upstream first; the name cannot change underneath it.")
    doc = _doc(cfg)
    doc.update(enabled=True, tls_name=name, min_remaining_hours=hours, updated_at=utcnow().isoformat(), updated_by=actor)
    _save(session, cfg, doc)
    return {"changed": True}


# --------------------------------------------------------------------------- #
# pushing the wish to the agent
# --------------------------------------------------------------------------- #
def agent_spec(session: Session, cfg: UnboundConfig) -> dict:
    d = desired(cfg)
    live = d["enabled"] and cfg.managed and "dot" in encrypted.active_grants(session)
    spec: dict[str, Any] = {"enabled": bool(live), "tls_name": d["tls_name"] or "disabled.invalid"}
    if live:
        spec["min_remaining_hours"] = d["min_remaining_hours"]
    return spec


async def push_agent(session: Session, agent_id: int) -> None:
    """After a reconcile pass: send the wish when the agent's copy differs, and remember the status the agent gives. Never blocks a pass."""
    from .pki import spec_hash
    agent = session.get(Agent, agent_id)
    if agent is None or CAP_DOT not in agent_capabilities(agent.info or {}):
        return
    for server in session.exec(select(Server).where(Server.agent_id == agent_id)).all():
        cfg = unbound.get_config(session, server.id)
        if cfg is None or not cfg.dot:
            continue                       # never asked: nothing was ever sent and DoT stays off
        spec = agent_spec(session, cfg)
        held = ((agent.info or {}).get("desired_hashes") or {}).get("unbound_dot")
        url = agent.url
        session.commit()
        status: dict[str, Any] | None = None
        err = ""
        try:
            async with AgentClient(url, timeout=30.0) as client:
                if spec["enabled"]:
                    await _provide_identity(session, client, server.name, spec["tls_name"])
                if held != spec_hash(spec):
                    await client.put_role("unbound_dot", spec)
                status = await client.get_role("unbound_dot")
        except (AgentError, PkiError) as exc:
            err = str(exc)[:200]
        cfg = unbound.get_config(session, server.id)
        if cfg is None:
            continue
        doc = _doc(cfg)
        if isinstance(status, dict):
            doc["status"] = _clean_status(status)
            doc["status_at"] = utcnow().isoformat()
            doc.pop("push_error", None)
            _settle_trust(doc)
        elif err:
            doc["push_error"] = err
        _save(session, cfg, doc)


def identity_due(held: dict | None, name: str, ca_fingerprint: str) -> str | None:
    """Why the host needs a new DoT certificate, or None."""
    held = held or {}
    if held.get("state") not in ("valid", "expired"):
        return "the host has no DoT certificate"
    if held["state"] == "expired":
        return "the certificate has expired"
    if held.get("name") != name:
        return "the authorized name changed"
    if held.get("ca_fingerprint") != ca_fingerprint:
        return "it was issued by a different CA"
    if int(held.get("days_left") or 0) <= mgmt_pki.DOT_RENEW_AT_DAYS_LEFT:
        return f"{int(held.get('days_left') or 0)} days left"
    return None


async def _provide_identity(session: Session, client: AgentClient, who: str, name: str) -> None:
    """Issue or renew the host's own DoT certificate when it is due. The key is made on the host and never sent."""
    held = _clean_status(await client.get_role("unbound_dot"))["identity"]
    material = mgmt_pki.ca_material(session, "dot")
    why = identity_due(held, name, mgmt_pki.fingerprint(material.cert_pem))
    if why is None:
        return
    try:
        csr = await client.unbound_dot_csr(name)
        issued = await asyncio.to_thread(mgmt_pki.sign_dot, material, csr, name)
        await client.unbound_dot_install(issued.cert_pem, issued.ca_pem)
    except (AgentError, PkiError) as exc:
        audit.record("system", "unbound.dot.cert.fail", who, f"name={name} reason={why} error={str(exc)[:200]}")
        raise
    audit.record("system", "unbound.dot.cert.issue", who, f"name={name} serial={issued.serial} not_after={issued.not_after.date()} reason={why}")


def _clean_status(raw: dict) -> dict:
    """Only the fields the manager shows; nothing else the agent says is kept."""
    cert = raw.get("certificate") if isinstance(raw.get("certificate"), dict) else None
    grant = raw.get("grant") if isinstance(raw.get("grant"), dict) else None
    out: dict[str, Any] = {
        "state": str(raw.get("state") or "")[:20], "enabled": bool(raw.get("enabled")), "authorized": bool(raw.get("authorized")),
        "doh_authorized": bool(raw.get("doh_authorized")), "doq_authorized": bool(raw.get("doq_authorized")),
        "tls_name": str(raw.get("tls_name") or "")[:253] or None, "port": int(raw.get("port") or DOT_PORT),
        "listening": bool(raw.get("listening")), "plain_dns_ok": bool(raw.get("plain_dns_ok")), "plain_port": int(raw.get("plain_port") or 0) or None,
        "effective_config_ok": bool(raw.get("effective_config_ok")), "listener_closed": bool(raw.get("listener_closed")),
        "rolled_back": bool(raw.get("rolled_back")), "message": str(raw.get("message") or "")[:300] or None,
        "checked_at": raw.get("checked_at") if isinstance(raw.get("checked_at"), str) else None,
        "live": bool(raw.get("live")), "problems": [str(p)[:300] for p in (raw.get("problems") or [])[:8]],
        "certificate": None, "grant": None, "identity": _clean_identity(raw.get("identity")), "trust": _clean_trust(raw.get("trust")),
    }
    if cert:
        out["certificate"] = {"fingerprint": str(cert.get("fingerprint") or "")[:128], "not_after": cert.get("not_after"), "days_left": cert.get("days_left")}
    if grant:
        out["grant"] = {"scope": str(grant.get("scope") or ""), "id": str(grant.get("id") or "")[:64], "expires": grant.get("expires")}
    return out


def _clean_identity(raw: Any) -> dict | None:
    if not isinstance(raw, dict):
        return None
    return {"state": str(raw.get("state") or "")[:20], "name": str(raw.get("name") or "")[:253] or None, "fingerprint": str(raw.get("fingerprint") or "")[:64] or None,
            "ca_fingerprint": str(raw.get("ca_fingerprint") or "")[:64] or None, "not_after": raw.get("not_after") if isinstance(raw.get("not_after"), str) else None,
            "days_left": raw.get("days_left") if isinstance(raw.get("days_left"), int) else None}


def _clean_trust(raw: Any) -> dict | None:
    if not isinstance(raw, dict):
        return None
    last = raw.get("last") if isinstance(raw.get("last"), dict) else None
    return {"supported": bool(raw.get("supported")), "reasons": [str(x)[:300] for x in (raw.get("reasons") or [])[:6]], "installed": bool(raw.get("installed")),
            "active": bool(raw.get("active")), "ca_fingerprint": str(raw.get("ca_fingerprint") or "")[:64] or None, "plain_dns_ok": bool(raw.get("plain_dns_ok")),
            "busy": bool(raw.get("busy")),
            "last": {k: str(last.get(k) or "")[:400] for k in ("action", "outcome", "reason", "at")} if last else None}


# --------------------------------------------------------------------------- #
# AdGuard Home's trust in the private DoT CA (R6.4.4): previewed, approved, one host at a time
# --------------------------------------------------------------------------- #
OPEN_TRUST = ("running", "unknown", "unproven")
_trust_lock = asyncio.Lock()


def _settle_trust(doc: dict) -> None:
    """Close an operation whose answer was lost, from what the host itself says about its last change."""
    op, trust = doc.get("trust_op"), (doc.get("status") or {}).get("trust")
    if not op or op.get("state") not in OPEN_TRUST or not trust or trust["busy"]:
        return
    if op["state"] == "unproven":
        if trust["plain_dns_ok"]:
            op["state"] = "rolled_back"
        return
    last, began = trust["last"], _parse(op.get("at"))
    at = _parse(last["at"]) if last else None
    if last and at and began and last["action"] == op["action"] and (at - began).total_seconds() > -MAX_SKEW:
        op.update(state=last["outcome"], reason=last["reason"])
    else:
        op.update(state="not_done", reason="the host never began this change")


def trust_blocker(session: Session, server: Server) -> str | None:
    """Another change that is not finished: only one AdGuard Home of the fleet is ever restarted at a time."""
    names = {s.id: s.name for s in session.exec(select(Server)).all()}
    for cfg in session.exec(select(UnboundConfig)).all():
        op = (cfg.dot or {}).get("trust_op") or {}
        if op.get("state") in OPEN_TRUST and (cfg.server_id != server.id or op["state"] != "unproven"):
            return (f"The AdGuard Home restart on {names.get(cfg.server_id, cfg.server_id)} is not finished or its result is not proved "
                    f"({op['state']}). Hosts are changed one at a time.")
    return None


def _trust_agent(session: Session, server: Server) -> str:
    why = refusal(session, server, unbound.get_config(session, server.id))
    if why:
        raise Invalid(why)
    return session.get(Agent, server.agent_id).url


async def trust_preview(session: Session, server: Server, action: str) -> dict:
    """Exactly what the host would change, and what forbids it. Changes nothing."""
    if action not in ("install", "remove"):
        raise Invalid("The action is install or remove.")
    url = _trust_agent(session, server)
    blocked = trust_blocker(session, server)
    if action == "remove" and upstream_uses_dot(unbound.get_config(session, server.id)):
        blocked = "AdGuard Home still uses this DoT listener as an upstream. Withdraw that upstream first."
    session.commit()
    try:
        async with AgentClient(url, timeout=PROOF_TIMEOUT) as client:
            raw = await client.unbound_dot_trust_preview(action)
    except AgentError as exc:
        raise Invalid(f"The host could not prepare this change ({exc}). Nothing was changed.") from exc
    out = {k: str(raw.get(k) or "")[:2000] for k in ("action", "ca_fingerprint", "namespace", "file", "before", "after", "hash")}
    out["refusals"] = [str(x)[:300] for x in (raw.get("refusals") or [])[:8]] + ([blocked] if blocked else [])
    if action == "install" and out["ca_fingerprint"] and out["ca_fingerprint"] != mgmt_pki.public_ca_fingerprint(session, "dot"):
        out["refusals"].append("The host's DoT certificate is not from this manager's DoT CA.")
    out["restart"] = "AdGuard Home on this host restarts once. DNS on this host is interrupted for a few seconds."
    return out


async def trust_apply(session: Session, server: Server, action: str, approved_hash: str, approve_restart: bool, actor: str) -> dict:
    if approve_restart is not True:
        raise Invalid("Restarting AdGuard Home needs your explicit approval. Nothing was changed.")
    if _trust_lock.locked():
        raise Conflict("Another host is being changed right now. Hosts are changed one at a time.")
    async with _trust_lock:
        preview = await trust_preview(session, server, action)
        if preview["refusals"]:
            raise Conflict(" ".join(preview["refusals"]))
        if not approved_hash or preview["hash"] != approved_hash:
            raise Conflict("The host changed since the preview. Preview again. Nothing was changed.")
        if action == "install" and "dot" not in encrypted.active_grants(session):
            raise Invalid("DNS-over-TLS is not authorized by the operator. Nothing was changed.")
        url = _trust_agent(session, server)

        def note(**op) -> None:
            cfg = unbound.get_config(session, server.id)
            doc = _doc(cfg)
            doc["trust_op"] = {**(doc.get("trust_op") or {}), **op}
            _save(session, cfg, doc)

        note(state="running", action=action, by=actor, at=utcnow().isoformat(), reason="")
        try:
            async with AgentClient(url, timeout=TRUST_TIMEOUT) as client:
                last = await client.unbound_dot_trust_apply(action, approved_hash)
        except AgentError as exc:
            if exc.status_code in (400, 404, 409):          # the host refused before it changed anything
                note(state="not_done", reason=str(exc)[:300])
                raise Conflict(f"The host refused: {exc}. Nothing was changed.") from exc
            note(state="unknown", reason=str(exc)[:300])
            raise Conflict(f"The host's answer was lost ({exc}). The next report from the host settles it; no other host is changed until then.") from exc
        outcome = last.get("outcome") if isinstance(last, dict) else None
        if outcome not in ("done", "rolled_back", "unproven"):
            outcome = "unknown"
        reason = str((last or {}).get("reason") or "")[:300] if isinstance(last, dict) else ""
        note(state=outcome, reason=reason)
        return {"action": action, "outcome": outcome, "reason": reason}


# --------------------------------------------------------------------------- #
# fresh evidence
# --------------------------------------------------------------------------- #
async def fetch_check(session: Session, server: Server) -> dict:
    agent = session.get(Agent, server.agent_id) if server.agent_id else None
    if agent is None or CAP_DOT not in agent_capabilities(agent.info or {}):
        raise Invalid(f"The agent on this host does not list {CAP_DOT}. Nothing was changed.")
    url = agent.url
    session.commit()
    try:
        async with AgentClient(url, timeout=PROOF_TIMEOUT) as client:
            raw = await client.unbound_dot_check()
    except AgentError as exc:
        raise Invalid(f"The host could not measure the DoT listener right now ({exc}). Nothing was changed.") from exc
    if not isinstance(raw, dict):
        raise Invalid("The host's DoT check was not understood. Nothing was changed.")
    return _clean_status(raw)


async def fetch_resolution(session: Session, server: Server, name: str, bootstrap: list[str]) -> dict:
    agent = session.get(Agent, server.agent_id) if server.agent_id else None
    if agent is None or CAP_DOT not in agent_capabilities(agent.info or {}):
        raise Invalid(f"The agent on this host does not list {CAP_DOT}. Nothing was changed.")
    url = agent.url
    session.commit()
    try:
        async with AgentClient(url, timeout=PROOF_TIMEOUT) as client:
            raw = await client.unbound_dot_resolution(name, bootstrap)
    except AgentError as exc:
        raise Invalid(f"The host could not prove where {name} leads ({exc}). Nothing was changed.") from exc
    if not isinstance(raw, dict):
        raise Invalid("The host's resolution proof was not understood. Nothing was changed.")
    return raw


def _loopback(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr).is_loopback
    except ValueError:
        return False


def evaluate(session: Session, cfg: UnboundConfig | None, check: dict, resolution: dict | None, bootstrap: list[str]) -> dict:
    """Judge the fresh evidence. Every reason is a sentence. ``ready`` only when nothing is in doubt."""
    reasons: list[str] = []
    d = desired(cfg)
    grants = encrypted.active_grants(session)
    if not d["enabled"] or not d["tls_name"]:
        reasons.append("DoT is not enabled on this Unbound (it is off by default).")
    if "dot" not in grants:
        reasons.append("The manager holds no live DoT authorization.")
    if not check.get("authorized"):
        reasons.append("The host reports no live DoT authorization.")
    if not check.get("live"):
        reasons.append("The host's report is not a live measurement.")
    age = _age(check.get("checked_at"))
    if age is None or age > FRESH_SECONDS or age < -MAX_SKEW:
        reasons.append("The host's DoT measurement is not fresh (older than two minutes, or its clock is more than five minutes from this manager's).")
    for p in check.get("problems") or []:
        reasons.append(p)
    if not check.get("listening"):
        reasons.append("The DoT listener did not complete a verified handshake.")
    if not check.get("plain_dns_ok"):
        reasons.append("Plain DNS on the host does not resolve right now.")
    if not check.get("effective_config_ok"):
        reasons.append("The effective Unbound configuration was not validated.")
    if d["tls_name"] and check.get("tls_name") != d["tls_name"]:
        reasons.append("The host serves a different DoT name than the one chosen here.")
    cert = check.get("certificate")
    if not cert or not cert.get("fingerprint"):
        reasons.append("The host reports no installed DoT certificate.")
    else:
        na = _parse(cert.get("not_after"))
        if na is None:
            reasons.append("The certificate's expiry is not known.")
        elif (na - _now()).total_seconds() < MIN_REMAINING_H * 3600:
            reasons.append("The certificate has less than one hour of validity left.")
    ca = mgmt_pki.public_ca_fingerprint(session, "dot")
    ident, trust = check.get("identity") or {}, check.get("trust") or {}
    if ident.get("state") != "valid" or ident.get("name") != d["tls_name"] or ident.get("ca_fingerprint") != ca:
        reasons.append("The host does not hold a valid DoT certificate of its own from this manager for this name.")
    if not (trust.get("active") and trust.get("ca_fingerprint") == ca):
        reasons.append("AdGuard Home on this host does not trust the private DoT CA yet (that is a separate step with one restart).")
    res_ok = False
    if resolution is None:
        reasons.append("Where the DoT name leads was not proved.")
    else:
        addrs = [str(a) for a in resolution.get("addresses") or []]
        srcs = resolution.get("sources") or []
        if resolution.get("ok") is not True or not addrs or not srcs or not all(_loopback(a) for a in addrs):
            reasons.append("The DoT name does not lead only to loopback from AdGuard Home's environment: "
                           + (" ".join(str(r) for r in (resolution.get("reasons") or [])[:3]) or "no proof."))
        elif str(resolution.get("name") or "").lower() != (d["tls_name"] or ""):
            reasons.append("The resolution proof is for another name.")
        else:
            res_ok = True
    return {"ready": not reasons, "reasons": reasons, "resolution_ok": res_ok, "fingerprint": (cert or {}).get("fingerprint"),
            "tls_name": d["tls_name"], "not_after": (cert or {}).get("not_after"), "plain_port": check.get("plain_port"),
            "addresses": sorted(str(a) for a in (resolution or {}).get("addresses") or []), "bootstrap": list(bootstrap)}


async def prove(session: Session, server: Server, bootstrap: list[str]) -> dict:
    """Fresh evidence for one upstream preview or apply. Raises Invalid with the reasons when anything is in doubt."""
    cfg = unbound.get_config(session, server.id)
    d = desired(cfg)
    if not d["enabled"] or not d["tls_name"]:
        raise Invalid("DoT is not enabled on this Unbound (it is off by default). Enable it first. Nothing was changed.")
    check = await fetch_check(session, server)
    resolution = await fetch_resolution(session, server, d["tls_name"], bootstrap)
    ev = evaluate(session, cfg, check, resolution, bootstrap)
    if not ev["ready"]:
        raise Invalid("DNS-over-TLS is not proved ready right now: " + " ".join(ev["reasons"][:6]) + " Nothing was changed.")
    ev["entry"] = f"tls://{d['tls_name']}:{DOT_PORT}"
    ev["checked_at"] = check.get("checked_at")
    return ev


# --------------------------------------------------------------------------- #
# what the operator sees
# --------------------------------------------------------------------------- #
def authorization(session: Session) -> dict:
    row = encrypted.active_grants(session).get("dot")
    if row is None:
        return {"active": False, "scope": None, "expires_at": None, "days_left": None, "grant_id": None,
                "text": "Not authorized. DoT stays off until the operator gives a DoT authorization."}
    exp = encrypted._naive(row.expires_at)
    left = (exp - encrypted._now()).total_seconds() / 86400 if exp else None
    return {"active": True, "scope": row.scope, "expires_at": exp.isoformat() + "Z" if exp else None, "days_left": round(left, 2) if left is not None else None,
            "grant_id": row.grant_id, "text": f"Authorized ({row.scope} scope). This authorization covers DoT only."}


async def view(session: Session, server: Server, *, live: bool = False) -> dict:
    cfg = unbound.get_config(session, server.id)
    d = desired(cfg)
    doc = _doc(cfg)
    why = refusal(session, server, cfg)
    status = doc.get("status")
    age = _age(doc.get("status_at"))
    out: dict[str, Any] = {
        "server_id": server.id, "available": why is None, "refusal": why, "desired": d, "authorization": authorization(session),
        "status": status, "status_age_seconds": None if age is None else round(age), "status_stale": age is None or age > STATUS_STALE_SECONDS,
        "push_error": doc.get("push_error"), "integrated": upstream_uses_dot(cfg), "live": None, "live_error": None, "port": DOT_PORT,
        "can_disable": not upstream_uses_dot(cfg), "entry": f"tls://{d['tls_name']}:{DOT_PORT}" if d["tls_name"] else None,
        "min_remaining_floor_hours": MIN_REMAINING_H, "namespace": mgmt_pki.DOT_NAMESPACE, "suggested_name": suggested_name(server),
        "trust_op": doc.get("trust_op"), "trust_blocker": trust_blocker(session, server),
    }
    if live and why is None:
        try:
            out["live"] = await fetch_check(session, server)
        except Invalid as exc:
            out["live_error"] = str(exc)
    return out
