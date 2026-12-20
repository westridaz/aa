"""Adoption of an EXISTING, operator-managed Unbound on an agent-managed DNS server (R6.3 C3).

Two levels, nothing else:
  observe   - nothing is written to the host; the observation the operator saw is recorded and bound to its hash.
  fragment  - the agent owns exactly one file and writes only allow-listed, reload-safe options the operator approved in an exact
              preview. Every operator file stays byte-for-byte what it was. No restart, no certificate, listener or AdGuard Home change.

What this module does: asks the agent for a preview, stores it, binds the operator's approval to its hash, sends the agent an apply
only for that exact preview, and records what the agent reports. What it never does: act on its own (nothing here is called by
convergence except the read-only status check), adopt an installation this manager installed, a load balancer, or a host whose agent
does not list the capability, replace an operator file, or restart anything. The agent decides again against the real host; a changed
host is refused as stale.
"""
from __future__ import annotations

import asyncio
import logging
import re
import secrets
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlmodel import Session, select

from . import unbound
from .agent_client import AgentClient, AgentError
from .capabilities import agent_capabilities
from .models import Agent, Server, UnboundConfig, utcnow
from .unbound_install import is_load_balancer

logger = logging.getLogger("adguard_admin.unbound_adopt")

CAP_ADOPT = "resolver.unbound.adopt.v1"
LEVELS = ("observe", "fragment")
ACTION_TIMEOUT = 120.0  # a preview stages and validates
APPLY_TIMEOUT = 300.0   # an apply watches the instance for a verification window; a slow host can take minutes (found live, QEMU)
OUTCOME_WAIT = 300.0    # after a timeout the agent may still be working: how long the manager asks it what happened
OUTCOME_POLL = 5.0
MAX_OPTIONS = 12
_NAME = re.compile(r"^[a-z][a-z0-9-]{0,39}$")
_VALUE = re.compile(r"^[A-Za-z0-9._+-]{1,40}$")  # no space, quote, comment mark or line break: a value can never become a second line

REFUSAL_TEXT = {
    "agent_required": "An existing Unbound can only be adopted on a server managed by an agent.",
    "load_balancer": "This host is a load balancer. An existing Unbound is never adopted on a dedicated load balancer.",
    "managed": "AdGuard Admin installed and manages Unbound on this server; adoption is for existing installations only.",
    "install_requested": "An installation of Unbound is requested on this server; cancel it before adopting an existing installation.",
    "agent_lacks_capability": f"The agent does not list {CAP_ADOPT}; update the agent first.",
    "not_discovered": "Run a discovery first: adoption starts from an observed, unmanaged Unbound.",
    "not_unmanaged": "The installation is not an existing unmanaged Unbound (see the discovery state).",
}


class Invalid(ValueError):
    pass


class Stale(Invalid):
    """The host changed since the preview: the approval no longer applies."""


# --------------------------------------------------------------------------- #
# What the agent says is checked before it is stored: bounded, typed, unknown fields dropped
# --------------------------------------------------------------------------- #
class _M(BaseModel):
    model_config = ConfigDict(extra="ignore")


class OptionPlan(_M):
    name: str = Field(max_length=60)
    requested: str = Field(default="", max_length=60)
    current: str = Field(default="", max_length=60)
    status: str = Field(max_length=20)
    where: str = Field(default="", max_length=300)
    reason: str = Field(default="", max_length=500)


class Dup(_M):
    option: str = Field(max_length=60)
    kind: str = Field(max_length=20)
    where: list[str] = Field(default_factory=list, max_length=40)


class Untouched(_M):
    path: str = Field(max_length=300)
    sha256: str = Field(max_length=64)


class Preview(_M):
    level: str = Field(max_length=20)
    state: str = Field(default="", max_length=40)
    observed_hash: str = Field(max_length=64)
    operator_hash: str = Field(default="", max_length=64)
    preview_hash: str = Field(max_length=64)
    refusals: list[str] = Field(default_factory=list, max_length=40)
    options: list[OptionPlan] = Field(default_factory=list, max_length=MAX_OPTIONS)
    fragment: str = Field(default="", max_length=8000)
    fragment_path: str = Field(default="", max_length=300)
    fragment_sha256: str = Field(default="", max_length=64)
    duplicates: list[Dup] = Field(default_factory=list, max_length=60)
    untouched: list[Untouched] = Field(default_factory=list, max_length=300)
    included_by: list[str] = Field(default_factory=list, max_length=20)
    needs_restart: bool = False
    will_reload: bool = False
    allowed_options: list[str] = Field(default_factory=list, max_length=60)
    notes: list[str] = Field(default_factory=list, max_length=40)


class Backup(_M):
    id: str = Field(default="", max_length=80)
    path: str = Field(default="", max_length=300)
    sha256: str = Field(default="", max_length=64)
    files: int = 0
    bytes: int = 0
    created: str = Field(default="", max_length=40)


class Record(_M):
    state: str = Field(default="", max_length=30)
    level: str = Field(default="", max_length=20)
    adopted_at: str = Field(default="", max_length=40)
    approved_by: str = Field(default="", max_length=80)
    observed_hash: str = Field(default="", max_length=64)
    operator_hash: str = Field(default="", max_length=64)
    preview_hash: str = Field(default="", max_length=64)
    attempt_id: str = Field(default="", max_length=64)
    fragment_sha256: str = Field(default="", max_length=64)
    options: dict[str, str] = Field(default_factory=dict)
    backup: Backup = Field(default_factory=Backup)
    history: list[dict[str, str]] = Field(default_factory=list, max_length=20)


class Result(_M):
    state: str = Field(max_length=30)
    changed: bool = False
    rolled_back: bool = False
    problems: list[str] = Field(default_factory=list, max_length=40)
    backup: Backup = Field(default_factory=Backup)
    record: Record = Field(default_factory=Record)


class Status(_M):
    state: str = Field(max_length=30)
    level: str = Field(default="", max_length=20)
    reasons: list[str] = Field(default_factory=list, max_length=10)
    record: Record | None = None


def _parse(model: type[BaseModel], raw: Any) -> dict:
    try:
        return model.model_validate(raw).model_dump()
    except ValidationError as exc:
        raise Invalid(f"The agent's answer was rejected: {exc.errors()[0].get('loc')}") from exc


# --------------------------------------------------------------------------- #
def _cfg(session: Session, server_id: int) -> UnboundConfig:
    cfg = session.exec(select(UnboundConfig).where(UnboundConfig.server_id == server_id)).first()
    if cfg is None:
        cfg = UnboundConfig(server_id=server_id)
        session.add(cfg)
        session.flush()
    return cfg


def refusal(session: Session, server: Server) -> str | None:
    """Why this host cannot be adopted right now, as a code, or None."""
    if server.agent_id is None:
        return "agent_required"
    agent = session.get(Agent, server.agent_id)
    if agent is None:
        return "agent_required"
    if is_load_balancer(session, agent):
        return "load_balancer"
    cfg = unbound.get_config(session, server.id)
    if cfg is not None and cfg.managed:
        return "managed"
    inst = (cfg.install or {}) if cfg else {}
    if (inst.get("intent") or {}).get("enabled"):
        return "install_requested"
    if CAP_ADOPT not in agent_capabilities(agent.info or {}):
        return "agent_lacks_capability"
    if cfg is None or cfg.state == "unknown":
        return "not_discovered"
    if cfg.state not in ("discovered_unmanaged", *unbound.ADOPTED_STATES):
        return "not_unmanaged"
    return None


def validate_request(level: str, options: dict | None, override: dict | None) -> tuple[str, dict, dict]:
    if level not in LEVELS:
        raise Invalid("The level must be observe or fragment.")
    options, override = dict(options or {}), dict(override or {})
    if level == "observe" and options:
        raise Invalid("An observe-only adoption writes nothing, so it takes no options.")
    if len(options) > MAX_OPTIONS:
        raise Invalid(f"At most {MAX_OPTIONS} options.")
    for k, v in options.items():
        if not _NAME.match(k) or not isinstance(v, str) or not _VALUE.match(v.strip()):
            raise Invalid(f"Option {k!r} is not valid.")
    for k, v in override.items():
        if k not in options or not isinstance(v, bool):
            raise Invalid("An override must name a requested option.")
    return level, {k: v.strip() for k, v in options.items()}, {k: bool(v) for k, v in override.items()}


def _agent(session: Session, server: Server) -> Agent:
    why = refusal(session, server)
    if why:
        raise Invalid(REFUSAL_TEXT[why])
    return session.get(Agent, server.agent_id)


def _detail(exc: AgentError) -> str:
    text = str(exc)
    return text.split(": ", 1)[1] if ": " in text and "HTTP" in text else text


def _note(adoption: dict, action: str, result: str, actor: str, detail: str = "") -> None:
    h = list(adoption.get("history") or [])
    h.append({"at": utcnow().isoformat(), "action": action, "result": result, "by": actor, "detail": detail[:300]})
    adoption["history"] = h[-30:]


def _save(session: Session, cfg: UnboundConfig, adoption: dict) -> None:
    cfg.adoption = adoption
    cfg.updated_at = utcnow()
    session.add(cfg)
    session.commit()


# --------------------------------------------------------------------------- #
async def preview(session: Session, server: Server, level: str, options: dict | None, override: dict | None, actor: str) -> dict:
    """Ask the agent for the exact change. Writes nothing on the host; replaces any earlier preview and discards its approval."""
    level, options, override = validate_request(level, options, override)
    agent = _agent(session, server)
    cfg = _cfg(session, server.id)
    if cfg.state in unbound.ADOPTED_STATES:
        raise Invalid("This installation is already adopted; release or roll back first.")
    url = agent.url
    session.commit()
    try:
        async with AgentClient(url, timeout=ACTION_TIMEOUT) as client:
            raw = await client.unbound_adopt("preview", {"level": level, "options": options, "override": override})
    except AgentError as exc:
        raise Invalid(f"The agent could not make the preview: {_detail(exc)}")
    pv = _parse(Preview, raw)
    adoption = dict(cfg.adoption or {})
    adoption["preview"] = {"request": {"level": level, "options": options, "override": override}, "response": pv, "at": utcnow().isoformat(),
                           "by": actor}
    adoption.pop("approval", None)
    _note(adoption, "preview", "refused" if pv["refusals"] else "ok", actor, "; ".join(pv["refusals"])[:200])
    _save(session, cfg, adoption)
    return view(session, server)


def _may_have_run(exc: AgentError) -> bool:
    """True when the request may have reached the agent (timeout, dropped connection). A refused or failed connection means it did not."""
    return exc.status_code is None and not isinstance(exc.__cause__, (httpx.ConnectError, httpx.ConnectTimeout))


APPLY_OUTCOMES = {"observed_only", "adopted_fragment", "rolled_back", "drifted"}   # the terminal states of ONE apply attempt


def _apply_outcome_from(rec: dict) -> dict:
    """The result of an apply, rebuilt from the agent's own terminal record. The state is the RECORD's state (what the apply ended in, durable),
    never the status's observed state: a later drift of an adopted host is not the outcome of this attempt."""
    state = rec["state"]
    detail = next((h.get("detail", "") for h in reversed(rec.get("history") or []) if h.get("action") == "adopt"), "")
    problems = [p for p in detail.split("; ") if p] if state in ("rolled_back", "drifted") else []
    if state == "rolled_back":
        problems = ["The agent undid the change after its own verification failed; the host is as it was.", *problems]
    elif state == "drifted":
        problems = ["The agent could not undo the change after its verification failed: the fragment may still be in effect and the host needs the operator.", *problems]
    return {"state": state, "changed": state in ("observed_only", "adopted_fragment"), "rolled_back": state == "rolled_back", "problems": problems[:40],
            "backup": rec["backup"], "record": rec}


async def _outcome(url: str, expect: set[str], preview_hash: str | None = None, attempt_id: str | None = None) -> dict | None:
    """The agent did not answer in time (or the connection dropped). It may still be working or may have finished, so the manager does not
    guess: it asks the agent's status until the agent says what the outcome was, and returns it in the shape of a result, or None.
    With an attempt id (apply), only the terminal record written for THAT attempt counts: an older record with the same preview hash, or a record
    from an agent that does not know attempt ids, is never taken for it."""
    waited = 0.0
    while True:
        try:
            async with AgentClient(url, timeout=15.0) as client:
                st = _parse(Status, await client.unbound_adopt("status"))
            rec = st.get("record")
            if attempt_id is not None:
                if rec and rec["state"] in expect and rec["attempt_id"] == attempt_id and rec["preview_hash"] == preview_hash:
                    return _apply_outcome_from(rec)
            elif rec and st["state"] in expect and (preview_hash is None or rec["preview_hash"] == preview_hash):
                problems = []
                if st["state"] == "rolled_back":
                    problems = ["The agent undid the change after its own verification failed; the host is as it was."]
                return {"state": st["state"], "changed": st["state"] in ("observed_only", "adopted_fragment"), "rolled_back": st["state"] == "rolled_back",
                        "problems": problems, "backup": rec["backup"], "record": rec}
        except (AgentError, Invalid):
            pass
        if waited >= OUTCOME_WAIT:
            return None
        await asyncio.sleep(OUTCOME_POLL)
        waited += OUTCOME_POLL


async def apply(session: Session, server: Server, preview_hash: str, actor: str) -> dict:
    """Adopt, for exactly the stored preview. The approval is this call: it names the preview hash and nothing else."""
    agent = _agent(session, server)
    cfg = _cfg(session, server.id)
    adoption = dict(cfg.adoption or {})
    stored = adoption.get("preview")
    if not stored:
        raise Invalid("There is no preview to approve; make one first.")
    pv = stored["response"]
    if not preview_hash or preview_hash != pv["preview_hash"]:
        raise Stale("The preview changed; review the current preview and approve that.")
    if pv["refusals"]:
        raise Invalid("The preview has refusals; nothing can be adopted until they are resolved.")
    attempt_id = secrets.token_hex(16)   # names THIS approval; the agent stores it in its terminal record
    body = {**stored["request"], "observed_hash": pv["observed_hash"], "preview_hash": pv["preview_hash"], "approved_by": actor[:80], "attempt_id": attempt_id}
    adoption["approval"] = {"by": actor, "at": utcnow().isoformat(), "preview_hash": pv["preview_hash"], "observed_hash": pv["observed_hash"],
                            "level": pv["level"], "attempt_id": attempt_id}
    url = agent.url
    session.commit()
    try:
        async with AgentClient(url, timeout=APPLY_TIMEOUT) as client:
            raw = await client.unbound_adopt("apply", body)
    except AgentError as exc:
        raw = None
        if _may_have_run(exc):
            raw = await _outcome(url, APPLY_OUTCOMES, pv["preview_hash"], attempt_id)   # asked, never re-sent: the mutation is not repeated
            if raw is None:
                _note(adoption, "apply", "unknown", actor, _detail(exc))
                _save(session, cfg, adoption)
                raise Invalid("The agent did not answer and its outcome could not be confirmed. Nothing is assumed: check the status on this page, and make a new preview before trying again.")
        elif exc.status_code == 409:
            adoption["preview"] = {**stored, "stale": True}
            adoption.pop("approval", None)
            _note(adoption, "apply", "stale", actor, "the host changed since the preview")
            _save(session, cfg, adoption)
            raise Stale("The host changed since the preview. Nothing was changed; make a new preview.")
        if raw is None:
            _note(adoption, "apply", "refused", actor, _detail(exc))
            _save(session, cfg, adoption)
            raise Invalid(f"The agent refused: {_detail(exc)}")
    res = _parse(Result, raw)
    adoption["result"] = {**res, "at": utcnow().isoformat()}
    adoption["record"] = res["record"]
    if res["state"] in ("observed_only", "adopted_fragment"):
        cfg.state = res["state"]
        adoption["status"] = {"state": res["state"], "reasons": [], "at": utcnow().isoformat()}
        _note(adoption, "apply", "ok", actor, f"level={pv['level']}")
    else:
        # rolled_back (or a failed rollback, drifted): the host is as before, or needs the operator; nothing is claimed as adopted
        adoption.pop("approval", None)
        if res["state"] == "drifted":
            # a DURABLE failed rollback recorded by the agent for this attempt (not drift observed later): the operator must act
            adoption["status"] = {"state": "drifted", "reasons": res["problems"][:10], "at": utcnow().isoformat()}
        _note(adoption, "apply", res["state"], actor, "; ".join(res["problems"])[:250])
    _save(session, cfg, adoption)
    await _refresh_observation(session, server, actor)
    return view(session, server)


async def action(session: Session, server: Server, name: str, actor: str, *, remove_fragment: bool = False) -> dict:
    """rollback | release: explicit, one at a time, agent-verified."""
    if name not in ("rollback", "release"):
        raise ValueError(name)
    agent = session.get(Agent, server.agent_id) if server.agent_id else None
    cfg = unbound.get_config(session, server.id)
    if agent is None or cfg is None or cfg.state not in unbound.ADOPTED_STATES:
        raise Invalid("Nothing is adopted on this server.")
    if CAP_ADOPT not in agent_capabilities(agent.info or {}):
        raise Invalid(REFUSAL_TEXT["agent_lacks_capability"])
    adoption = dict(cfg.adoption or {})
    url = agent.url
    session.commit()
    try:
        async with AgentClient(url, timeout=APPLY_TIMEOUT) as client:
            raw = await client.unbound_adopt(name, {"remove_fragment": remove_fragment} if name == "release" else {})
    except AgentError as exc:
        raw = await _outcome(url, {"rolled_back" if name == "rollback" else "released"}) if _may_have_run(exc) else None
        if raw is None:
            _note(adoption, name, "unknown" if _may_have_run(exc) else "refused", actor, _detail(exc))
            _save(session, cfg, adoption)
            if _may_have_run(exc):
                raise Invalid("The agent did not answer and its outcome could not be confirmed. Nothing is assumed: check the status on this page.")
            raise Invalid(f"The agent refused: {_detail(exc)}")
    res = _parse(Result, raw)
    adoption["result"] = {**res, "at": utcnow().isoformat()}
    adoption["record"] = res["record"]
    if res["problems"] and not res["changed"] and res["state"] in unbound.ADOPTED_STATES:
        _note(adoption, name, "failed", actor, "; ".join(res["problems"])[:250])
    else:
        # released or rolled back: the host is the operator's again; a later discovery sets the state it really has
        cfg.state = "discovered_unmanaged"
        adoption.pop("approval", None)
        adoption.pop("status", None)
        adoption.pop("preview", None)
        _note(adoption, name, "ok", actor, f"remove_fragment={remove_fragment}" if name == "release" else "")
    _save(session, cfg, adoption)
    await _refresh_observation(session, server, actor)
    return view(session, server)


async def _refresh_observation(session: Session, server: Server, actor: str) -> None:
    """The host's own files changed (or did not); take a new observation so what the page shows is what is there."""
    try:
        await unbound.discover(session, server, actor)
    except unbound.TooSoon:
        pass
    except Exception:  # noqa: BLE001 - the adoption itself is already recorded
        logger.exception("observation after an adoption action on server %s failed", server.id)


# --------------------------------------------------------------------------- #
# The read-only status check, called by the reconcile hook for an adopted host: reports drift, never repairs it
# --------------------------------------------------------------------------- #
async def poll(session: Session, server: Server) -> None:
    cfg = unbound.get_config(session, server.id)
    if cfg is None or cfg.state not in unbound.ADOPTED_STATES or server.agent_id is None:
        return
    agent = session.get(Agent, server.agent_id)
    if agent is None:
        return
    url = agent.url
    session.commit()
    adoption = dict(cfg.adoption or {})
    try:
        async with AgentClient(url) as client:
            st = _parse(Status, await client.unbound_adopt("status"))
        adoption["status"] = {"state": st["state"], "reasons": st["reasons"], "at": utcnow().isoformat()}
    except (AgentError, Invalid) as exc:
        adoption["status"] = {"state": "unavailable", "reasons": [f"The agent could not be asked: {str(exc)[:150]}"], "at": utcnow().isoformat()}
    cfg = unbound.get_config(session, server.id)
    if cfg is not None:
        _save(session, cfg, adoption)


async def poll_agent(session: Session, agent_id: int) -> None:
    for server in session.exec(select(Server).where(Server.agent_id == agent_id)).all():
        try:
            await poll(session, server)
        except Exception:  # noqa: BLE001
            logger.exception("adoption status check for server %s failed", server.id)


# --------------------------------------------------------------------------- #
def view(session: Session, server: Server) -> dict:
    cfg = unbound.get_config(session, server.id)
    adoption = (cfg.adoption or {}) if cfg else {}
    why = refusal(session, server)
    state = cfg.state if cfg else "unknown"
    status = adoption.get("status")
    pv = adoption.get("preview")
    outdated = bool(pv and (pv.get("stale") or (cfg and cfg.observed_hash and cfg.observed_hash != pv["response"]["observed_hash"]
                                                 and state not in unbound.ADOPTED_STATES)))
    agent = session.get(Agent, server.agent_id) if server.agent_id else None
    return {
        "server_id": server.id,
        "available": why is None and state not in unbound.ADOPTED_STATES,
        "refusal": {"code": why, "text": REFUSAL_TEXT[why]} if why else None,
        "capability": {"name": CAP_ADOPT, "listed": bool(agent and CAP_ADOPT in agent_capabilities(agent.info or {}))},
        "state": state,
        "adopted": state in unbound.ADOPTED_STATES,
        # what the agent last saw of the adopted host: drifted | host_changed | unavailable | adopted_fragment | observed_only
        "status": status,
        "level": (adoption.get("record") or {}).get("level") or (pv or {}).get("request", {}).get("level"),
        "preview": pv,
        "preview_outdated": outdated,
        "approval": adoption.get("approval"),
        "result": adoption.get("result"),
        "record": adoption.get("record"),
        "history": adoption.get("history") or [],
        # What this release never does, stated so the page can say it.
        "never": ["restart Unbound", "change an operator file", "replace a certificate", "change a listener or port",
                  "change AdGuard Home upstreams"],
    }
