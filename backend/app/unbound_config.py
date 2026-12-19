"""The managed configuration of an Unbound this manager manages (R6.3 C4).

Two targets, never merged, and the AGENT decides which applies from its own records, never from anything sent here:
  managed  - an installation AdGuard Admin made (C2): the whole agent-owned file may be edited.
  adopted  - an existing Unbound adopted at fragment level (C3): only the explicitly adopted fragment, and adding an option to it is an
             ownership expansion the operator must approve option by option.
An observe-only adoption, a discovered unmanaged resolver or a released one is never writable.

What this module does: reads the agent's configuration document, asks it for an exact preview, stores that preview, binds the operator's
approval to the preview hash, the configuration revision and the host fingerprint, sends the agent the apply, and then WATCHES the
operation with GET requests until it has an outcome. What it never does: send a mutation twice, treat HTTP 202 as completion, guess an
outcome it could not read (it says "unknown" and keeps asking), edit anything itself, or restart anything. Approval, application,
verification and outcome are separate fields on every operation, because they are separate facts.
"""
from __future__ import annotations

import asyncio
import logging
import re
import uuid
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlmodel import Session, select

from . import unbound
from .agent_client import AgentClient, AgentError
from .capabilities import agent_capabilities
from .models import Agent, Server, UnboundConfig, utcnow
from .unbound_install import is_load_balancer

logger = logging.getLogger("adguard_admin.unbound_config")

CAP_CONFIG = "resolver.unbound.config.v1"
WRITABLE_STATES = ("managed", "adopted_fragment")
ACTION_TIMEOUT = 120.0   # a preview stages and validates a copy of the tree
START_TIMEOUT = 30.0     # an apply only RECORDS the operation and answers 202; the work happens on the agent
MAX_OPTIONS = 17
MAX_OPS = 30
_NAME = re.compile(r"^[a-z][a-z0-9-]{0,39}$")
_VALUE = re.compile(r"^[A-Za-z0-9._+-]{1,40}$")  # no space, quote, comment mark or line break: a value can never become a second line
_OPID = re.compile(r"^[a-f0-9][a-f0-9-]{7,63}$")
KINDS = ("apply", "rollback")

REFUSAL_TEXT = {
    "agent_required": "The configuration can only be edited on a server managed by an agent.",
    "load_balancer": "This host is a load balancer; it has no managed Unbound configuration.",
    "agent_lacks_capability": f"The agent does not list {CAP_CONFIG}; update the agent first.",
    "not_managed": "This Unbound is not managed by AdGuard Admin, so its configuration is read-only. Install it with AdGuard Admin, or adopt an existing one at fragment level first.",
    "observe_only": "This Unbound is adopted in observe-only mode. Nothing is written to it, so its configuration is read-only.",
    "install_in_progress": "An installation of Unbound is still in progress on this server; wait until it is ready.",
}

NEVER = ["restart Unbound", "change an operator file", "change a listener, port or interface", "replace a certificate",
         "change AdGuard Home upstreams", "weaken DNSSEC validation", "run anything the operator did not approve"]


class Invalid(ValueError):
    pass


class Stale(Invalid):
    """The host or the configuration revision changed since the preview: the approval no longer applies."""


# --------------------------------------------------------------------------- #
# What the agent says is checked before it is stored: bounded, typed, unknown fields dropped
# --------------------------------------------------------------------------- #
class _M(BaseModel):
    model_config = ConfigDict(extra="ignore")


class Backup(_M):
    id: str = Field(default="", max_length=120)
    path: str = Field(default="", max_length=300)
    sha256: str = Field(default="", max_length=64)
    files: int = 0
    bytes: int = 0
    created: str = Field(default="", max_length=40)


class OptionRow(_M):
    name: str = Field(max_length=40)
    label: str = Field(default="", max_length=120)
    group: str = Field(default="", max_length=20)
    kind: str = Field(default="", max_length=10)
    constraint: str = Field(default="", max_length=120)
    reload: str = Field(default="reload", max_length=10)
    help: str = Field(default="", max_length=300)
    refuse: dict[str, str] = Field(default_factory=dict)
    flag: dict[str, str] = Field(default_factory=dict)
    effective: str = Field(default="", max_length=80)
    runtime: str = Field(default="", max_length=80)
    desired: str = Field(default="", max_length=80)
    source: str = Field(default="unknown", max_length=20)
    where: str = Field(default="", max_length=300)
    editable: bool = False
    in_sync: bool = False
    divergent: bool = False
    managed: bool = False
    note: str = Field(default="", max_length=300)


class ReadOnlyRow(_M):
    name: str = Field(max_length=80)
    reason: str = Field(default="", max_length=300)


class HistoryRow(_M):
    at: str = Field(default="", max_length=40)
    action: str = Field(default="", max_length=40)
    result: str = Field(default="", max_length=40)
    detail: str = Field(default="", max_length=300)


class OpRow(_M):
    id: str = Field(max_length=64)
    kind: str = Field(default="apply", max_length=10)
    target: str = Field(default="", max_length=10)
    phase: str = Field(default="", max_length=20)
    approval: str = Field(default="", max_length=20)
    application: str = Field(default="pending", max_length=20)
    verification: str = Field(default="pending", max_length=20)
    outcome: str = Field(default="", max_length=20)
    base_revision: int = 0
    new_revision: int = 0
    before_sha256: str = Field(default="", max_length=64)
    after_sha256: str = Field(default="", max_length=64)
    changes: list[str] = Field(default_factory=list, max_length=MAX_OPTIONS)
    backup: Backup = Field(default_factory=Backup)
    problems: list[str] = Field(default_factory=list, max_length=20)
    notes: list[str] = Field(default_factory=list, max_length=20)
    started: str = Field(default="", max_length=40)
    updated: str = Field(default="", max_length=40)


class Document(_M):
    target: str = Field(default="", max_length=10)
    target_path: str = Field(default="", max_length=200)
    writable: bool = False
    why: str = Field(default="", max_length=400)
    revision: int = 0
    file_sha256: str = Field(default="", max_length=64)
    operator_hash: str = Field(default="", max_length=64)
    observed_hash: str = Field(default="", max_length=64)
    in_sync: bool = False
    reasons: list[str] = Field(default_factory=list, max_length=20)
    options: list[OptionRow] = Field(default_factory=list, max_length=40)
    read_only: list[ReadOnlyRow] = Field(default_factory=list, max_length=60)
    notes: list[str] = Field(default_factory=list, max_length=30)
    operations: list[OpRow] = Field(default_factory=list, max_length=60)
    history: list[HistoryRow] = Field(default_factory=list, max_length=60)
    control_note: str = Field(default="", max_length=300)


class OptionPlan(_M):
    name: str = Field(max_length=40)
    label: str = Field(default="", max_length=120)
    group: str = Field(default="", max_length=20)
    action: str = Field(default="", max_length=12)
    requested: str = Field(default="", max_length=80)
    in_file: str = Field(default="", max_length=80)
    effective: str = Field(default="", max_length=80)
    after: str = Field(default="", max_length=80)
    source: str = Field(default="", max_length=20)
    where: str = Field(default="", max_length=300)
    expansion: bool = False
    flag: str = Field(default="", max_length=300)
    reason: str = Field(default="", max_length=400)


class Untouched(_M):
    path: str = Field(max_length=300)
    sha256: str = Field(default="", max_length=64)


class Preview(_M):
    kind: str = Field(default="apply", max_length=10)
    target: str = Field(default="", max_length=10)
    target_path: str = Field(default="", max_length=200)
    base_revision: int = 0
    observed_hash: str = Field(default="", max_length=64)
    operator_hash: str = Field(default="", max_length=64)
    preview_hash: str = Field(default="", max_length=64)
    refusals: list[str] = Field(default_factory=list, max_length=30)
    warnings: list[str] = Field(default_factory=list, max_length=30)
    notes: list[str] = Field(default_factory=list, max_length=30)
    options: list[OptionPlan] = Field(default_factory=list, max_length=MAX_OPTIONS)
    before: str = Field(default="", max_length=20000)
    after: str = Field(default="", max_length=20000)
    before_sha256: str = Field(default="", max_length=64)
    after_sha256: str = Field(default="", max_length=64)
    expansion: list[str] = Field(default_factory=list, max_length=MAX_OPTIONS)
    operator_changed: bool = False
    needs_restart: bool = False
    will_reload: bool = False
    untouched: list[Untouched] = Field(default_factory=list, max_length=60)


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
    """Why this host's configuration cannot be edited right now, as a code, or None."""
    if server.agent_id is None:
        return "agent_required"
    agent = session.get(Agent, server.agent_id)
    if agent is None:
        return "agent_required"
    if is_load_balancer(session, agent):
        return "load_balancer"
    if CAP_CONFIG not in agent_capabilities(agent.info or {}):
        return "agent_lacks_capability"
    cfg = unbound.get_config(session, server.id)
    if cfg is None:
        return "not_managed"
    if cfg.state == "observed_only":
        return "observe_only"
    if cfg.state not in WRITABLE_STATES:
        inst = (cfg.install or {}).get("intent") or {}
        return "install_in_progress" if inst.get("enabled") and not cfg.managed else "not_managed"
    return None


def validate_request(kind: str, set_: dict | None, unset: list | None, override: dict | None, expand: list | None) -> dict:
    if kind not in KINDS:
        raise Invalid("The kind must be apply or rollback.")
    set_, unset, override, expand = dict(set_ or {}), list(unset or []), dict(override or {}), list(expand or [])
    if kind == "rollback":
        if set_ or unset or override or expand:
            raise Invalid("A rollback restores the previous revision and takes no options.")
        return {"kind": "rollback", "set": {}, "unset": [], "override": {}, "expand": []}
    if not set_ and not unset:
        raise Invalid("Choose at least one option to change.")
    if len(set_) + len(unset) > MAX_OPTIONS:
        raise Invalid(f"At most {MAX_OPTIONS} options.")
    for k, v in set_.items():
        if not _NAME.match(k) or not isinstance(v, str) or not _VALUE.match(v.strip()):
            raise Invalid(f"Option {k!r} is not valid.")
    for k in unset:
        if not isinstance(k, str) or not _NAME.match(k) or k in set_:
            raise Invalid(f"Option {k!r} cannot be removed.")
    for k, v in override.items():
        if k not in set_ or not isinstance(v, bool):
            raise Invalid("An override must name an option that is being set.")
    for k in expand:
        if not isinstance(k, str) or k not in set_:
            raise Invalid("An ownership expansion must name an option that is being set.")
    return {"kind": "apply", "set": {k: v.strip() for k, v in set_.items()}, "unset": sorted(set(unset)),
            "override": {k: bool(v) for k, v in override.items()}, "expand": sorted(set(expand))}


def _agent(session: Session, server: Server) -> Agent:
    why = refusal(session, server)
    if why:
        raise Invalid(REFUSAL_TEXT[why])
    return session.get(Agent, server.agent_id)


def _detail(exc: AgentError) -> str:
    text = str(exc)
    return text.split(": ", 1)[1] if ": " in text and "HTTP" in text else text


def _may_have_run(exc: AgentError) -> bool:
    """True when the request may have reached the agent (timeout, dropped connection). A refused connection means it did not."""
    return exc.status_code is None and not isinstance(exc.__cause__, (httpx.ConnectError, httpx.ConnectTimeout))


def _state(cfg: UnboundConfig) -> dict:
    return dict(cfg.config or {})


def _save(session: Session, cfg: UnboundConfig, state: dict) -> None:
    cfg.config = state
    cfg.updated_at = utcnow()
    session.add(cfg)
    session.commit()


def _note(state: dict, action: str, result: str, actor: str, detail: str = "") -> None:
    h = list(state.get("history") or [])
    h.append({"at": utcnow().isoformat(), "action": action, "result": result, "by": actor, "detail": detail[:300]})
    state["history"] = h[-MAX_OPS:]


# --------------------------------------------------------------------------- #
# Reading
# --------------------------------------------------------------------------- #
async def refresh(session: Session, server: Server) -> dict:
    """Ask the agent for the configuration document (read-only) and keep it."""
    agent = _agent(session, server)
    cfg = _cfg(session, server.id)
    url = agent.url
    session.commit()
    try:
        async with AgentClient(url, timeout=ACTION_TIMEOUT) as client:
            raw = await client.unbound_config("document")
    except AgentError as exc:
        state = _state(cfg)
        state["status"] = {"state": "unavailable", "at": utcnow().isoformat(), "reason": f"The agent could not be asked: {_detail(exc)[:150]}"}
        _save(session, cfg, state)
        raise Invalid(f"The agent could not give the configuration: {_detail(exc)}")
    doc = _parse(Document, raw)
    state = _state(cfg)
    state["document"] = {**doc, "at": utcnow().isoformat()}
    state["status"] = {"state": "in_sync" if doc["in_sync"] else "needs_attention", "at": utcnow().isoformat(), "reason": "; ".join(doc["reasons"])[:300]}
    _save(session, cfg, state)
    return view(session, server)


# --------------------------------------------------------------------------- #
# Preview and approval
# --------------------------------------------------------------------------- #
async def preview(session: Session, server: Server, req: dict, actor: str) -> dict:
    """Ask the agent for the exact change. Writes nothing on the host; replaces any earlier preview and discards its approval."""
    agent = _agent(session, server)
    cfg = _cfg(session, server.id)
    state = _state(cfg)
    if any(not o.get("outcome") for o in state.get("operations") or []):
        raise Invalid("A configuration change is still running; wait for its outcome.")
    url = agent.url
    session.commit()
    try:
        async with AgentClient(url, timeout=ACTION_TIMEOUT) as client:
            raw = await client.unbound_config("preview", req)
    except AgentError as exc:
        raise Invalid(f"The agent could not make the preview: {_detail(exc)}")
    pv = _parse(Preview, raw)
    state["preview"] = {"request": req, "response": pv, "at": utcnow().isoformat(), "by": actor}
    state.pop("approval", None)
    _note(state, "preview", "refused" if pv["refusals"] else "ok", actor, "; ".join(pv["refusals"])[:200])
    _save(session, cfg, state)
    return view(session, server)


def cancel_preview(session: Session, server: Server, preview_hash: str, actor: str) -> dict:
    """Discard the exact unapproved preview on the manager. Never contact the agent."""
    cfg = unbound.get_config(session, server.id)
    if cfg is None:
        raise Invalid("There is no preview to cancel.")
    state = _state(cfg)
    stored = state.get("preview")
    if not stored:
        raise Invalid("There is no preview to cancel.")
    if not preview_hash or stored["response"]["preview_hash"] != preview_hash:
        raise Stale("The preview changed; review the current preview before cancelling.")
    state.pop("preview")
    _note(state, "preview_cancel", "ok", actor, stored["request"]["kind"])
    _save(session, cfg, state)
    return view(session, server)


def _merge(op: dict, rec: dict) -> dict:
    """Take what the agent reports. The four facts stay separate; the manager never derives one from another."""
    for k in ("phase", "target", "approval", "application", "verification", "outcome", "base_revision", "new_revision", "before_sha256",
              "after_sha256", "changes", "backup", "problems", "notes"):
        if k in rec:
            op[k] = rec[k]
    op["agent_started"], op["agent_updated"] = rec.get("started", ""), rec.get("updated", "")
    op["updated_at"] = utcnow().isoformat()
    return op


async def apply(session: Session, server: Server, preview_hash: str, actor: str) -> dict:
    """Approve exactly the stored preview and start it. The approval is this call: it names the preview hash and nothing else.

    The agent answers 202 when it has recorded the operation. That is the START: the outcome is read later with GET requests."""
    agent = _agent(session, server)
    cfg = _cfg(session, server.id)
    state = _state(cfg)
    stored = state.get("preview")
    if not stored:
        raise Invalid("There is no preview to approve; make one first.")
    pv = stored["response"]
    if not preview_hash or preview_hash != pv["preview_hash"]:
        raise Stale("The preview changed; review the current preview and approve that.")
    if pv["refusals"]:
        raise Invalid("The preview has refusals; nothing can be changed until they are resolved.")
    if stored.get("stale"):
        raise Stale("The host changed since this preview; make a new one.")
    if any(not o.get("outcome") for o in state.get("operations") or []):
        raise Invalid("A configuration change is still running; wait for its outcome.")
    doc = state.get("document") or {}
    if doc and doc.get("revision") is not None and doc["revision"] != pv["base_revision"]:
        raise Stale("The configuration revision changed since the preview; make a new one.")
    if doc and doc.get("writable") is False:
        raise Stale("The managed configuration is no longer writable; resolve the ownership problem and preview again.")
    req = stored["request"]
    op_id = str(uuid.uuid4())
    body = {"operation_id": op_id, "set": req["set"], "unset": req["unset"], "override": req["override"], "expand": req["expand"],
            "ack_operator_change": bool(pv["operator_changed"]), "base_revision": pv["base_revision"], "observed_hash": pv["observed_hash"],
            "preview_hash": pv["preview_hash"], "approved_by": actor[:80], "kind": req["kind"]}
    now = utcnow().isoformat()
    op = {"id": op_id, "kind": req["kind"], "request": req, "target": pv["target"], "preview_hash": pv["preview_hash"], "observed_hash": pv["observed_hash"],
          "base_revision": pv["base_revision"], "approved_by": actor, "approved_at": now, "approval": "approved", "application": "pending",
          "verification": "pending", "outcome": "", "phase": "approved", "sent": False, "problems": [], "notes": [], "changes": [],
          "updated_at": now}
    state["approval"] = {"by": actor, "at": now, "preview_hash": pv["preview_hash"], "observed_hash": pv["observed_hash"],
                         "base_revision": pv["base_revision"], "operation_id": op_id}
    state["operations"] = [*(state.get("operations") or []), op][-MAX_OPS:]
    state.pop("preview", None)
    _note(state, "approve", "ok", actor, f"{req['kind']} revision {pv['base_revision']} -> {pv['base_revision'] + 1}")
    url = agent.url
    _save(session, cfg, state)
    try:
        async with AgentClient(url, timeout=START_TIMEOUT) as client:
            raw = await client.unbound_config("apply", body)
        op["sent"] = True
        _merge(op, _parse(OpRow, raw))
    except AgentError as exc:
        if exc.status_code == 409:
            op.update(outcome="stale", problems=["The host changed since the preview. Nothing was changed; make a new preview."])
        elif exc.status_code is not None or not _may_have_run(exc):
            op.update(outcome="refused", problems=[f"The agent refused: {_detail(exc)}"])
        else:
            # The request may have arrived. Do not send it again: ask the agent what it recorded, with GETs, now and later.
            op["sent"] = True
            op["notes"] = ["The agent did not answer the start request; its record is being read with GET requests."]
        op["updated_at"] = utcnow().isoformat()
    state = _state(_cfg(session, server.id))
    state["operations"] = [op if o["id"] == op_id else o for o in state.get("operations") or []]
    _note(state, "apply", op["outcome"] or "started", actor, "; ".join(op["problems"])[:250])
    _save(session, _cfg(session, server.id), state)
    if op["outcome"] == "stale":
        raise Stale("The host changed since the preview. Nothing was changed; make a new preview.")
    if op["outcome"] == "refused":
        raise Invalid(op["problems"][0])
    return view(session, server)


# --------------------------------------------------------------------------- #
# Reconciliation: GET only. Never a second mutation.
# --------------------------------------------------------------------------- #
async def reconcile_op(session: Session, server: Server, op_id: str) -> dict:
    """Read the agent's record of one operation and keep it. A missing record means the agent never began it: nothing was changed by it."""
    if not _OPID.match(op_id or ""):
        raise Invalid("Not an operation id.")
    agent = session.get(Agent, server.agent_id) if server.agent_id else None
    cfg = unbound.get_config(session, server.id)
    if agent is None or cfg is None:
        raise Invalid("There is no such operation.")
    state = _state(cfg)
    op = next((o for o in state.get("operations") or [] if o["id"] == op_id), None)
    if op is None:
        raise Invalid("There is no such operation.")
    if op.get("outcome"):
        return op
    url = agent.url
    session.commit()
    try:
        async with AgentClient(url, timeout=15.0) as client:
            rec = _parse(OpRow, await client.unbound_config("operation", op_id=op_id))
        _merge(op, rec)
        op.pop("unreachable_since", None)
    except AgentError as exc:
        if exc.status_code == 404 and op.get("sent"):
            op.update(outcome="not_started", application="pending", verification="not_run",
                      problems=["The agent has no record of this operation, so it never began; the host was not changed by it."])
        else:
            op.setdefault("unreachable_since", utcnow().isoformat())
            op["notes"] = ["The agent could not be asked yet; the outcome is not known and nothing is assumed."]
    except Invalid as exc:
        op["notes"] = [str(exc)]
    op["updated_at"] = utcnow().isoformat()
    cfg = unbound.get_config(session, server.id)
    state = _state(cfg)
    state["operations"] = [op if o["id"] == op_id else o for o in state.get("operations") or []]
    if op.get("outcome"):
        _note(state, "outcome", op["outcome"], "agent", "; ".join(op.get("problems") or [])[:250])
    _save(session, cfg, state)
    if op.get("outcome"):
        await _after_outcome(session, server)
    return op


async def _after_outcome(session: Session, server: Server) -> None:
    """The change has an outcome: take a fresh document and observation so the page shows what is really there."""
    try:
        await refresh(session, server)
    except Invalid:
        pass
    try:
        await unbound.discover(session, server, "config")
    except unbound.TooSoon:
        pass
    except Exception:  # noqa: BLE001 - the operation is already recorded
        logger.exception("observation after a configuration change on server %s failed", server.id)


async def poll(session: Session, server: Server) -> None:
    """Called for a managed or adopted host by the reconcile pass: settle any open operation and keep the document current. Reads only."""
    cfg = unbound.get_config(session, server.id)
    if cfg is None or cfg.state not in WRITABLE_STATES or server.agent_id is None:
        return
    agent = session.get(Agent, server.agent_id)
    if agent is None or CAP_CONFIG not in agent_capabilities(agent.info or {}):
        return
    for o in list(_state(cfg).get("operations") or []):
        if not o.get("outcome"):
            await reconcile_op(session, server, o["id"])
    try:
        await refresh(session, server)
    except Invalid:
        pass


async def poll_agent(session: Session, agent_id: int) -> None:
    for server in session.exec(select(Server).where(Server.agent_id == agent_id)).all():
        try:
            await poll(session, server)
        except Exception:  # noqa: BLE001
            logger.exception("configuration check for server %s failed", server.id)


async def wait_for_outcome(session: Session, server: Server, op_id: str, *, seconds: float = 120.0, every: float = 2.0) -> dict:
    """GET-poll one operation until it has an outcome or the time is up. Used by callers that want to wait; the page polls on its own."""
    waited = 0.0
    while True:
        op = await reconcile_op(session, server, op_id)
        if op.get("outcome") or waited >= seconds:
            return op
        await asyncio.sleep(every)
        waited += every


# --------------------------------------------------------------------------- #
def view(session: Session, server: Server) -> dict:
    cfg = unbound.get_config(session, server.id)
    state = (cfg.config or {}) if cfg else {}
    why = refusal(session, server)
    agent = session.get(Agent, server.agent_id) if server.agent_id else None
    doc = state.get("document")
    pv = state.get("preview")
    ops = list(reversed(state.get("operations") or []))
    open_op = next((o for o in ops if not o.get("outcome")), None)
    return {
        "server_id": server.id,
        "available": why is None,
        "refusal": {"code": why, "text": REFUSAL_TEXT[why]} if why else None,
        "capability": {"name": CAP_CONFIG, "listed": bool(agent and CAP_CONFIG in agent_capabilities(agent.info or {}))},
        "state": cfg.state if cfg else "unknown",
        "document": doc,
        "status": state.get("status"),
        "preview": pv,
        "preview_outdated": bool(pv and (pv.get("stale") or (doc and (doc.get("writable") is False or (doc.get("revision") is not None and doc["revision"] != pv["response"]["base_revision"]))))),
        "approval": state.get("approval"),
        "operations": ops,
        "open_operation": open_op,
        "history": list(reversed(state.get("history") or [])),
        "never": NEVER,
    }
