"""Operator-controlled lifecycle of a MANAGED Unbound (R6.3 C7): update check, package update, release, removal of the managed
configuration and uninstall.

Every action is explicit. The manager asks the agent for a preview, stores it, binds the operator's approval to its hash and sends the
agent an apply only for that exact preview. Nothing here is reached by convergence except the read-only settling of an open operation.

What this module never does: run a general distribution upgrade, change an operating-system update policy or hold, act on an Unbound it
does not manage, end an installation while AdGuard Home still uses it as an upstream or DoT is on, or call a package rollback available
when the agent did not find one. Ending an installation (release, remove-config, uninstall) needs the managed Unbound turned off in the
desired state first (`withdraw`), otherwise the next convergence would install it again.
"""
from __future__ import annotations

import logging
import re
import uuid

from sqlmodel import Session, select

from . import unbound
from .agent_client import AgentClient, AgentError
from .capabilities import agent_capabilities
from .models import Agent, Server, UnboundConfig, utcnow
from .pki import spec_hash
from .unbound_install import CAP_INSTALL, is_load_balancer

logger = logging.getLogger("adguard_admin.unbound_life")

CAP_LIFE = "resolver.unbound.lifecycle.v1"
KINDS = ("update", "release", "remove_config", "uninstall")
ENDING = ("release", "remove_config", "uninstall")
CONFIRM_UNINSTALL = "uninstall unbound"
MAX_OPS = 30
_OPID = re.compile(r"^[A-Za-z0-9-]{8,64}$")
START_TIMEOUT = 30.0
ACTION_TIMEOUT = 240.0

REFUSAL_TEXT = {
    "agent_required": "The Unbound lifecycle needs a server managed by an agent.",
    "load_balancer": "This host is a load balancer; it has no managed Unbound.",
    "not_managed": "AdGuard Admin does not manage an Unbound on this server. Updates, release and uninstall are offered for an installation AdGuard Admin made.",
    "agent_lacks_capability": f"The agent does not list {CAP_LIFE}; update the agent first.",
}


class Invalid(ValueError):
    pass


class Stale(Invalid):
    pass


def _cfg(session: Session, server_id: int) -> UnboundConfig:
    cfg = unbound.get_config(session, server_id)
    if cfg is None:
        raise Invalid(REFUSAL_TEXT["not_managed"])
    return cfg


def refusal(session: Session, server: Server) -> str | None:
    if server.agent_id is None:
        return "agent_required"
    agent = session.get(Agent, server.agent_id)
    if agent is None:
        return "agent_required"
    if is_load_balancer(session, agent):
        return "load_balancer"
    cfg = unbound.get_config(session, server.id)
    if cfg is None or not cfg.managed:
        return "not_managed"
    if CAP_LIFE not in agent_capabilities(agent.info or {}):
        return "agent_lacks_capability"
    return None


def _agent(session: Session, server: Server) -> Agent:
    why = refusal(session, server)
    if why:
        raise Invalid(REFUSAL_TEXT[why])
    return session.get(Agent, server.agent_id)


def _state(cfg: UnboundConfig) -> dict:
    return dict(cfg.life or {})


def _save(session: Session, cfg: UnboundConfig, state: dict) -> None:
    cfg.life = state
    cfg.updated_at = utcnow()
    session.add(cfg)
    session.commit()


def _note(state: dict, action: str, result: str, actor: str, detail: str = "") -> None:
    h = list(state.get("history") or [])
    h.append({"at": utcnow().isoformat(), "action": action, "result": result, "by": actor, "detail": detail[:300]})
    state["history"] = h[-MAX_OPS:]


def _detail(exc: AgentError) -> str:
    text = str(exc)
    return text.split(": ", 1)[1] if ": " in text and "HTTP" in text else text


def _may_have_run(exc: AgentError) -> bool:
    import httpx
    return exc.status_code is None and not isinstance(exc.__cause__, (httpx.ConnectError, httpx.ConnectTimeout))


def blockers(cfg: UnboundConfig) -> list[str]:
    """What the manager itself knows that stops an installation from ending."""
    out = []
    if ((cfg.dot or {}).get("enabled")):
        out.append("DNS-over-TLS is enabled on this Unbound; turn it off first.")
    if ((cfg.upstream or {}).get("mode") or "off") != "off":
        out.append("AdGuard Home uses this Unbound as an upstream; restore its previous upstreams first.")
    return out


def withdrawn(cfg: UnboundConfig | None) -> bool:
    return bool(((cfg.install if cfg else None) or {}).get("withdrawn"))


# --------------------------------------------------------------------------- #
# Reading
# --------------------------------------------------------------------------- #
async def refresh(session: Session, server: Server) -> dict:
    agent = _agent(session, server)
    cfg = _cfg(session, server.id)
    url = agent.url
    session.commit()
    try:
        async with AgentClient(url, timeout=60.0) as client:
            raw = await client.unbound_life("facts")
    except AgentError as exc:
        raise Invalid(f"The agent could not be asked: {_detail(exc)}")
    cfg = _cfg(session, server.id)
    state = _state(cfg)
    state["facts"] = raw.get("facts")
    state["facts_at"] = raw.get("checked_at")
    _save(session, cfg, state)
    return view(session, server)


async def check_updates(session: Session, server: Server, refresh_index: bool, actor: str) -> dict:
    """The update check. The package index is refreshed only when the operator asks for it; no package changes."""
    agent = _agent(session, server)
    cfg = _cfg(session, server.id)
    url = agent.url
    session.commit()
    try:
        async with AgentClient(url, timeout=ACTION_TIMEOUT) as client:
            raw = await client.unbound_life("check-updates", {"refresh": bool(refresh_index)})
    except AgentError as exc:
        raise Invalid(f"The update check failed: {_detail(exc)}")
    cfg = _cfg(session, server.id)
    state = _state(cfg)
    state.update(facts=raw.get("facts"), facts_at=raw.get("checked_at"), check={"note": raw.get("note"), "refreshed": bool(raw.get("refreshed")), "at": raw.get("checked_at"), "by": actor})
    state.pop("preview", None) if refresh_index else None  # a refreshed index can change the plan
    _note(state, "check-updates", "refreshed" if refresh_index else "read", actor)
    _save(session, cfg, state)
    return view(session, server)


async def preview(session: Session, server: Server, kind: str, actor: str) -> dict:
    if kind not in KINDS:
        raise Invalid("Unknown action.")
    agent = _agent(session, server)
    cfg = _cfg(session, server.id)
    url = agent.url
    session.commit()
    try:
        async with AgentClient(url, timeout=ACTION_TIMEOUT) as client:
            pv = await client.unbound_life("preview", {"kind": kind})
    except AgentError as exc:
        raise Invalid(f"The agent could not make a preview: {_detail(exc)}")
    cfg = _cfg(session, server.id)
    local = []
    if kind in ENDING:
        local = blockers(cfg)
        if not withdrawn(cfg):
            local.append("Turn the managed Unbound off in the desired state first (otherwise the next pass would install it again).")
    pv = dict(pv)
    pv["manager_refusals"] = local
    pv["allowed"] = bool(pv.get("allowed")) and not local
    state = _state(cfg)
    state["preview"] = {"kind": kind, "response": pv, "at": utcnow().isoformat(), "by": actor}
    _note(state, "preview", kind, actor)
    _save(session, cfg, state)
    return view(session, server)


def cancel_preview(session: Session, server: Server, actor: str) -> dict:
    cfg = _cfg(session, server.id)
    state = _state(cfg)
    if state.pop("preview", None) is not None:
        _note(state, "preview_cancel", "ok", actor)
        _save(session, cfg, state)
    return view(session, server)


# --------------------------------------------------------------------------- #
# Desired state: the explicit step before an installation ends
# --------------------------------------------------------------------------- #
async def withdraw(session: Session, server: Server, actor: str) -> dict:
    """Turn the managed Unbound off in the desired state. Nothing is removed: the agent keeps Unbound running and refuses to end it by itself."""
    agent = _agent(session, server)
    cfg = _cfg(session, server.id)
    why = blockers(cfg)
    if why:
        raise Invalid(" ".join(why))
    state = _state(cfg)
    if any(not o.get("outcome") for o in state.get("operations") or []):
        raise Invalid("An action is still running; wait for its outcome.")
    spec = {"enabled": False, "requires": [CAP_INSTALL]}
    want = spec_hash(spec)
    url = agent.url
    inst = dict(cfg.install or {})
    inst["withdrawn"] = {"by": actor, "at": utcnow().isoformat()}
    cfg.install = inst
    session.add(cfg)
    session.commit()
    try:
        async with AgentClient(url, timeout=30.0) as client:
            ack = await client.put_role("unbound", spec)
            if not isinstance(ack, dict) or ack.get("accepted") is not True or ack.get("hash") != want:
                raise Invalid("The agent's acknowledgement did not match what was sent; the desired state is not known to be off.")
            status = await client.get_role("unbound")
        if status.get("desired_hash") != want:
            raise Invalid("The agent does not hold the 'off' desired state yet.")
    except AgentError as exc:
        raise Invalid(f"The agent could not be told: {_detail(exc)}")
    cfg = _cfg(session, server.id)
    state = _state(cfg)
    _note(state, "withdraw", "ok", actor, "managed Unbound turned off in the desired state; nothing was removed")
    _save(session, cfg, state)
    return view(session, server)


def resume(session: Session, server: Server, actor: str) -> dict:
    """Undo `withdraw` before an ending action ran: the install pass sends the managed specification again."""
    cfg = _cfg(session, server.id)
    state = _state(cfg)
    if not withdrawn(cfg):
        raise Invalid("The managed Unbound is not turned off in the desired state.")
    if any(not o.get("outcome") for o in state.get("operations") or []):
        raise Invalid("An action is still running; wait for its outcome.")
    inst = dict(cfg.install or {})
    inst.pop("withdrawn", None)
    cfg.install = inst
    session.add(cfg)
    session.commit()
    cfg = _cfg(session, server.id)
    state = _state(cfg)
    _note(state, "resume", "ok", actor)
    _save(session, cfg, state)
    return view(session, server)


# --------------------------------------------------------------------------- #
# Apply
# --------------------------------------------------------------------------- #
async def apply(session: Session, server: Server, preview_hash: str, confirm: str | None, actor: str) -> dict:
    agent = _agent(session, server)
    cfg = _cfg(session, server.id)
    state = _state(cfg)
    stored = state.get("preview")
    if not stored:
        raise Invalid("There is no preview to approve; make one first.")
    pv = stored["response"]
    kind = stored["kind"]
    if not preview_hash or preview_hash != pv.get("hash"):
        raise Stale("The preview changed; review the current preview and approve that.")
    if not pv.get("allowed"):
        raise Invalid("The preview has refusals; nothing can be changed until they are resolved.")
    if any(not o.get("outcome") for o in state.get("operations") or []):
        raise Invalid("An action is still running; wait for its outcome.")
    if kind in ENDING:
        if blockers(cfg):
            raise Invalid(" ".join(blockers(cfg)))
        if not withdrawn(cfg):
            raise Invalid("Turn the managed Unbound off in the desired state first.")
    if kind == "uninstall" and (confirm or "") != CONFIRM_UNINSTALL:
        raise Invalid(f"Type “{CONFIRM_UNINSTALL}” to confirm.")
    op_id = str(uuid.uuid4())
    body = {"operation_id": op_id, "kind": kind, "preview_hash": pv["hash"], "confirm": confirm or "", "approved_by": actor[:80]}
    now = utcnow().isoformat()
    op = {"id": op_id, "kind": kind, "preview_hash": pv["hash"], "approved_by": actor, "approved_at": now, "outcome": "", "phase": "approved",
          "sent": False, "detail": "", "packages": pv.get("packages") or [], "package_rollback": pv.get("package_rollback"), "rollback": None,
          "notes": [], "updated_at": now}
    state["operations"] = [*(state.get("operations") or []), op][-MAX_OPS:]
    state.pop("preview", None)
    _note(state, "approve", kind, actor, f"preview {pv['hash'][:12]}")
    url = agent.url
    _save(session, cfg, state)
    try:
        async with AgentClient(url, timeout=START_TIMEOUT) as client:
            raw = await client.unbound_life("apply", body)
        op["sent"] = True
        _merge(op, raw)
    except AgentError as exc:
        if exc.status_code == 409:
            op.update(outcome="stale", detail="The host changed since the preview. Nothing was changed; make a new preview.")
        elif exc.status_code is not None or not _may_have_run(exc):
            op.update(outcome="refused", detail=f"The agent refused: {_detail(exc)}")
        else:
            op["sent"] = True
            op["notes"] = ["The agent did not answer the start request; its record is being read with GET requests."]
    op["updated_at"] = utcnow().isoformat()
    cfg = _cfg(session, server.id)
    state = _state(cfg)
    state["operations"] = [op if o["id"] == op_id else o for o in state.get("operations") or []]
    _note(state, "apply", op["outcome"] or "started", actor, op.get("detail", ""))
    _save(session, cfg, state)
    if op["outcome"] == "stale":
        raise Stale(op["detail"])
    if op["outcome"] == "refused":
        raise Invalid(op["detail"])
    if op["outcome"]:
        await _after_outcome(session, server, op)
    return view(session, server)


def _merge(op: dict, rec: dict) -> None:
    """Take the agent's record. Only known fields are kept."""
    for k in ("phase", "outcome", "detail", "rollback", "packages", "backup_dir", "started_at", "ended_at"):
        if k in rec and rec[k] is not None:
            op[k] = rec[k]


async def reconcile_op(session: Session, server: Server, op_id: str) -> dict:
    if not _OPID.match(op_id or ""):
        raise Invalid("Not an operation id.")
    agent = session.get(Agent, server.agent_id) if server.agent_id else None
    cfg = unbound.get_config(session, server.id)
    if agent is None or cfg is None:
        raise Invalid("There is no such operation.")
    op = next((o for o in _state(cfg).get("operations") or [] if o["id"] == op_id), None)
    if op is None:
        raise Invalid("There is no such operation.")
    if op.get("outcome"):
        return op
    url = agent.url
    session.commit()
    try:
        async with AgentClient(url, timeout=15.0) as client:
            rec = await client.unbound_life("operation", op_id=op_id)
        _merge(op, rec)
        op.pop("unreachable_since", None)
    except AgentError as exc:
        if exc.status_code == 404 and op.get("sent"):
            op.update(outcome="not_started", detail="The agent has no record of this action, so it never began; the host was not changed by it.")
        else:
            op.setdefault("unreachable_since", utcnow().isoformat())
            op["notes"] = ["The agent could not be asked yet; the outcome is not known and nothing is assumed."]
    op["updated_at"] = utcnow().isoformat()
    cfg = unbound.get_config(session, server.id)
    state = _state(cfg)
    state["operations"] = [op if o["id"] == op_id else o for o in state.get("operations") or []]
    if op.get("outcome"):
        _note(state, "outcome", op["outcome"], "agent", op.get("detail", ""))
    _save(session, cfg, state)
    if op.get("outcome"):
        await _after_outcome(session, server, op)
    return op


async def _after_outcome(session: Session, server: Server, op: dict) -> None:
    """The action has an outcome. A completed ending action ends the manager's ownership; nothing else changes it."""
    cfg = unbound.get_config(session, server.id)
    if cfg is not None and op.get("kind") in ENDING and op.get("outcome") == "done" and cfg.managed:
        cfg.managed = False
        cfg.state = "unknown"
        cfg.desired = None
        cfg.desired_hash = None
        cfg.install = None
        state = _state(cfg)
        state["ended"] = {"kind": op["kind"], "at": utcnow().isoformat(), "by": op.get("approved_by"), "operation": op["id"]}
        _note(state, "ended", op["kind"], "agent", "the manager no longer manages an Unbound on this server")
        _save(session, cfg, state)
    try:
        await unbound.discover(session, server, "lifecycle")
    except unbound.TooSoon:
        pass
    except Exception:  # noqa: BLE001 - the operation is already recorded
        logger.exception("observation after an Unbound lifecycle action on server %s failed", server.id)


async def poll_agent(session: Session, agent_id: int) -> None:
    """Settles an open action by READING the agent's record. Never starts anything."""
    for server in session.exec(select(Server).where(Server.agent_id == agent_id)).all():
        try:
            cfg = unbound.get_config(session, server.id)
            for o in list(_state(cfg).get("operations") or []) if cfg else []:
                if not o.get("outcome"):
                    await reconcile_op(session, server, o["id"])
        except Exception:  # noqa: BLE001
            logger.exception("lifecycle check for server %s failed", server.id)


# --------------------------------------------------------------------------- #
def view(session: Session, server: Server) -> dict:
    cfg = unbound.get_config(session, server.id)
    state = (cfg.life or {}) if cfg else {}
    why = refusal(session, server)
    ops = list(reversed(state.get("operations") or []))
    return {
        "server_id": server.id,
        "available": why is None,
        "refusal": why, "refusal_text": REFUSAL_TEXT.get(why) if why else None,
        "capability": CAP_LIFE,
        "facts": state.get("facts"), "facts_at": state.get("facts_at"), "check": state.get("check"),
        "preview": state.get("preview"),
        "withdrawn": withdrawn(cfg), "withdrawn_info": ((cfg.install or {}).get("withdrawn") if cfg else None),
        "blockers": blockers(cfg) if cfg else [],
        "open_operation": next((o for o in ops if not o.get("outcome")), None),
        "operations": ops, "history": list(reversed(state.get("history") or [])), "ended": state.get("ended"),
        "confirm_phrase": CONFIRM_UNINSTALL,
    }
