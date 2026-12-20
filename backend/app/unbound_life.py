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

import asyncio
import ipaddress
import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import update
from sqlmodel import Session, select

from . import unbound, unbound_upstream
from .agent_client import AgentClient, AgentError
from .capabilities import agent_capabilities
from .models import Agent, Server, UnboundConfig, utcnow
from .unbound_upstream import QUIET_MIN_READS, QUIET_SECONDS, QUIET_SPREAD
from .pki import spec_hash
from .unbound_install import CAP_INSTALL, is_load_balancer

logger = logging.getLogger("adguard_admin.unbound_life")

CAP_LIFE = "resolver.unbound.lifecycle.v1"
KINDS = ("update", "release", "remove_config", "uninstall")
ENDING = ("release", "remove_config", "uninstall")
CONFIRM_UNINSTALL = "uninstall unbound"
MAX_OPS = 30
_OPID = re.compile(r"^[A-Za-z0-9-]{8,64}$")
DOT_PORT = 8535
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


class Doc:
    """The lifecycle document as one request read it, with the revision it was read at (taken before the request's first await). Every save is a
    compare-and-set on that revision: whatever else changed the document while the request waited makes the save lose, nothing is overwritten
    and the request is refused. After a successful save the revision moves on."""

    def __init__(self, session: Session, server_id: int):
        self.session = session
        cfg = _cfg(session, server_id)
        self.id = cfg.id
        self.rev = int(cfg.life_rev or 0)
        self.state = _state(cfg)

    def save(self) -> None:
        res = self.session.execute(update(UnboundConfig).where(UnboundConfig.id == self.id, UnboundConfig.life_rev == self.rev)
                                   .values(life=self.state, life_rev=self.rev + 1, updated_at=utcnow()))
        if res.rowcount != 1:
            self.session.rollback()
            raise Stale("Another lifecycle change was made at the same moment. Nothing was changed; look at the current state and try again.")
        self.session.commit()
        self.rev += 1


_LOCKS: dict[int, asyncio.Lock] = {}


def _lock(server_id: int) -> asyncio.Lock:
    return _LOCKS.setdefault(server_id, asyncio.Lock())


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _age(ts: Any) -> float | None:
    if not ts:
        return None
    try:
        t = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return (_now() - t).total_seconds()


def _update_op(session: Session, server: Server, op: dict, note: tuple[str, str, str, str] | None = None) -> None:
    """Writes one operation record into the document by compare-and-set, re-reading and retrying when the document moved for an unrelated reason
    (another record settled, a history line). The record itself is only ever written by the code that owns this operation id."""
    for _ in range(5):
        doc = Doc(session, server.id)
        doc.state["operations"] = [op if o["id"] == op["id"] else o for o in doc.state.get("operations") or []]
        if note:
            _note(doc.state, *note[:3], note[3] if len(note) > 3 else "")
        try:
            doc.save()
            return
        except Stale:
            continue
    raise Stale("The operation record could not be saved because the document kept changing; its outcome is still read from the agent.")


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


def withdrawal_requested(cfg: UnboundConfig | None) -> bool:
    return bool(((cfg.life if cfg else None) or {}).get("withdrawal"))


def withdrawal_confirmed(cfg: UnboundConfig | None) -> bool:
    w = ((cfg.life if cfg else None) or {}).get("withdrawal") or {}
    return bool(w.get("confirmed"))


# --------------------------------------------------------------------------- #
# What AdGuard Home really uses (read from AdGuard Home, never assumed)
# --------------------------------------------------------------------------- #
_DOMAIN_PREFIX = re.compile(r"^(\[/[^\]]*/\])+")
_SCHEMES = ("tls://", "https://", "quic://", "h3://", "tcp://", "udp://")
_UPSTREAM_KEYS = ("upstream_dns", "bootstrap_dns", "fallback_dns", "local_ptr_upstreams")


def _split(entry: str) -> tuple[str, int | None, str]:
    """(host, port or None, scheme) of one AdGuard Home upstream line; domain-specific prefixes ([/example.com/]) are dropped."""
    e = _DOMAIN_PREFIX.sub("", entry.strip()).strip()
    scheme = ""
    for sc in _SCHEMES:
        if e.lower().startswith(sc):
            scheme, e = sc[:-3], e[len(sc):]
            break
    e = e.split("/", 1)[0] if scheme in ("", "tls", "tcp", "udp", "quic") else e.split("/", 1)[0]
    if e.startswith("["):
        host, _, rest = e[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else None
        return host.lower(), port, scheme
    if e.count(":") == 1:
        host, _, p = e.partition(":")
        return host.lower(), int(p) if p.isdigit() else None, scheme
    return e.lower(), None, scheme


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def judge_upstreams(info: Any, cfg: UnboundConfig) -> list[str]:
    """The reasons AdGuard Home's ACTUAL configuration stops an installation from ending. Anything unreadable, unparsable or not
    conclusive is itself a reason: the absence of evidence is never read as the absence of use."""
    if not isinstance(info, dict):
        return ["AdGuard Home's configuration could not be read, so its upstreams are not known."]
    if not isinstance(info.get("upstream_dns"), list):
        return ["AdGuard Home did not report its upstream list, so its upstreams are not known."]
    why: list[str] = []
    if str(info.get("upstream_dns_file") or "").strip():
        why.append("AdGuard Home takes its upstreams from a file, which this release does not read; its upstreams are not known.")
    settings = ((cfg.install or {}).get("intent") or {}).get("settings") or {}
    plain = int(settings.get("port") or 5335)
    tls_name = str(((cfg.dot or {}).get("tls_name")) or "").strip().lower()
    ours = {str(x).strip() for x in ((cfg.upstream or {}).get("entries") or [])}
    for key in _UPSTREAM_KEYS:
        raw = info.get(key)
        if raw is None:
            continue
        if not isinstance(raw, list) or any(not isinstance(x, str) for x in raw):
            why.append(f"AdGuard Home returned {key} in a form this release does not understand; its upstreams are not known.")
            continue
        for entry in raw:
            e = entry.strip()
            if not e:
                continue
            if e.lower().startswith("sdns://"):
                why.append(f"AdGuard Home uses a DNS stamp in {key}, which cannot be read here; whether it reaches this Unbound is not known.")
                continue
            if e in ours:
                why.append(f"AdGuard Home uses {e} ({key}), an address this manager set for this Unbound.")
                continue
            host, port, scheme = _split(e)
            if not host:
                why.append(f"AdGuard Home has an entry in {key} that cannot be read; its upstreams are not known.")
            elif _is_loopback(host) and (port in (plain, DOT_PORT) or (port is None and scheme == "tls")):
                why.append(f"AdGuard Home uses {e} ({key}), which is this Unbound.")
            elif tls_name and host == tls_name:
                why.append(f"AdGuard Home uses {e} ({key}), the DNS-over-TLS name of this Unbound.")
    return why


async def adguard_evidence(session: Session, server: Server, cfg: UnboundConfig) -> list[str]:
    """Reads AdGuard Home now. Refusal reasons; empty only when the evidence was read and shows no use of this Unbound."""
    try:
        client = unbound_upstream._client(server)
        info = await client.dns_info()
    except Exception as exc:  # noqa: BLE001 - any failure means the evidence is unavailable
        return [f"AdGuard Home could not be read ({type(exc).__name__}), so it is not known whether it still uses this Unbound."]
    return judge_upstreams(info, cfg)


# --------------------------------------------------------------------------- #
# Reading
# --------------------------------------------------------------------------- #
async def refresh(session: Session, server: Server) -> dict:
    agent = _agent(session, server)
    doc = Doc(session, server.id)
    url = agent.url
    session.commit()
    try:
        async with AgentClient(url, timeout=60.0) as client:
            raw = await client.unbound_life("facts")
    except AgentError as exc:
        raise Invalid(f"The agent could not be asked: {_detail(exc)}")
    doc.state["facts"] = raw.get("facts")
    doc.state["facts_at"] = raw.get("checked_at")
    doc.save()
    return view(session, server)


async def check_updates(session: Session, server: Server, refresh_index: bool, actor: str) -> dict:
    """The update check. The package index is refreshed only when the operator asks for it; no package changes."""
    agent = _agent(session, server)
    doc = Doc(session, server.id)
    url = agent.url
    session.commit()
    try:
        async with AgentClient(url, timeout=ACTION_TIMEOUT) as client:
            raw = await client.unbound_life("check-updates", {"refresh": bool(refresh_index)})
    except AgentError as exc:
        raise Invalid(f"The update check failed: {_detail(exc)}")
    state = doc.state
    state.update(facts=raw.get("facts"), facts_at=raw.get("checked_at"), check={"note": raw.get("note"), "refreshed": bool(raw.get("refreshed")), "at": raw.get("checked_at"), "by": actor})
    state.pop("preview", None) if refresh_index else None  # a refreshed index can change the plan
    _note(state, "check-updates", "refreshed" if refresh_index else "read", actor)
    doc.save()
    return view(session, server)


async def preview(session: Session, server: Server, kind: str, actor: str) -> dict:
    if kind not in KINDS:
        raise Invalid("Unknown action.")
    agent = _agent(session, server)
    doc = Doc(session, server.id)
    cfg = _cfg(session, server.id)
    url = agent.url
    session.commit()
    try:
        async with AgentClient(url, timeout=ACTION_TIMEOUT) as client:
            pv = await client.unbound_life("preview", {"kind": kind})
    except AgentError as exc:
        raise Invalid(f"The agent could not make a preview: {_detail(exc)}")
    local: list[str] = []
    if kind in ENDING:
        cfg = _cfg(session, server.id)
        local = blockers(cfg)
        local += await adguard_evidence(session, server, cfg)
        if not withdrawal_confirmed(cfg):
            local.append("Turn the managed Unbound off in the desired state first, and wait until the agent confirms it (otherwise the next pass would install it again).")
    pv = dict(pv)
    pv["manager_refusals"] = local
    pv["allowed"] = bool(pv.get("allowed")) and not local
    doc.state["preview"] = {"kind": kind, "response": pv, "at": utcnow().isoformat(), "by": actor}
    _note(doc.state, "preview", kind, actor)
    doc.save()
    return view(session, server)


def cancel_preview(session: Session, server: Server, actor: str) -> dict:
    doc = Doc(session, server.id)
    if doc.state.pop("preview", None) is not None:
        _note(doc.state, "preview_cancel", "ok", actor)
        doc.save()
    return view(session, server)


# --------------------------------------------------------------------------- #
# Desired state: the explicit step before an installation ends
# --------------------------------------------------------------------------- #
async def _agent_holds_off(client: AgentClient, want: str) -> bool:
    status = await client.get_role("unbound")
    return isinstance(status, dict) and status.get("desired_hash") == want


OFF_SPEC = {"enabled": False, "requires": [CAP_INSTALL]}


async def withdraw(session: Session, server: Server, actor: str) -> dict:
    """Turn the managed Unbound off in the desired state. Nothing is removed: the agent keeps Unbound running and refuses to end it by itself.

    Two different facts are kept apart: the operator REQUESTED the withdrawal (the manager stops sending the managed specification at once) and the
    AGENT CONFIRMED it (its own record shows the 'off' specification as held). Only the second one allows an ending action."""
    async with _lock(server.id):
        agent = _agent(session, server)
        doc = Doc(session, server.id)
        cfg = _cfg(session, server.id)
        why = blockers(cfg)
        if why:
            raise Invalid(" ".join(why))
        if any(not o.get("outcome") for o in doc.state.get("operations") or []):
            raise Invalid("An action is still running; wait for its outcome.")
        want = spec_hash(OFF_SPEC)
        url = agent.url
        doc.state["withdrawal"] = {"requested": {"by": actor, "at": utcnow().isoformat()}, "confirmed": None}
        _note(doc.state, "withdraw", "requested", actor, "the managed Unbound is no longer sent to the agent; not yet confirmed by the agent")
        doc.save()  # requested first: from here on the managed specification is not sent again, whatever happens next
        try:
            async with AgentClient(url, timeout=30.0) as client:
                ack = await client.put_role("unbound", OFF_SPEC)
                if not isinstance(ack, dict) or ack.get("accepted") is not True or ack.get("hash") != want:
                    raise Invalid("The agent's acknowledgement did not match what was sent; the withdrawal is requested but not confirmed.")
                held = await _agent_holds_off(client, want)
        except AgentError as exc:
            raise Invalid(f"The agent could not be told: {_detail(exc)}. The withdrawal is requested but not confirmed.")
        if not held:
            raise Invalid("The agent does not hold the 'off' desired state yet. The withdrawal is requested but not confirmed.")
        doc = Doc(session, server.id)
        w = dict(doc.state.get("withdrawal") or {})
        if not w.get("requested"):
            raise Stale("The withdrawal was cancelled while the agent was being asked.")
        w["confirmed"] = {"at": utcnow().isoformat(), "hash": want}
        doc.state["withdrawal"] = w
        _note(doc.state, "withdraw", "confirmed", "agent", "the agent holds the 'off' desired state; nothing was removed")
        doc.save()
    return view(session, server)


async def resume(session: Session, server: Server, actor: str) -> dict:
    """Undo `withdraw` before an ending action ran: the install pass sends the managed specification again."""
    async with _lock(server.id):
        doc = Doc(session, server.id)
        if not doc.state.get("withdrawal"):
            raise Invalid("The managed Unbound is not turned off in the desired state.")
        if any(not o.get("outcome") for o in doc.state.get("operations") or []):
            raise Invalid("An action is still running; wait for its outcome.")
        doc.state.pop("withdrawal", None)
        _note(doc.state, "resume", "ok", actor)
        doc.save()
    return view(session, server)


# --------------------------------------------------------------------------- #
# Apply
# --------------------------------------------------------------------------- #
async def apply(session: Session, server: Server, preview_hash: str, confirm: str | None, actor: str) -> dict:
    async with _lock(server.id):
        return await _apply(session, server, preview_hash, confirm, actor)


async def _apply(session: Session, server: Server, preview_hash: str, confirm: str | None, actor: str) -> dict:
    agent = _agent(session, server)
    doc = Doc(session, server.id)  # the revision every later decision rests on
    cfg = _cfg(session, server.id)
    state = doc.state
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
    url = agent.url
    if kind in ENDING:
        if blockers(cfg):
            raise Invalid(" ".join(blockers(cfg)))
        if not withdrawal_requested(cfg):
            raise Invalid("Turn the managed Unbound off in the desired state first.")
        # Fresh evidence, taken now: what the agent holds, and what AdGuard Home uses, not what the preview saw.
        try:
            async with AgentClient(url, timeout=30.0) as client:
                held = await _agent_holds_off(client, spec_hash(OFF_SPEC))
        except AgentError as exc:
            raise Invalid(f"The agent could not be asked whether it holds the 'off' state: {_detail(exc)}. Nothing was changed.")
        if not held:
            raise Invalid("The agent does not confirm the 'off' desired state (the withdrawal is requested, not confirmed). Nothing was changed.")
        gone = await adguard_evidence(session, server, cfg)
        if gone:
            raise Invalid(" ".join(gone) + " Nothing was changed.")
    if kind == "uninstall" and (confirm or "") != CONFIRM_UNINSTALL:
        raise Invalid(f"Type “{CONFIRM_UNINSTALL}” to confirm.")
    op_id = str(uuid.uuid4())
    body = {"operation_id": op_id, "kind": kind, "preview_hash": pv["hash"], "confirm": confirm or "", "approved_by": actor[:80]}
    now = utcnow().isoformat()
    op = {"id": op_id, "kind": kind, "preview_hash": pv["hash"], "approved_by": actor, "approved_at": now, "outcome": "", "phase": "approved",
          "sent": False, "sent_at": None, "detail": "", "packages": pv.get("packages") or [], "package_rollback": pv.get("package_rollback"), "rollback": None,
          "notes": [], "missing": [], "updated_at": now}
    state["operations"] = [*(state.get("operations") or []), op][-MAX_OPS:]
    state.pop("preview", None)
    _note(state, "approve", kind, actor, f"preview {pv['hash'][:12]}")
    # The slot is claimed by compare-and-set BEFORE anything is sent: of two approvals made at the same moment only one gets here.
    doc.save()
    op["sent_at"] = utcnow().isoformat()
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
            # The start may have reached the agent. The request is never sent again; the agent's own record is read, and a missing record is not proof.
            op["sent"] = True
            op["ambiguous"] = True
            op["notes"] = ["The agent did not answer the start request, so it is not known whether the action started. It is not sent again; the agent's record is read."]
    op["updated_at"] = utcnow().isoformat()
    _update_op(session, server, op, ("apply", op["outcome"] or ("ambiguous" if op.get("ambiguous") else "started"), actor, op.get("detail", "")))
    if op["outcome"] == "stale":
        raise Stale(op["detail"])
    if op["outcome"] == "refused":
        raise Invalid(op["detail"])
    if op["outcome"]:
        await _after_outcome(session, server, op)
    return view(session, server)


def _merge(op: dict, rec: dict) -> None:
    """Take the agent's record. Only known fields are kept."""
    for k in ("phase", "outcome", "detail", "rollback", "packages", "backup_dir", "started_at", "ended_at", "inventory", "package_files", "record_problem"):
        if k in rec and rec[k] is not None:
            op[k] = rec[k]


def _quiet(op: dict) -> bool:
    """A missing record is not proof that an action never started: the start request may still arrive late. It is read as 'did not start' only
    after the same quiet conditions C5 uses for a lost write: enough time since the send, enough separate reads, and a spread between them."""
    miss = [m for m in op.get("missing") or [] if _age(m) is not None]
    if len(miss) < QUIET_MIN_READS:
        return False
    since = _age(op.get("sent_at") or op.get("approved_at")) or 0
    spread = (_age(miss[0]) or 0) - (_age(miss[-1]) or 0)
    return since >= QUIET_SECONDS and spread >= QUIET_SPREAD


async def reconcile_op(session: Session, server: Server, op_id: str) -> dict:
    if not _OPID.match(op_id or ""):
        raise Invalid("Not an operation id.")
    agent = session.get(Agent, server.agent_id) if server.agent_id else None
    cfg = unbound.get_config(session, server.id)
    if agent is None or cfg is None:
        raise Invalid("There is no such operation.")
    op = next((dict(o) for o in _state(cfg).get("operations") or [] if o["id"] == op_id), None)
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
        op.pop("ambiguous", None)
        op["missing"] = []
        op["notes"] = []
    except AgentError as exc:
        if exc.status_code == 404 and op.get("sent"):
            op["missing"] = [*(op.get("missing") or []), utcnow().isoformat()][-10:]
            if _quiet(op):
                op.update(outcome="not_started", late_start_possible=True,
                          detail=f"The agent has had no record of this action for {int(_age(op.get('sent_at') or op.get('approved_at')) or 0)} seconds over {len(op['missing'])} reads. "
                                 "That is not proof: a start request that was lost on the way can still arrive late. Check the package state of the host before trusting this.")
            else:
                op["notes"] = ["The agent has no record of this action yet. That does not prove it never began; the question stays open until the quiet period has passed."]
        else:
            op.setdefault("unreachable_since", utcnow().isoformat())
            op["notes"] = ["The agent could not be asked yet; the outcome is not known and nothing is assumed."]
    op["updated_at"] = utcnow().isoformat()
    _update_op(session, server, op, ("outcome", op["outcome"], "agent", op.get("detail", "")) if op.get("outcome") else None)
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
        session.add(cfg)
        session.commit()
        for _ in range(5):
            doc = Doc(session, server.id)
            doc.state["ended"] = {"kind": op["kind"], "at": utcnow().isoformat(), "by": op.get("approved_by"), "operation": op["id"]}
            doc.state.pop("withdrawal", None)
            _note(doc.state, "ended", op["kind"], "agent", "the manager no longer manages an Unbound on this server")
            try:
                doc.save()
                break
            except Stale:
                continue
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
        "withdrawn": withdrawal_confirmed(cfg), "withdrawal_requested": withdrawal_requested(cfg),
        "withdrawal": state.get("withdrawal"),
        "withdrawn_info": ((state.get("withdrawal") or {}).get("confirmed") or (state.get("withdrawal") or {}).get("requested")),
        "blockers": blockers(cfg) if cfg else [],
        "open_operation": next((o for o in ops if not o.get("outcome")), None),
        "operations": ops, "history": list(reversed(state.get("history") or [])), "ended": state.get("ended"),
        "confirm_phrase": CONFIRM_UNINSTALL,
    }
