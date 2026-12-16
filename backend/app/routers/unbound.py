"""Read-only Unbound discovery for agent-managed DNS servers (R6.3 C1). See app.unbound.

There is deliberately no route that changes configuration: no PUT, PATCH or DELETE, and no adopt, install or apply action. The
only POST is `discover`, which asks the agent to look and records what it saw.
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from sqlmodel import select

from .. import audit, unbound
from ..capabilities import agent_capabilities
from ..deps import CurrentUser, SessionDep, cap_dep
from ..models import Agent, Server, UnboundObservation

RequireCap = cap_dep("servers")
router = APIRouter(prefix="/api/servers/{server_id}/unbound", tags=["unbound"])


def _server(session, server_id: int) -> Server:
    s = session.get(Server, server_id)
    if not s:
        raise HTTPException(status_code=404, detail="Server not found")
    return s


def _meta(row: UnboundObservation | None) -> dict | None:
    if row is None:
        return None
    return {"id": row.id, "observed_at": row.observed_at, "ok": row.ok, "state": row.state, "reason": row.reason, "error": row.error,
            "discovery_hash": row.discovery_hash, "agent_version": row.agent_version, "actor": row.actor}


def _view(session, server: Server) -> dict:
    cfg = unbound.get_config(session, server.id)
    last = unbound.latest(session, server.id)
    ok = unbound.latest(session, server.id, ok_only=True)
    agent = session.get(Agent, server.agent_id) if server.agent_id else None
    caps = agent_capabilities(agent.info) if agent else set()
    payload = ok.payload if ok else None
    host = (payload or {}).get("host") or {}
    return {
        "server_id": server.id,
        "agent_managed": server.agent_id is not None,
        "mode": "read_only",
        # What the interface may offer. Everything beyond discovery is a later checkpoint and is false here, not hidden.
        "actions": {"discover": server.agent_id is not None, "adopt": False, "install": False, "apply": False, "restart": False},
        "config": {"state": cfg.state if cfg else "unknown", "managed": cfg.managed if cfg else False, "desired": cfg.desired if cfg else None,
                   "desired_hash": cfg.desired_hash if cfg else None, "observed_hash": cfg.observed_hash if cfg else None,
                   "last_observed_at": cfg.last_observed_at if cfg else None},
        "capability": {"name": unbound.CAP_UNBOUND_DISCOVERY,
                       "status": "unknown" if not agent or agent.info is None else ("listed" if unbound.CAP_UNBOUND_DISCOVERY in caps else "not_listed"),
                       "agent_version": agent.version if agent else None, "agent_last_seen": agent.last_seen if agent else None},
        "latest": _meta(last),
        "observation": payload,
        "observation_meta": _meta(ok),
        "support": unbound.support_for(host.get("os_id", ""), host.get("version_id", ""), host.get("arch", "")) if payload else None,
    }


@router.get("")
def read(server_id: int, _: CurrentUser, session: SessionDep):
    return _view(session, _server(session, server_id))


@router.get("/preview")
def preview(server_id: int, _: CurrentUser, session: SessionDep):
    server = _server(session, server_id)
    return unbound.preview(unbound.get_config(session, server.id), unbound.latest(session, server.id, ok_only=True))


@router.get("/observations")
def history(server_id: int, _: CurrentUser, session: SessionDep):
    _server(session, server_id)
    rows = session.exec(select(UnboundObservation).where(UnboundObservation.server_id == server_id)
                        .order_by(UnboundObservation.id.desc()).limit(unbound.KEEP_OBSERVATIONS)).all()
    return [_meta(r) for r in rows]


@router.post("/discover")
async def discover(server_id: int, user: RequireCap, session: SessionDep, request: Request):
    server = _server(session, server_id)
    if server.agent_id is None:
        raise HTTPException(status_code=409, detail="This server is not managed by an agent, so Unbound cannot be observed")
    try:
        row = await unbound.discover(session, server, user.username)
    except unbound.TooSoon:
        raise HTTPException(status_code=429, detail="A discovery just ran for this server; wait a few seconds")
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    audit.record(user.username, "unbound.discover", server.name, f"state={row.state} ok={row.ok} reason={row.reason} hash={(row.discovery_hash or '')[:12]}", request)
    session.expire_all()
    return _view(session, _server(session, server_id))
