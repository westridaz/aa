"""The DoH readiness probe's identity and its AdGuard Home exclusions (R6.2.7). See app.health_identity."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel
from sqlmodel import select

from .. import audit, health_identity
from ..deps import CurrentUser, SessionDep, cap_dep
from ..models import Agent, Server, Zone
from ..sync import PushRequest, sync_manager

RequireCap = cap_dep("load_balancers")
router = APIRouter(prefix="/api/health-identity", tags=["health-identity"])

REASONS = {
    "conflict": "An operator-created client already uses this identifier or name; it was not touched.",
    "blocked": "AdGuard Home's access lists would refuse the identified probe; they were not changed.",
    "error": "The managed client could not be verified on AdGuard Home.",
}


class SettingsIn(BaseModel):
    enabled: bool | None = None
    exclude_querylog: bool | None = None
    exclude_statistics: bool | None = None


def _view(session, settings: dict) -> dict:
    servers = []
    for s in session.exec(select(Server).where(Server.agent_id != None).order_by(Server.name)).all():  # noqa: E711
        z = session.get(Zone, s.zone_id) if s.zone_id else None
        st = health_identity.get_status(session, s.id)
        agent = session.get(Agent, s.agent_id)
        probe = (((agent.encrypted_state or {}).get("dohgateway") or {}).get("probe") or {}) if agent else {}
        if not st and not probe:
            continue
        servers.append({"server_id": s.id, "name": s.name, "zone": z.name if z else "", "status": st or {},
                        "agent": {"identity": probe.get("identity"), "client_id": probe.get("client_id"),
                                  "interval_seconds": probe.get("interval_seconds")}})
    return {"settings": settings, "client_id": health_identity.PROBE_CLIENT_ID, "client_name": health_identity.PROBE_CLIENT_NAME,
            "interval_seconds": health_identity.PROBE_INTERVAL_SECONDS, "servers": servers}


@router.get("")
def read(_: CurrentUser, session: SessionDep):
    return _view(session, health_identity.get_settings(session))


@router.put("")
async def change(payload: SettingsIn, user: RequireCap, session: SessionDep, request: Request):
    changes = payload.model_dump(exclude_none=True)
    if not changes:
        raise HTTPException(status_code=422, detail="Nothing to change")
    new = health_identity.set_settings(session, changes)
    audit.record(user.username, "health_identity.settings", "health-check identity",
                 " ".join(f"{k}={v}" for k, v in new.items()), request)
    ids = {s.id for s in session.exec(select(Server).where(Server.agent_id != None)).all()}  # noqa: E711
    out = _view(session, new)
    session.close()
    if ids:
        sync_manager.request(PushRequest(server_ids=ids, hosts=True, include_offline=True, force=True))
    return out
