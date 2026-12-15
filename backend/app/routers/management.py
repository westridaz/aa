"""AdGuard Home administration access settings (R6.2.4). See app.management for the design.

Reading needs a login; changing needs the same permission as the rest of the load-balancer setup. A setting here
records what the operator wants; the host applies it on the next reconcile and the response reports what the agent
actually runs (never "applied" because it was saved).
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from .. import audit, management
from ..deps import CurrentUser, SessionDep, cap_dep
from ..models import Server, Zone

RequireCap = cap_dep("load_balancers")
router = APIRouter(prefix="/api/management", tags=["management"])


class ServerIn(BaseModel):
    enabled: bool = False
    port: int | None = None
    scheme: str = "http"
    trusted: list[str] = []


class ZoneIn(BaseModel):
    enabled: bool = False
    port: int | None = None
    hop_port: int | None = None
    server_id: int | None = None
    failover: bool = False
    trusted: list[str] = []


def view(session, zone: Zone) -> dict:
    return {"zone_id": zone.id, "servers": [management.server_view(session, s) for s in management.zone_backends(session, zone)],
            "vip": management.zone_view(session, zone)}


@router.get("/zones/{zone_id}")
def zone_management(zone_id: int, _: CurrentUser, session: SessionDep):
    zone = session.get(Zone, zone_id)
    if zone is None:
        raise HTTPException(404, "Zone not found")
    return view(session, zone)


@router.put("/servers/{server_id}")
def put_server(server_id: int, payload: ServerIn, request: Request, user: RequireCap, session: SessionDep):
    s = session.get(Server, server_id)
    if s is None:
        raise HTTPException(404, "Server not found")
    try:
        port, scheme, nets = management.validate_server(session, s, enabled=payload.enabled, port=payload.port,
                                                        scheme=payload.scheme, trusted=payload.trusted)
    except management.ManagementError as exc:
        raise HTTPException(422, str(exc)) from None
    s.mgmt_lan_enabled, s.mgmt_lan_port, s.mgmt_lan_scheme, s.mgmt_lan_trusted = payload.enabled, port, scheme, nets
    session.add(s)
    session.commit()
    audit.record(user.username, "management.server", s.name, f"enabled={payload.enabled} port={port} scheme={scheme} trusted={','.join(nets)}", request)
    return management.server_view(session, s)


@router.put("/zones/{zone_id}")
def put_zone(zone_id: int, payload: ZoneIn, request: Request, user: RequireCap, session: SessionDep):
    zone = session.get(Zone, zone_id)
    if zone is None:
        raise HTTPException(404, "Zone not found")
    try:
        port, hop, sid, nets = management.validate_zone(session, zone, enabled=payload.enabled, port=payload.port,
                                                        hop_port=payload.hop_port, server_id=payload.server_id, trusted=payload.trusted)
    except management.ManagementError as exc:
        raise HTTPException(422, str(exc)) from None
    zone.mgmt_vip_enabled, zone.mgmt_vip_port, zone.mgmt_hop_port = payload.enabled, port, hop
    zone.mgmt_vip_server_id, zone.mgmt_vip_failover, zone.mgmt_vip_trusted = sid, payload.failover, nets
    session.add(zone)
    session.commit()
    audit.record(user.username, "management.zone", zone.name, f"enabled={payload.enabled} port={port} hop={hop} backend={sid} failover={payload.failover} trusted={','.join(nets)}", request)
    return management.zone_view(session, zone)
