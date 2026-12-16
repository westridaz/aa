"""AdGuard Home administration access settings (R6.2.4). See app.management for the design.

Reading needs a login; changing needs the same permission as the rest of the load-balancer setup. A setting here
records what the operator wants; the host applies it on the next reconcile and the response reports what the agent
actually runs (never "applied" because it was saved).
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel

from .. import audit, mgmt_pki, management
from ..deps import CurrentUser, SessionDep, cap_dep
from ..models import Server, Zone

RequireCap = cap_dep("load_balancers")
router = APIRouter(prefix="/api/management", tags=["management"])


class ServerIn(BaseModel):
    enabled: bool = False
    port: int | None = None
    scheme: str = "http"
    trusted: list[str] = []
    redirect_port: int | None = None


class ZoneIn(BaseModel):
    enabled: bool = False
    port: int | None = None
    hop_port: int | None = None
    server_id: int | None = None
    failover: bool = False
    trusted: list[str] = []
    scheme: str = "http"
    hop_secure: bool = False
    redirect_port: int | None = None


@router.get("/ca")
def management_ca(_: CurrentUser, session: SessionDep):
    """The management CA's PUBLIC certificate and fingerprint, so an operator can choose to trust it. Never a key."""
    return mgmt_pki.public_ca(session, "management")


@router.get("/ca.crt")
def management_ca_download(user: CurrentUser, session: SessionDep, request: Request):
    ca = mgmt_pki.public_ca(session, "management")
    audit.record(user.username, "management.ca.download", "management CA", f"fingerprint={ca['fingerprint']}", request)
    return Response(ca["pem"], media_type="application/x-x509-ca-cert",
                    headers={"Content-Disposition": 'attachment; filename="adguard-admin-management-ca.crt"', "Cache-Control": "no-store"})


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
    try:
        redirect = management.validate_server_extras(session, s, enabled=payload.enabled, scheme=scheme, redirect_port=payload.redirect_port, port=port)
    except management.ManagementError as exc:
        raise HTTPException(422, str(exc)) from None
    s.mgmt_lan_enabled, s.mgmt_lan_port, s.mgmt_lan_scheme, s.mgmt_lan_trusted = payload.enabled, port, scheme, nets
    s.mgmt_lan_redirect_port = redirect
    session.add(s)
    session.commit()
    audit.record(user.username, "management.server", s.name, f"enabled={payload.enabled} port={port} scheme={scheme} redirect={redirect} trusted={','.join(nets)}", request)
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
    try:
        scheme, secure, redirect = management.validate_zone_extras(session, zone, enabled=payload.enabled, scheme=payload.scheme,
                                                                   hop_secure=payload.hop_secure, redirect_port=payload.redirect_port,
                                                                   port=port, hop_port=hop)
    except management.ManagementError as exc:
        raise HTTPException(422, str(exc)) from None
    zone.mgmt_vip_enabled, zone.mgmt_vip_port, zone.mgmt_hop_port = payload.enabled, port, hop
    zone.mgmt_vip_server_id, zone.mgmt_vip_failover, zone.mgmt_vip_trusted = sid, payload.failover, nets
    zone.mgmt_vip_scheme, zone.mgmt_hop_secure, zone.mgmt_vip_redirect_port = scheme, secure, redirect
    session.add(zone)
    session.commit()
    audit.record(user.username, "management.zone", zone.name, f"enabled={payload.enabled} port={port} hop={hop} backend={sid} failover={payload.failover} scheme={scheme} secure_hop={secure} redirect={redirect} trusted={','.join(nets)}", request)
    return management.zone_view(session, zone)
