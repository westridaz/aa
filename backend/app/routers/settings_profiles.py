"""Settings profiles: what to enforce on servers, globally, per zone or per server."""
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from sqlmodel import select

from ..adguard_client import AdGuardClient, AdGuardError
from ..certs import verify_for
from ..deps import CurrentUser, cap_dep, SessionDep
from ..models import ConfigScope, Server, SettingsProfile, Zone, utcnow
from ..security import decrypt_secret
from ..settings_profile import effective_with_sources, schema, validate_values
from ..sync_settings import read_settings

RequireCap = cap_dep("settings")

router = APIRouter(prefix="/api/settings", tags=["settings"])


class ProfileRead(BaseModel):
    id: Optional[int]
    scope: ConfigScope
    zone_id: Optional[int]
    server_id: Optional[int]
    values: dict
    updated_at: Optional[datetime] = None


class ProfileWrite(BaseModel):
    scope: ConfigScope
    zone_id: Optional[int] = None
    server_id: Optional[int] = None
    values: dict


def _find(session, scope: ConfigScope, zone_id, server_id) -> SettingsProfile | None:
    stmt = select(SettingsProfile).where(SettingsProfile.scope == scope)
    if scope == ConfigScope.zone:
        stmt = stmt.where(SettingsProfile.zone_id == zone_id)
    elif scope == ConfigScope.server:
        stmt = stmt.where(SettingsProfile.server_id == server_id)
    return session.exec(stmt).first()


@router.get("/schema")
def get_schema(_: CurrentUser) -> list[dict]:
    """Every syncable setting, grouped into the sections the settings page shows."""
    return schema()


@router.get("/profiles", response_model=list[ProfileRead])
def list_profiles(_: CurrentUser, session: SessionDep):
    return session.exec(select(SettingsProfile)).all()


@router.put("/profiles", response_model=ProfileRead)
def put_profile(payload: ProfileWrite, _: RequireCap, session: SessionDep):
    """Save the settings for one level. Saving no settings removes the profile."""
    zone_id, server_id = payload.zone_id, payload.server_id
    if payload.scope == ConfigScope.zone:
        if zone_id is None or not session.get(Zone, zone_id):
            raise HTTPException(status_code=400, detail="choose an existing zone")
        server_id = None
    elif payload.scope == ConfigScope.server:
        if server_id is None or not session.get(Server, server_id):
            raise HTTPException(status_code=400, detail="choose an existing server")
        zone_id = None
    else:
        zone_id = server_id = None
    try:
        values = validate_values(payload.values)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    row = _find(session, payload.scope, zone_id, server_id)
    if not values:
        if row is not None:
            session.delete(row)
            session.commit()
        return ProfileRead(id=None, scope=payload.scope, zone_id=zone_id, server_id=server_id, values={})
    if row is None:
        row = SettingsProfile(scope=payload.scope, zone_id=zone_id, server_id=server_id)
    row.values = values
    row.updated_at = utcnow()
    session.add(row)
    session.commit()
    session.refresh(row)
    return row


@router.get("/effective/{server_id}")
def effective(server_id: int, _: CurrentUser, session: SessionDep) -> dict:
    """What a server is held to, and which level each setting comes from."""
    server = session.get(Server, server_id)
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")
    return {
        "manage_settings": server.manage_settings,
        "manage_clients": server.manage_clients,
        "manage_dhcp": server.manage_dhcp,
        "settings": effective_with_sources(session, server),
    }


@router.post("/read/{server_id}")
async def read_from_server(server_id: int, _: RequireCap, session: SessionDep) -> dict:
    """Read a server's current settings, to start a profile from it. Saves nothing."""
    server = session.get(Server, server_id)
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")
    client = AdGuardClient(
        server.url, server.username, decrypt_secret(server.password_enc), verify=verify_for(server.tls_cert))
    try:
        values, problems = await read_settings(client, include_dhcp=True)
    except AdGuardError as exc:
        raise HTTPException(status_code=502, detail=f"Could not read settings from server: {exc}") from exc
    finally:
        await client.aclose()
    return {"values": values, "problems": problems}
