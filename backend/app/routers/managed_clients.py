"""Persistent AdGuard clients, synced to servers by name."""
import ipaddress
import re
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field, field_validator
from sqlmodel import select

from ..deps import CurrentUser, cap_dep, SessionDep
from ..models import ConfigScope, ManagedClient, Server, Zone

RequireCap = cap_dep("clients")

router = APIRouter(prefix="/api/clients", tags=["clients"])

_MAC = re.compile(r"^[0-9a-fA-F]{2}([:-][0-9a-fA-F]{2}){5}$")
_CLIENT_ID = re.compile(r"^[A-Za-z0-9-]{1,63}$")


def _clean_list(values, *, limit=500, maxlen=2048) -> list[str]:
    out: list[str] = []
    for v in values or []:
        v = str(v).strip()
        if not v:
            continue
        if len(v) > maxlen or "\x00" in v:
            raise ValueError("an entry is too long")
        if v not in out:
            out.append(v)
    if len(out) > limit:
        raise ValueError("too many entries")
    return out


def _identifier(v: str) -> str:
    """An IP address, a CIDR range, a MAC address or a ClientID (what AdGuard accepts)."""
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        pass
    try:
        return str(ipaddress.ip_network(v, strict=False))
    except ValueError:
        pass
    if _MAC.match(v):
        return v.lower().replace("-", ":")
    if _CLIENT_ID.match(v):
        return v
    raise ValueError(f"{v!r} is not an IP address, CIDR range, MAC address or ClientID")


class ClientBase(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    ids: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    scope: ConfigScope = ConfigScope.global_
    zone_ids: list[int] = Field(default_factory=list)
    server_id: Optional[int] = None
    enabled: bool = True
    use_global_settings: bool = True
    filtering_enabled: bool = True
    parental_enabled: bool = False
    safebrowsing_enabled: bool = False
    safesearch_enabled: bool = False
    use_global_blocked_services: bool = True
    blocked_services: list[str] = Field(default_factory=list)
    upstreams: list[str] = Field(default_factory=list)
    ignore_querylog: bool = False
    ignore_statistics: bool = False
    description: Optional[str] = Field(default=None, max_length=500)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = v.strip()
        if not v or any(ord(c) < 32 for c in v):
            raise ValueError("name is required")
        return v

    @field_validator("ids")
    @classmethod
    def _ids(cls, v: list[str]) -> list[str]:
        out = [_identifier(x) for x in _clean_list(v, maxlen=255)]
        if not out:
            raise ValueError("add at least one IP address, CIDR range, MAC address or ClientID")
        return list(dict.fromkeys(out))

    @field_validator("tags", "blocked_services", "upstreams")
    @classmethod
    def _lists(cls, v: list[str]) -> list[str]:
        return _clean_list(v)


class ClientCreate(ClientBase):
    pass


class ClientRead(ClientBase):
    id: int
    created_at: datetime

    model_config = {"from_attributes": True}


def _validate_scope(session, scope: ConfigScope, zone_ids, server_id):
    if scope == ConfigScope.zone:
        if not zone_ids:
            raise HTTPException(status_code=400, detail="zone-scoped clients require at least one zone")
        for zid in zone_ids:
            if not session.get(Zone, zid):
                raise HTTPException(status_code=400, detail=f"zone {zid} does not exist")
    if scope == ConfigScope.server:
        if server_id is None or not session.get(Server, server_id):
            raise HTTPException(status_code=400, detail="server-scoped clients require an existing server")


def _apply(row: ManagedClient, p: ClientBase) -> None:
    data = p.model_dump()
    data["zone_ids"] = sorted(set(data["zone_ids"])) if p.scope == ConfigScope.zone else []
    data["server_id"] = p.server_id if p.scope == ConfigScope.server else None
    for key, value in data.items():
        setattr(row, key, value)


def _name_taken(session, p: ClientBase, ignore_id: int | None = None) -> bool:
    """Two clients with one name and overlapping reach would fight over it."""
    for other in session.exec(select(ManagedClient).where(ManagedClient.name == p.name)).all():
        if other.id == ignore_id:
            continue
        if other.scope == p.scope and (
            p.scope == ConfigScope.global_
            or (p.scope == ConfigScope.server and other.server_id == p.server_id)
            or (p.scope == ConfigScope.zone and set(other.zone_ids or []) & set(p.zone_ids))
        ):
            return True
    return False


@router.get("", response_model=list[ClientRead])
def list_clients(_: CurrentUser, session: SessionDep):
    return session.exec(select(ManagedClient).order_by(ManagedClient.name)).all()


@router.post("", response_model=ClientRead, status_code=status.HTTP_201_CREATED)
def create_client(payload: ClientCreate, _: RequireCap, session: SessionDep):
    _validate_scope(session, payload.scope, payload.zone_ids, payload.server_id)
    if _name_taken(session, payload):
        raise HTTPException(status_code=409, detail=f"a client named {payload.name!r} already exists at this scope")
    row = ManagedClient(name=payload.name)
    _apply(row, payload)
    session.add(row)
    session.commit()
    session.refresh(row)
    return row


@router.put("/{client_id}", response_model=ClientRead)
def update_client(client_id: int, payload: ClientCreate, _: RequireCap, session: SessionDep):
    row = session.get(ManagedClient, client_id)
    if not row:
        raise HTTPException(status_code=404, detail="Client not found")
    _validate_scope(session, payload.scope, payload.zone_ids, payload.server_id)
    if _name_taken(session, payload, ignore_id=client_id):
        raise HTTPException(status_code=409, detail=f"a client named {payload.name!r} already exists at this scope")
    _apply(row, payload)
    session.add(row)
    session.commit()
    session.refresh(row)
    return row


@router.delete("/{client_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_client(client_id: int, _: RequireCap, session: SessionDep):
    row = session.get(ManagedClient, client_id)
    if not row:
        raise HTTPException(status_code=404, detail="Client not found")
    session.delete(row)
    session.commit()
