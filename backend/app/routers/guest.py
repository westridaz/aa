"""What a guest sees on the Overview: health in numbers and the protection lists.

No names, addresses, credentials, clients or logs. Counts only for the fleet.
"""
from __future__ import annotations

from fastapi import APIRouter
from sqlmodel import select

from ..deps import GuestOrUser, SessionDep, guest_parts
from ..models import DomainList, ListSource, Server, SyncStatus
from .lists import _ordered, _read

router = APIRouter(prefix="/api/guest", tags=["guest"])


@router.get("/overview")
def overview(_: GuestOrUser, session: SessionDep):
    show = guest_parts(session)
    servers = session.exec(select(Server)).all()
    sources = session.exec(select(ListSource)).all()
    lists = _ordered(session.exec(select(DomainList)).all())
    return {
        "backends": {
            "total": len(servers),
            "online": sum(1 for s in servers if s.status == SyncStatus.online),
        } if show["backends"] else None,
        "sources": {
            "total": len(sources),
            "failing": sum(1 for s in sources if s.enabled and s.last_error),
        } if show["sources"] else None,
        "lists": [
            {"name": r.name, "kind": r.kind, "domains": r.domains, "last_refresh": r.last_refresh,
             "added": r.added, "removed": r.removed, "in_use": r.enabled}
            for r in (_read(session, d, True) for d in lists)
        ] if show["lists"] else [],
    }
