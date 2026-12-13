from fastapi import APIRouter
from sqlalchemy import or_
from sqlmodel import func, select

from .. import audit
from ..deps import RequireAdmin, SessionDep
from ..models import AuditEntry

router = APIRouter(prefix="/api/audit", tags=["audit"])


@router.get("")
def list_entries(_: RequireAdmin, session: SessionDep, limit: int = 50, offset: int = 0, q: str = "", action: str = ""):
    limit = max(1, min(limit, 200))
    query = select(AuditEntry)
    count = select(func.count()).select_from(AuditEntry)
    if action:
        query, count = query.where(AuditEntry.action == action), count.where(AuditEntry.action == action)
    term = q.strip()
    if term:
        like = f"%{term}%"
        cond = or_(AuditEntry.actor.ilike(like), AuditEntry.target.ilike(like), AuditEntry.detail.ilike(like), AuditEntry.ip.ilike(like))
        query, count = query.where(cond), count.where(cond)
    rows = session.exec(query.order_by(AuditEntry.id.desc()).offset(max(offset, 0)).limit(limit)).all()
    return {
        "total": session.exec(count).one(),
        "actions": audit.ACTIONS,
        "items": [{"id": r.id, "at": r.at.isoformat(), "actor": r.actor, "action": r.action, "target": r.target, "detail": r.detail, "ip": r.ip} for r in rows],
    }
