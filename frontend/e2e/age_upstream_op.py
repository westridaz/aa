"""Move an open upstream operation of a SYNTHETIC server back in time (R6.3 C5-R2 browser test), so the quiet period that follows a lost answer
has passed without waiting for it. Run from backend/ with the backend's environment: python3 age_upstream_op.py <server_id> <seconds>"""
import sys
from datetime import timedelta

from sqlmodel import Session, select

from app.database import engine
from app.models import UnboundConfig, utcnow

sid, secs = int(sys.argv[1]), int(sys.argv[2])
with Session(engine) as s:
    cfg = s.exec(select(UnboundConfig).where(UnboundConfig.server_id == sid)).one()
    doc = dict(cfg.upstream or {})
    op = dict(doc["operation"])
    t = (utcnow() - timedelta(seconds=secs)).isoformat()
    op["started_at"] = op["write_at"] = op["updated_at"] = t
    if op.get("quiet"):
        op["quiet"] = dict(op["quiet"], first=t)
    doc["operation"] = op
    cfg.upstream = doc
    cfg.upstream_rev = int(cfg.upstream_rev or 0) + 1
    s.add(cfg)
    s.commit()
