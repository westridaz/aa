"""A permanent record of who did what: users, security settings, backups, sign-ins.

record() never raises: an audit entry that cannot be written must not break the action itself.
Entries older than a year, and anything beyond the newest 50,000, are removed now and then."""
from __future__ import annotations

import logging
from datetime import timedelta

from sqlmodel import Session, delete, func, select

from .clientip import client_ip
from .database import engine
from .models import AuditEntry, utcnow

logger = logging.getLogger("adguard_admin.audit")

KEEP_DAYS = 365
KEEP_MAX = 50_000

ACTIONS = {
    "unbound.discover": "Ran a read-only Unbound discovery on a server",
    "encrypted.authorize": "Authorized an encrypted DNS protocol",
    "encrypted.authorize_refused": "Refused to authorize an encrypted DNS protocol (release lock)",
    "encrypted.revoke": "Revoked an encrypted DNS authorization",
    "encrypted.config": "Changed a zone's encrypted DNS settings",
    "auth.login": "Signed in",
    "auth.locked": "Sign-ins locked after repeated failures",
    "auth.password_change": "Changed their own password",
    "auth.two_step_on": "Turned on two-step sign-in",
    "auth.two_step_off": "Turned off two-step sign-in",
    "auth.sessions_revoke": "Signed out of all other devices",
    "user.create": "Added a user",
    "user.update": "Changed a user",
    "user.password_set": "Set someone's password",
    "user.two_step_reset": "Reset someone's two-step sign-in",
    "user.resend_activation": "Sent an activation email again",
    "user.delete": "Removed a user",
    "security.two_step_required": "Changed the two-step requirement",
    "security.session_length": "Changed how long sign-ins last",
    "permissions.update": "Changed role permissions",
    "permissions.reset": "Reset role permissions",
    "backup.settings": "Changed the backup schedule",
    "backup.run": "Made a backup by hand",
    "backup.download": "Downloaded a backup",
    "backup.delete": "Deleted a backup",
    "backup.restore": "Restored a backup",
    "backup.copy": "Copied a backup to a remote destination",
    "destination.add": "Added a remote destination",
    "destination.edit": "Changed a remote destination",
    "destination.delete": "Removed a remote destination",
    "destination.sync": "Removed remote backups that are no longer on the server",
}


def record(actor: str, action: str, target: str = "", detail: str = "", request=None) -> None:
    try:
        ip = client_ip(request) if request is not None else ""
        with Session(engine) as session:
            entry = AuditEntry(actor=(actor or "")[:80], action=action[:60], target=(target or "")[:200], detail=(detail or "")[:500], ip=ip[:64])
            session.add(entry)
            session.commit()
            if entry.id and entry.id % 200 == 0:
                prune(session)
    except Exception:  # noqa: BLE001
        logger.exception("Could not write audit entry %s", action)


def prune(session: Session) -> int:
    cutoff = utcnow() - timedelta(days=KEEP_DAYS)
    removed = session.exec(delete(AuditEntry).where(AuditEntry.at < cutoff)).rowcount or 0
    total = session.exec(select(func.count()).select_from(AuditEntry)).one()
    if total > KEEP_MAX:
        edge = session.exec(select(AuditEntry.id).order_by(AuditEntry.id.desc()).offset(KEEP_MAX).limit(1)).first()
        if edge:
            removed += session.exec(delete(AuditEntry).where(AuditEntry.id <= edge)).rowcount or 0
    session.commit()
    return removed
