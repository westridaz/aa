"""System → General → Security, and System → Users → Permissions: the admin switches that apply to everybody."""
from __future__ import annotations

import logging

from fastapi import APIRouter, BackgroundTasks
from pydantic import BaseModel
from sqlmodel import select

from .. import alerts, permissions
from ..deps import SECURITY_KEY, RequireAdmin, SessionDep, two_step_required
from ..models import AppSetting, User

router = APIRouter(prefix="/api", tags=["security"])
logger = logging.getLogger("adguard_admin.security")


class SecurityIn(BaseModel):
    require_two_step: bool = False


class PermissionsIn(BaseModel):
    editor: list[str] = []
    viewer: list[str] = []


def _security_view(session) -> dict:
    users = session.exec(select(User).where(User.is_active == True)).all()  # noqa: E712
    waiting = [u.username for u in users if not u.totp_enabled and not u.oidc_sub]
    return {"require_two_step": two_step_required(session), "without_two_step": sorted(waiting, key=str.lower)}


@router.get("/security-settings")
def get_security(_: RequireAdmin, session: SessionDep):
    return _security_view(session)


@router.put("/security-settings")
def put_security(payload: SecurityIn, admin: RequireAdmin, session: SessionDep, background: BackgroundTasks):
    row = session.get(AppSetting, SECURITY_KEY)
    value = dict(row.value) if row and isinstance(row.value, dict) else {}
    changed = bool(value.get("require_two_step")) != payload.require_two_step
    value["require_two_step"] = payload.require_two_step
    if row is None:
        row = AppSetting(key=SECURITY_KEY, value=value)
    else:
        row.value = value
    session.add(row)
    session.commit()
    logger.warning("Two-step sign-in %s for everyone by %s", "required" if payload.require_two_step else "no longer required", admin.username)
    if changed:
        background.add_task(alerts.notify_security_changed, admin.username, "made two-step sign-in required for everyone" if payload.require_two_step else "no longer requires two-step sign-in for everyone")
    return _security_view(session)


def _perm_view(session) -> dict:
    return {"caps": [{"key": k, "group": g} for k, g in permissions.CAPS], "matrix": permissions.get_matrix(session), "defaults": permissions.DEFAULTS}


@router.get("/permissions")
def get_permissions(_: RequireAdmin, session: SessionDep):
    return _perm_view(session)


@router.put("/permissions")
def put_permissions(payload: PermissionsIn, admin: RequireAdmin, session: SessionDep, background: BackgroundTasks):
    permissions.save_matrix(session, {"editor": payload.editor, "viewer": payload.viewer})
    logger.warning("Role permissions changed by %s", admin.username)
    background.add_task(alerts.notify_security_changed, admin.username, "changed what Editors and Viewers may do")
    return _perm_view(session)


@router.delete("/permissions")
def reset_permissions(admin: RequireAdmin, session: SessionDep, background: BackgroundTasks):
    permissions.reset(session)
    logger.warning("Role permissions reset to the defaults by %s", admin.username)
    background.add_task(alerts.notify_security_changed, admin.username, "reset what Editors and Viewers may do to the defaults")
    return _perm_view(session)
