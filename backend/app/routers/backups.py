"""System → Backup & recovery."""
from __future__ import annotations

import logging
import os
import tempfile
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel

from .. import alerts, backup
from ..database import engine
from sqlmodel import Session
from ..deps import RequireAdmin, SessionDep

router = APIRouter(prefix="/api/backups", tags=["backups"])
logger = logging.getLogger("adguard_admin.backup")


class SettingsIn(BaseModel):
    enabled: bool = True
    time: str = "03:00"
    timezone: str = "UTC"
    keep: int = 10


class RestoreIn(BaseModel):
    confirm: str = ""


def _alert_setup() -> list[dict]:
    with Session(engine) as s:
        return alerts.snapshot(s)


def _fail(exc: backup.BackupError, code: int = 400):
    raise HTTPException(status_code=code, detail=str(exc))


def _view(session) -> dict:
    s = backup.get_settings(session)
    state = backup.get_state(session)
    ok = backup.supported()
    return {
        "supported": ok,
        **s,
        "next_run": backup.next_run(s, state) if ok else None,
        "last_ok_at": state.get("last_ok_at"),
        "last_error": state.get("last_error"),
        "last_error_at": state.get("last_error_at"),
        "folder": str(backup.backup_dir()) if ok else None,
        "backups": backup.list_backups() if ok else [],
    }


@router.get("")
def overview(_: RequireAdmin, session: SessionDep):
    return _view(session)


@router.put("/settings")
def put_settings(payload: SettingsIn, admin: RequireAdmin, session: SessionDep):
    if not backup._TIME_RE.match(payload.time):
        raise HTTPException(status_code=422, detail="Enter the time as HH:MM, for example 03:00")
    if not backup.valid_timezone(payload.timezone):
        raise HTTPException(status_code=422, detail="That time zone is not known")
    if not 1 <= payload.keep <= 365:
        raise HTTPException(status_code=422, detail="Keep between 1 and 365 backups")
    backup.save_settings(session, {"enabled": payload.enabled, "time": payload.time, "timezone": payload.timezone, "keep": payload.keep})
    logger.warning("Backup schedule saved by %s", admin.username)
    return _view(session)


@router.post("/run")
def run_now(admin: RequireAdmin, session: SessionDep):
    try:
        made = backup.create_backup("manual")
    except backup.BackupError as exc:
        _fail(exc, 500)
    logger.warning("Manual backup by %s: %s", admin.username, made["name"])
    return {**_view(session), "made": made["name"]}


@router.get("/{name}/download")
def download(name: str, admin: RequireAdmin):
    try:
        path = backup.path_of(name)
    except backup.BackupError as exc:
        _fail(exc, 404)
    logger.warning("Backup %s downloaded by %s", name, admin.username)
    return FileResponse(path, media_type="application/gzip", filename=name, headers={"Cache-Control": "no-store"})


@router.delete("/{name}")
def remove(name: str, admin: RequireAdmin, session: SessionDep):
    try:
        backup.delete_backup(name)
    except backup.BackupError as exc:
        _fail(exc, 404)
    logger.warning("Backup %s deleted by %s", name, admin.username)
    return _view(session)


@router.post("/{name}/restore")
def restore_saved(name: str, payload: RestoreIn, admin: RequireAdmin, tasks: BackgroundTasks):
    if payload.confirm.strip().lower() != "restore":
        raise HTTPException(status_code=422, detail="Type restore to confirm")
    before = _alert_setup()
    try:
        result = backup.restore_from(backup.path_of(name))
    except backup.BackupError as exc:
        _fail(exc)
    tasks.add_task(alerts.notify_backup_restored, admin.username, f"the saved backup {name}", before)
    logger.warning("Database restored from %s by %s", name, admin.username)
    return result


@router.post("/restore-upload")
def restore_upload(admin: RequireAdmin, tasks: BackgroundTasks, file: UploadFile = File(...), confirm: str = Form("")):
    if confirm.strip().lower() != "restore":
        raise HTTPException(status_code=422, detail="Type restore to confirm")
    before = _alert_setup()
    fd, tmp = tempfile.mkstemp(prefix=".upload-", suffix=".gz", dir=backup.backup_dir())
    size = 0
    try:
        with os.fdopen(fd, "wb") as out:
            while chunk := file.file.read(1024 * 1024):
                size += len(chunk)
                if size > backup.MAX_RESTORE_BYTES:
                    raise HTTPException(status_code=413, detail="That file is too large to be one of our backups.")
                out.write(chunk)
        try:
            result = backup.restore_from(Path(tmp))
        except backup.BackupError as exc:
            _fail(exc)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    tasks.add_task(alerts.notify_backup_restored, admin.username, "an uploaded backup file", before)
    logger.warning("Database restored from an uploaded file by %s", admin.username)
    return result
