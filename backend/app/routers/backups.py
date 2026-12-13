"""System → Backup & recovery."""
from __future__ import annotations

import logging
import os
import tempfile
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel

from .. import audit, alerts, backup, backup_offsite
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
    keep_weekly: int = 4
    keep_monthly: int = 12


class _FolderIn(BaseModel):
    path: str = ""


class _S3In(BaseModel):
    endpoint: str = ""
    region: str = ""
    bucket: str = ""
    prefix: str = ""
    access_key: str = ""
    secret_key: str | None = None        # missing or empty keeps the saved one
    path_style: bool = False


class _SmbIn(BaseModel):
    host: str = ""
    port: int = 445
    share: str = ""
    path: str = ""
    username: str = ""
    password: str | None = None


class OffsiteIn(BaseModel):
    id: str | None = None                # when testing a saved destination with its saved password
    name: str = ""
    enabled: bool = True
    kind: str = "smb"
    keep: int = backup_offsite.DEFAULT_KEEP
    keep_weekly: int = backup_offsite.DEFAULT_WEEKLY
    keep_monthly: int = backup_offsite.DEFAULT_MONTHLY
    folder: _FolderIn = _FolderIn()
    s3: _S3In = _S3In()
    smb: _SmbIn = _SmbIn()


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
        "disk": backup.disk_space() if ok else None,
        "offsite": [backup_offsite.view(d, backup.offsite_status(session).get(d["id"])) for d in backup_offsite.load(session)],
        "backups": backup.list_backups() if ok else [],
    }


@router.get("")
def overview(_: RequireAdmin, session: SessionDep):
    return _view(session)


@router.put("/settings")
def put_settings(payload: SettingsIn, admin: RequireAdmin, session: SessionDep, request: Request):
    if not backup._TIME_RE.match(payload.time):
        raise HTTPException(status_code=422, detail="Enter the time as HH:MM, for example 03:00")
    if not backup.valid_timezone(payload.timezone):
        raise HTTPException(status_code=422, detail="That time zone is not known")
    if not 1 <= payload.keep <= 365:
        raise HTTPException(status_code=422, detail="Keep between 1 and 365 backups")
    if not (0 <= payload.keep_weekly <= 520 and 0 <= payload.keep_monthly <= 240):
        raise HTTPException(status_code=422, detail="Keep 0 to 520 weekly and 0 to 240 monthly backups")
    backup.save_settings(session, {"enabled": payload.enabled, "time": payload.time, "timezone": payload.timezone, "keep": payload.keep,
                                   "keep_weekly": payload.keep_weekly, "keep_monthly": payload.keep_monthly})
    logger.warning("Backup schedule saved by %s", admin.username)
    audit.record(admin.username, "backup.settings", "", f"{payload.time} {payload.timezone}, keep {payload.keep}/{payload.keep_weekly}/{payload.keep_monthly}, {'on' if payload.enabled else 'off'}", request)
    return _view(session)


@router.post("/run")
def run_now(admin: RequireAdmin, session: SessionDep, request: Request):
    try:
        made = backup.create_backup("manual")
    except backup.BackupError as exc:
        _fail(exc, 500)
    logger.warning("Manual backup by %s: %s", admin.username, made["name"])
    audit.record(admin.username, "backup.run", made["name"], "", request)
    problems = backup.offsite_copy(session, made["name"])
    return {**_view(session), "made": made["name"], "offsite_errors": problems}


def _destination_or_404(session, dest_id: str) -> dict:
    for d in backup_offsite.load(session):
        if d["id"] == dest_id:
            return d
    raise HTTPException(status_code=404, detail="No such destination")


@router.post("/offsite")
def add_destination(payload: OffsiteIn, admin: RequireAdmin, session: SessionDep, request: Request):
    dests = backup_offsite.load(session)
    if len(dests) >= backup_offsite.MAX_DESTINATIONS:
        raise HTTPException(status_code=422, detail=f"At most {backup_offsite.MAX_DESTINATIONS} destinations")
    try:
        new = backup_offsite.build(None, payload.model_dump())
    except backup_offsite.OffsiteError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    backup_offsite.save(session, dests + [new])
    logger.warning("Off-server destination %r (%s) added by %s", new["name"], new["kind"], admin.username)
    audit.record(admin.username, "destination.add", new["name"], new["kind"], request)
    return _view(session)


@router.put("/offsite/{dest_id}")
def edit_destination(dest_id: str, payload: OffsiteIn, admin: RequireAdmin, session: SessionDep, request: Request):
    old = _destination_or_404(session, dest_id)
    try:
        new = backup_offsite.build(old, payload.model_dump())
    except backup_offsite.OffsiteError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    backup_offsite.save(session, [new if d["id"] == dest_id else d for d in backup_offsite.load(session)])
    logger.warning("Off-server destination %r changed by %s", new["name"], admin.username)
    audit.record(admin.username, "destination.edit", new["name"], new["kind"], request)
    return _view(session)


@router.delete("/offsite/{dest_id}")
def delete_destination(dest_id: str, admin: RequireAdmin, session: SessionDep, request: Request):
    gone = _destination_or_404(session, dest_id)
    backup_offsite.save(session, [d for d in backup_offsite.load(session) if d["id"] != dest_id])
    logger.warning("Off-server destination %r removed by %s", gone.get("name"), admin.username)
    audit.record(admin.username, "destination.delete", gone.get("name") or "", gone.get("kind") or "", request)
    return _view(session)


def _local_names() -> list[str]:
    return [b["name"] for b in backup.list_backups()]


@router.get("/offsite/{dest_id}/sync")
def sync_preview(dest_id: str, _: RequireAdmin, session: SessionDep):
    """What 'match local' would remove from this destination. Changes nothing."""
    dest = _destination_or_404(session, dest_id)
    try:
        return backup_offsite.mirror_plan(dest, _local_names(), backup.NAME_RE)
    except backup_offsite.OffsiteError as exc:
        raise HTTPException(status_code=502, detail=str(exc))


@router.post("/offsite/{dest_id}/sync")
def sync_apply(dest_id: str, payload: RestoreIn, admin: RequireAdmin, session: SessionDep, request: Request):
    if payload.confirm.strip().lower() != "remove":
        raise HTTPException(status_code=422, detail="Type remove to confirm")
    dest = _destination_or_404(session, dest_id)
    try:
        removed = backup_offsite.mirror_apply(dest, _local_names(), backup.NAME_RE)
    except backup_offsite.OffsiteError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    logger.warning("Destination %r matched to the local backups by %s: %d removed", dest.get("name"), admin.username, len(removed))
    audit.record(admin.username, "destination.sync", dest.get("name") or "", f"{len(removed)} removed", request)
    return {**_view(session), "removed": removed}


@router.post("/offsite/test")
def test_destination(payload: OffsiteIn, admin: RequireAdmin, session: SessionDep):
    """Try a destination as it is in the form (a saved password is reused when `id` is given), without saving."""
    old = None
    if payload.id:
        old = _destination_or_404(session, payload.id)
    try:
        cfg = backup_offsite.build(old, payload.model_dump())
        backup_offsite.test(cfg)
    except backup_offsite.OffsiteError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"ok": True}


@router.post("/{name}/offsite")
def copy_offsite(name: str, admin: RequireAdmin, session: SessionDep, request: Request, dest: str | None = None):
    try:
        backup.path_of(name)                       # only names this app made
    except backup.BackupError as exc:
        _fail(exc, 404)
    if dest is not None:
        _destination_or_404(session, dest)
    elif not backup_offsite.active(session):
        raise HTTPException(status_code=400, detail="No off-server copy is set up")
    problems = backup.offsite_copy(session, name, dest)
    audit.record(admin.username, "backup.copy", name, "failed" if problems else "ok", request)
    if problems:
        raise HTTPException(status_code=502, detail="; ".join(f"{p['name']}: {p['error']}" for p in problems))
    return _view(session)


@router.get("/{name}/download")
def download(name: str, admin: RequireAdmin, request: Request):
    try:
        path = backup.path_of(name)
    except backup.BackupError as exc:
        _fail(exc, 404)
    logger.warning("Backup %s downloaded by %s", name, admin.username)
    audit.record(admin.username, "backup.download", name, "", request)
    return FileResponse(path, media_type="application/gzip", filename=name, headers={"Cache-Control": "no-store"})


@router.delete("/{name}")
def remove(name: str, admin: RequireAdmin, session: SessionDep, request: Request):
    try:
        backup.delete_backup(name)
    except backup.BackupError as exc:
        _fail(exc, 404)
    logger.warning("Backup %s deleted by %s", name, admin.username)
    audit.record(admin.username, "backup.delete", name, "", request)
    return _view(session)


@router.post("/{name}/restore")
def restore_saved(name: str, payload: RestoreIn, admin: RequireAdmin, tasks: BackgroundTasks, request: Request):
    if payload.confirm.strip().lower() != "restore":
        raise HTTPException(status_code=422, detail="Type restore to confirm")
    before = _alert_setup()
    try:
        result = backup.restore_from(backup.path_of(name))
    except backup.BackupError as exc:
        _fail(exc)
    tasks.add_task(alerts.notify_backup_restored, admin.username, f"the saved backup {name}", before)
    logger.warning("Database restored from %s by %s", name, admin.username)
    audit.record(admin.username, "backup.restore", name, "", request)
    return result


@router.post("/restore-upload")
def restore_upload(admin: RequireAdmin, tasks: BackgroundTasks, request: Request, file: UploadFile = File(...), confirm: str = Form("")):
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
    audit.record(admin.username, "backup.restore", "uploaded file", "", request)
    return result
