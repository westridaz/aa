"""System → Notifications: where an admin sets up outgoing mail."""
from __future__ import annotations

import asyncio
import logging

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .. import mail_templates, mailer
from ..deps import RequireAdmin, SessionDep

router = APIRouter(prefix="/api/notifications", tags=["notifications"])
logger = logging.getLogger("adguard_admin.mail")


class MailIn(BaseModel):
    host: str = ""
    port: int = 587
    security: str = "starttls"
    username: str = ""
    password: str | None = None          # null keeps the saved one
    from_address: str = ""
    from_name: str = "AdGuard Admin"
    link_base: str = ""


class TestIn(BaseModel):
    to: str


def _view(session) -> dict:
    c = mailer.load(session)
    return {"host": c.host, "port": c.port, "security": c.security, "username": c.username,
            "has_password": bool(c.password), "from_address": c.from_address, "from_name": c.from_name,
            "link_base": c.link_base, "configured": c.configured}


@router.get("/mail")
def get_mail(_: RequireAdmin, session: SessionDep):
    return _view(session)


@router.put("/mail")
def put_mail(payload: MailIn, admin: RequireAdmin, session: SessionDep):
    host = payload.host.strip()
    sender = payload.from_address.strip()
    base = payload.link_base.strip().rstrip("/")
    if payload.security not in mailer.SECURITY_MODES:
        raise HTTPException(status_code=422, detail="Security must be STARTTLS, SSL/TLS or none")
    if not 1 <= payload.port <= 65535:
        raise HTTPException(status_code=422, detail="Port must be between 1 and 65535")
    if (host or sender) and not (host and sender and "@" in sender):
        raise HTTPException(status_code=422, detail="Enter a mail server and a From address")
    if base and not base.lower().startswith(("http://", "https://")):
        raise HTTPException(status_code=422, detail="The link address must start with http:// or https://")
    if any(c in payload.from_name for c in "\r\n") or any(c in sender for c in "\r\n "):
        raise HTTPException(status_code=422, detail="The From name and address must be on one line")
    mailer.save(session, {
        "host": host, "port": payload.port, "security": payload.security, "username": payload.username.strip(),
        "password": payload.password, "from_address": sender, "from_name": payload.from_name.strip() or "AdGuard Admin",
        "link_base": base,
    }, keep_password=payload.password is None)
    logger.warning("Mail settings saved by %s", admin.username)
    return _view(session)


@router.post("/test")
async def send_test(payload: TestIn, admin: RequireAdmin, session: SessionDep):
    to = payload.to.strip()
    if "@" not in to or any(c in to for c in "\r\n ,;"):
        raise HTTPException(status_code=422, detail="Enter one email address")
    cfg = mailer.load(session)
    subject, text, html = mail_templates.test_message(to)
    try:
        await asyncio.to_thread(mailer.send, cfg, to, subject, text, html)
    except mailer.MailError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    logger.info("Test mail sent to %s by %s", to, admin.username)
    return {"ok": True}
