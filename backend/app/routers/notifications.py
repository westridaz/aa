"""System → Notifications: where an admin sets up outgoing mail."""
from __future__ import annotations

import asyncio
import logging

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .. import alerts, mail_templates, mailer
from ..models import NotificationChannel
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


# --------------------------------------------------------------------------- #
# Channels: where alerts go
# --------------------------------------------------------------------------- #
class ChannelIn(BaseModel):
    name: str = ""
    kind: str = "email"
    enabled: bool = True
    recipients: str = ""                 # email: addresses; empty = every admin with an email address
    urls: str = ""                       # webhook: one URL per line
    events: dict[str, bool] = {}


class ThresholdIn(BaseModel):
    change_percent: int = 10


def _channel_view(c: NotificationChannel) -> dict:
    urls = alerts.channel_urls(c)
    return {"id": c.id, "name": c.name, "kind": c.kind, "enabled": c.enabled,
            "recipients": ", ".join(c.recipients or []), "urls": "\n".join(urls), "url_count": len(urls),
            "events": alerts.clean_events(c.events)}


def _overview(session) -> dict:
    alerts.migrate_legacy(session)
    return {
        "channels": [_channel_view(c) for c in alerts.channels(session)],
        "mail_ready": mailer.load(session).configured,
        "admin_emails": alerts.admin_emails(session),
        "event_labels": alerts.EVENTS,
        "event_groups": [{"title": g, "events": e} for g, e in alerts.EVENT_GROUPS],
        "change_percent": alerts.get_threshold(session),
        "log": alerts.get_log(session),
    }


def _fill(session, ch: NotificationChannel, p: ChannelIn) -> None:
    name = p.name.strip()
    if not name or len(name) > 60 or any(c in name for c in "\r\n"):
        raise HTTPException(status_code=422, detail="Give the channel a name (up to 60 characters)")
    if p.kind not in ("email", "webhook"):
        raise HTTPException(status_code=422, detail="Choose email or webhook")
    try:
        if p.kind == "email":
            ch.recipients = alerts.parse_recipients(p.recipients)
            alerts.set_channel_urls(ch, [])
        else:
            alerts.set_channel_urls(ch, alerts.parse_urls(p.urls))
            ch.recipients = []
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    if p.kind == "email" and p.enabled and not mailer.load(session).configured:
        raise HTTPException(status_code=400, detail="Set up outgoing mail first")
    ch.name, ch.kind, ch.enabled = name, p.kind, p.enabled
    ch.events = alerts.clean_events(p.events)


def _fresh_start_if_first(session, had_active: bool) -> None:
    if not had_active and alerts.active_channels(session):
        # Alerts just switched on: do not report history, and give existing problems the full waiting time.
        alerts._save_state(session, {"servers": {}, "sources": {}})


@router.get("/channels")
def get_channels(_: RequireAdmin, session: SessionDep):
    return _overview(session)


@router.post("/channels")
def add_channel(payload: ChannelIn, admin: RequireAdmin, session: SessionDep):
    alerts.migrate_legacy(session)
    if len(alerts.channels(session)) >= alerts.MAX_CHANNELS:
        raise HTTPException(status_code=400, detail=f"At most {alerts.MAX_CHANNELS} channels")
    had = bool(alerts.active_channels(session))
    ch = NotificationChannel(name="")
    _fill(session, ch, payload)
    session.add(ch)
    session.commit()
    _fresh_start_if_first(session, had)
    logger.warning("Notification channel '%s' added by %s", ch.name, admin.username)
    return _overview(session)


@router.put("/channels/{channel_id}")
def edit_channel(channel_id: int, payload: ChannelIn, admin: RequireAdmin, session: SessionDep):
    ch = session.get(NotificationChannel, channel_id)
    if ch is None:
        raise HTTPException(status_code=404, detail="No such channel")
    had = bool(alerts.active_channels(session))
    _fill(session, ch, payload)
    session.add(ch)
    session.commit()
    _fresh_start_if_first(session, had)
    logger.warning("Notification channel '%s' changed by %s", ch.name, admin.username)
    return _overview(session)


@router.delete("/channels/{channel_id}")
def delete_channel(channel_id: int, admin: RequireAdmin, session: SessionDep):
    ch = session.get(NotificationChannel, channel_id)
    if ch is None:
        raise HTTPException(status_code=404, detail="No such channel")
    session.delete(ch)
    session.commit()
    logger.warning("Notification channel '%s' removed by %s", ch.name, admin.username)
    return _overview(session)


@router.put("/alert-settings")
def put_threshold(payload: ThresholdIn, admin: RequireAdmin, session: SessionDep):
    if not 1 <= payload.change_percent <= 100:
        raise HTTPException(status_code=422, detail="The change threshold must be between 1 and 100 percent")
    alerts.set_threshold(session, payload.change_percent)
    return _overview(session)


_SAMPLE = [("bad", "backend_down", "Backend dns-1 is not answering (offline). This is only a sample."),
           ("ok", "backend_recovered", "Backend dns-2 is back online. This is only a sample."),
           ("info", "list_change", "Block All changed by 12%: 240,000 added, 1,000 removed (now 2,000,000 rules). This is only a sample.")]


async def _test(session, kind: str, recipients: list[str], urls: list[str]) -> dict:
    ch = {"kind": kind, "recipients": recipients, "urls": urls, "events": {}}
    if kind == "email":
        if not mailer.load(session).configured:
            raise HTTPException(status_code=400, detail="Set up outgoing mail first")
        if not (recipients or alerts.admin_emails(session)):
            raise HTTPException(status_code=400, detail="No recipients: add an address, or give an administrator an email address")
    ok = await asyncio.to_thread(alerts.send_to_channel, session, ch, _SAMPLE)
    if not ok:
        raise HTTPException(status_code=400, detail="It could not be sent. Check the settings, and the server log for details.")
    return {"ok": True}


@router.post("/channels/test")
async def test_unsaved(payload: ChannelIn, admin: RequireAdmin, session: SessionDep):
    """Try a channel as typed in the form, before it is saved."""
    try:
        recipients = alerts.parse_recipients(payload.recipients) if payload.kind == "email" else []
        urls = alerts.parse_urls(payload.urls) if payload.kind == "webhook" else []
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    logger.info("Channel test sent by %s", admin.username)
    return await _test(session, payload.kind, recipients, urls)


@router.post("/channels/{channel_id}/test")
async def test_saved(channel_id: int, admin: RequireAdmin, session: SessionDep):
    ch = session.get(NotificationChannel, channel_id)
    if ch is None:
        raise HTTPException(status_code=404, detail="No such channel")
    logger.info("Test of channel '%s' sent by %s", ch.name, admin.username)
    return await _test(session, ch.kind, list(ch.recipients or []), alerts.channel_urls(ch))
