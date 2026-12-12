"""System → Notifications: the channels alerts go to (email or webhooks) and what each one is told about."""
from __future__ import annotations

import asyncio
import logging

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .. import alerts, mailer
from ..models import NotificationChannel
from ..deps import RequireAdmin, SessionDep

router = APIRouter(prefix="/api/notifications", tags=["notifications"])
logger = logging.getLogger("adguard_admin.mail")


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
    # email: the mail server this channel sends through
    host: str = ""
    port: int = 587
    security: str = "starttls"
    username: str = ""
    password: str | None = None          # null keeps the saved one
    from_address: str = ""
    from_name: str = "AdGuard Admin"
    link_base: str = ""
    account_mail: bool = False           # also send activation and password-reset mails through this server
    id: int | None = None                # the saved channel being tried, so its saved password can be used


class ThresholdIn(BaseModel):
    change_percent: int = 10


def _channel_view(c: NotificationChannel) -> dict:
    urls = alerts.channel_urls(c)
    m = c.smtp if isinstance(c.smtp, dict) else {}
    cfg = mailer.from_channel(c)
    return {"id": c.id, "name": c.name, "kind": c.kind, "enabled": c.enabled,
            "recipients": ", ".join(c.recipients or []), "urls": "\n".join(urls), "url_count": len(urls),
            "events": alerts.clean_events(c.events),
            "host": cfg.host, "port": cfg.port, "security": cfg.security, "username": cfg.username, "has_password": bool(m.get("password_enc")),
            "from_address": cfg.from_address, "from_name": cfg.from_name, "link_base": cfg.link_base, "account_mail": c.account_mail}


def _overview(session) -> dict:
    alerts.migrate(session)
    return {
        "channels": [_channel_view(c) for c in alerts.channels(session)],
        "admin_emails": alerts.admin_emails(session),
        "event_labels": alerts.EVENTS,
        "event_groups": [{"title": g, "events": e} for g, e in alerts.EVENT_GROUPS],
        "change_percent": alerts.get_threshold(session),
        "log": alerts.get_log(session),
    }


def _smtp(p: ChannelIn, old: dict | None) -> dict:
    """Check the mail server fields and return what to store."""
    host, sender, base = p.host.strip(), p.from_address.strip(), p.link_base.strip().rstrip("/")
    if not host or not sender or "@" not in sender:
        raise ValueError("Enter a mail server and a From address")
    if p.security not in mailer.SECURITY_MODES:
        raise ValueError("Security must be STARTTLS, SSL/TLS or none")
    if not 1 <= p.port <= 65535:
        raise ValueError("Port must be between 1 and 65535")
    if base and not base.lower().startswith(("http://", "https://")):
        raise ValueError("The link address must start with http:// or https://")
    if any(c in p.from_name for c in "\r\n") or any(c in sender for c in "\r\n "):
        raise ValueError("The From name and address must be on one line")
    return mailer.smtp_value({"host": host, "port": p.port, "security": p.security, "username": p.username.strip(), "password": p.password,
                              "from_address": sender, "from_name": p.from_name.strip() or "AdGuard Admin", "link_base": base},
                             old, keep_password=p.password is None)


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
            ch.smtp = _smtp(p, ch.smtp)
        else:
            alerts.set_channel_urls(ch, alerts.parse_urls(p.urls))
            ch.recipients = []
            ch.smtp = {}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    if p.account_mail and p.kind != "email":
        raise HTTPException(status_code=422, detail="Only an email channel can send account emails")
    if p.account_mail:
        for other in alerts.channels(session):
            if other.id != ch.id and other.account_mail:
                other.account_mail = False
                session.add(other)
    ch.account_mail = p.account_mail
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
    alerts.migrate(session)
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


async def _test(session, kind: str, recipients: list[str], urls: list[str], mail: mailer.MailConfig | None = None) -> dict:
    ch = {"kind": kind, "recipients": recipients, "urls": urls, "events": {}, "mail": mail}
    if kind == "email" and not (recipients or alerts.admin_emails(session)):
        raise HTTPException(status_code=400, detail="No recipients: add an address, or give an administrator an email address")
    try:
        ok = await asyncio.to_thread(alerts.send_to_channel, session, ch, _SAMPLE, True)
    except mailer.MailError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not ok:
        raise HTTPException(status_code=400, detail="It could not be sent. Check the settings, and the server log for details.")
    return {"ok": True}


@router.post("/channels/test")
async def test_unsaved(payload: ChannelIn, admin: RequireAdmin, session: SessionDep):
    """Try a channel as typed in the form, before it is saved."""
    mail = None
    try:
        recipients = alerts.parse_recipients(payload.recipients) if payload.kind == "email" else []
        urls = alerts.parse_urls(payload.urls) if payload.kind == "webhook" else []
        if payload.kind == "email":
            saved = session.get(NotificationChannel, payload.id) if payload.id else None
            mail = mailer.from_dict(_smtp(payload, saved.smtp if saved else None))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    logger.info("Channel test sent by %s", admin.username)
    return await _test(session, payload.kind, recipients, urls, mail)


@router.post("/channels/{channel_id}/test")
async def test_saved(channel_id: int, admin: RequireAdmin, session: SessionDep):
    ch = session.get(NotificationChannel, channel_id)
    if ch is None:
        raise HTTPException(status_code=404, detail="No such channel")
    logger.info("Test of channel '%s' sent by %s", ch.name, admin.username)
    return await _test(session, ch.kind, list(ch.recipients or []), alerts.channel_urls(ch), mailer.from_channel(ch) if ch.kind == "email" else None)
