"""Sending mail: SMTP settings kept by an admin, and a plain sender.

The SMTP password is stored encrypted. TLS is always verified; there is no
switch to turn certificate checks off.
"""
from __future__ import annotations

import logging
import smtplib
import ssl
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formataddr, make_msgid
from typing import Optional

from sqlmodel import Session

from .config import settings
from .models import AppSetting
from .security import decrypt_secret, encrypt_secret

logger = logging.getLogger("adguard_admin.mail")

MAIL_KEY = "mail"
REGISTRATION_KEY = "registration"
SECURITY_MODES = ("starttls", "ssl", "none")


class MailError(Exception):
    """A readable reason a message could not be sent."""


@dataclass
class MailConfig:
    host: str = ""
    port: int = 587
    security: str = "starttls"
    username: str = ""
    password: str = ""
    from_address: str = ""
    from_name: str = "AdGuard Admin"
    link_base: str = ""

    @property
    def configured(self) -> bool:
        return bool(self.host and self.from_address)

    @property
    def base_url(self) -> str:
        return (self.link_base or settings.public_base_url).rstrip("/")


def load(session: Session) -> MailConfig:
    row = session.get(AppSetting, MAIL_KEY)
    v = row.value if row and isinstance(row.value, dict) else {}
    return MailConfig(
        host=v.get("host", ""), port=int(v.get("port") or 587),
        security=v.get("security") if v.get("security") in SECURITY_MODES else "starttls",
        username=v.get("username", ""), password=decrypt_secret(v.get("password_enc")) or "",
        from_address=v.get("from_address", ""), from_name=v.get("from_name") or "AdGuard Admin",
        link_base=v.get("link_base", ""),
    )


def save(session: Session, data: dict, keep_password: bool) -> None:
    row = session.get(AppSetting, MAIL_KEY)
    old = row.value if row and isinstance(row.value, dict) else {}
    value = {
        "host": data["host"], "port": data["port"], "security": data["security"],
        "username": data["username"], "from_address": data["from_address"],
        "from_name": data["from_name"], "link_base": data["link_base"],
        "password_enc": old.get("password_enc") if keep_password else encrypt_secret(data.get("password") or ""),
    }
    if row is None:
        row = AppSetting(key=MAIL_KEY, value=value)
    else:
        row.value = value
    session.add(row)
    session.commit()


def registration_enabled(session: Session) -> bool:
    row = session.get(AppSetting, REGISTRATION_KEY)
    return bool(row and isinstance(row.value, dict) and row.value.get("enabled"))


def set_registration(session: Session, enabled: bool) -> None:
    row = session.get(AppSetting, REGISTRATION_KEY)
    if row is None:
        row = AppSetting(key=REGISTRATION_KEY, value={"enabled": enabled})
    else:
        row.value = {"enabled": enabled}
    session.add(row)
    session.commit()


def send(cfg: MailConfig, to: str, subject: str, text: str, html: Optional[str] = None) -> None:
    """Blocking send. Call it from a background task or a thread, never straight from an event loop."""
    if not cfg.configured:
        raise MailError("Mail is not set up yet")
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = formataddr((cfg.from_name, cfg.from_address))
    msg["To"] = to
    msg["Message-ID"] = make_msgid(domain=cfg.from_address.split("@")[-1] or None)
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")
    ctx = ssl.create_default_context()
    try:
        if cfg.security == "ssl":
            smtp = smtplib.SMTP_SSL(cfg.host, cfg.port, timeout=15, context=ctx)
        else:
            smtp = smtplib.SMTP(cfg.host, cfg.port, timeout=15)
        with smtp:
            smtp.ehlo()
            if cfg.security == "starttls":
                smtp.starttls(context=ctx)
                smtp.ehlo()
            if cfg.username:
                smtp.login(cfg.username, cfg.password)
            smtp.send_message(msg)
    except smtplib.SMTPAuthenticationError:
        raise MailError("The mail server refused the username or password")
    except smtplib.SMTPRecipientsRefused:
        raise MailError("The mail server refused the recipient address")
    except ssl.SSLError as exc:
        raise MailError(f"Secure connection failed: {exc.reason or exc}")
    except (smtplib.SMTPException, OSError) as exc:
        raise MailError(f"Could not send: {exc}")


def send_quietly(cfg: MailConfig, to: str, subject: str, text: str, html: Optional[str] = None) -> None:
    """For background use: a failure is logged, never raised."""
    try:
        send(cfg, to, subject, text, html)
    except MailError as exc:
        logger.warning("Mail to %s not sent: %s", to, exc)
