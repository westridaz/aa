"""Self-service accounts: sign up (with an emailed activation link), forgotten password,
and the admin switches that go with them. All mail goes through mailer.py."""
from __future__ import annotations

import hashlib
import logging
import re
import secrets
from datetime import timedelta

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, status
from pydantic import BaseModel
from sqlmodel import func, select

from .. import alerts, mail_templates, mailer
from ..deps import RequireAdmin, SessionDep
from ..models import EmailToken, Role, User, utcnow
from ..ratelimit import RateLimiter
from ..security import hash_password
from .auth import PASSWORD_MIN, _EMAIL_RE, client_ip

router = APIRouter(prefix="/api/auth", tags=["accounts"])
logger = logging.getLogger("adguard_admin.accounts")

ACTIVATE_HOURS = 48
RESET_MINUTES = 60
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")

register_limiter = RateLimiter(max_attempts=5, window_seconds=3600, lockout_seconds=3600)
forgot_limiter = RateLimiter(max_attempts=8, window_seconds=3600, lockout_seconds=1800)
forgot_account_limiter = RateLimiter(max_attempts=3, window_seconds=3600, lockout_seconds=3600)


def _hash(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def _issue(session, user: User, kind: str, ttl: timedelta) -> str:
    raw = secrets.token_urlsafe(32)
    session.add(EmailToken(user_id=user.id, kind=kind, token_hash=_hash(raw),
                           expires_at=(utcnow() + ttl).replace(tzinfo=None)))
    session.commit()
    return raw


def _consume(session, raw: str, kind: str) -> User | None:
    row = session.exec(select(EmailToken).where(EmailToken.token_hash == _hash(raw or ""), EmailToken.kind == kind)).first()
    now = utcnow().replace(tzinfo=None)
    if row is None or row.used_at is not None or row.expires_at < now:
        return None
    user = session.get(User, row.user_id)
    if user is None:
        return None
    row.used_at = now
    session.add(row)
    session.commit()
    return user


def has_pending_activation(session, user_id: int) -> bool:
    now = utcnow().replace(tzinfo=None)
    return session.exec(select(EmailToken).where(
        EmailToken.user_id == user_id, EmailToken.kind == "activate",
        EmailToken.used_at == None, EmailToken.expires_at >= now,  # noqa: E711
    )).first() is not None


def _email_taken(session, email: str) -> bool:
    return session.exec(select(User).where(func.lower(User.email) == email.lower())).first() is not None


class RegisterIn(BaseModel):
    username: str
    email: str
    password: str
    display_name: str | None = None
    website: str | None = None          # honeypot: a person never fills this in


class TokenIn(BaseModel):
    token: str


class ForgotIn(BaseModel):
    identifier: str                      # username or email


class ResetIn(BaseModel):
    token: str
    new_password: str


class EnabledIn(BaseModel):
    enabled: bool


GENERIC_SIGNUP = {"message": "Check your email. We sent a link to activate your account."}
GENERIC_FORGOT = {"message": "If that account exists, we sent an email with a link to reset the password."}


@router.post("/register", status_code=status.HTTP_202_ACCEPTED)
def register(payload: RegisterIn, request: Request, session: SessionDep, background: BackgroundTasks):
    cfg = mailer.load(session)
    if not mailer.registration_enabled(session) or not cfg.configured:
        raise HTTPException(status_code=404, detail="Sign-up is not open")
    ip = client_ip(request)
    key = f"register:{ip}"
    wait = register_limiter.retry_after(key)
    if wait:
        raise HTTPException(status_code=429, detail="Too many sign-ups from this address. Try again later.",
                            headers={"Retry-After": str(wait)})
    register_limiter.record_failure(key)         # every attempt counts

    if payload.website:                          # a bot filled the hidden field; look successful and do nothing
        return GENERIC_SIGNUP
    name = payload.username.strip()
    email = payload.email.strip()
    if not _USERNAME_RE.match(name):
        raise HTTPException(status_code=422, detail="Username: 3 to 32 letters, numbers, dots, dashes or underscores")
    if len(email) > 254 or not _EMAIL_RE.match(email):
        raise HTTPException(status_code=422, detail="That does not look like an email address")
    if len(payload.password) < PASSWORD_MIN:
        raise HTTPException(status_code=422, detail=f"The password must be at least {PASSWORD_MIN} characters")
    display = (payload.display_name or "").strip()
    if len(display) > 60 or any(ord(c) < 32 for c in display):
        raise HTTPException(status_code=422, detail="Display name must be at most 60 characters, on one line")
    if session.exec(select(User).where(func.lower(User.username) == name.lower())).first():
        raise HTTPException(status_code=409, detail="That username is taken")
    if _email_taken(session, email):
        # Same answer as a fresh sign-up, so the form cannot be used to find out who has an account.
        logger.info("Sign-up with an address that already has an account: %s", ip)
        return GENERIC_SIGNUP

    user = User(username=name, email=email, display_name=display or None, role=Role.viewer, is_active=False, created_via="signup",
                hashed_password=hash_password(payload.password))
    session.add(user)
    session.commit()
    session.refresh(user)
    raw = _issue(session, user, "activate", timedelta(hours=ACTIVATE_HOURS))
    subject, text, html = mail_templates.activation(display or name, f"{cfg.base_url}/activate?token={raw}", ACTIVATE_HOURS)
    background.add_task(mailer.send_quietly, cfg, email, subject, text, html)
    logger.info("Sign-up from %s: %s", ip, name)
    return GENERIC_SIGNUP


@router.post("/activate")
def activate(payload: TokenIn, session: SessionDep, background: BackgroundTasks):
    user = _consume(session, payload.token, "activate")
    if user is None:
        raise HTTPException(status_code=400, detail="This link has expired or was already used")
    user.is_active = True
    session.add(user)
    session.commit()
    logger.info("Account activated by email link: %s", user.username)
    background.add_task(alerts.notify_signup, user.display_name or user.username, user.email)
    return {"username": user.username}


@router.post("/forgot", status_code=status.HTTP_202_ACCEPTED)
def forgot(payload: ForgotIn, request: Request, session: SessionDep, background: BackgroundTasks):
    cfg = mailer.load(session)
    if not cfg.configured:
        raise HTTPException(status_code=404, detail="Password reset by email is not set up")
    ip = client_ip(request)
    ikey = f"forgot:{ip}"
    wait = forgot_limiter.retry_after(ikey)
    if wait:
        raise HTTPException(status_code=429, detail="Too many requests. Try again later.", headers={"Retry-After": str(wait)})
    forgot_limiter.record_failure(ikey)

    ident = payload.identifier.strip()
    user = None
    if ident:
        user = session.exec(select(User).where(func.lower(User.email) == ident.lower())).first() \
            or session.exec(select(User).where(func.lower(User.username) == ident.lower())).first()
    # Same reply whatever happens, and mail goes only to an address on file for a working local account.
    if user and user.email and user.is_active and user.hashed_password:
        akey = f"forgot-acct:{user.id}"
        if not forgot_account_limiter.retry_after(akey):
            forgot_account_limiter.record_failure(akey)
            raw = _issue(session, user, "reset", timedelta(minutes=RESET_MINUTES))
            subject, text, html = mail_templates.password_reset(
                user.display_name or user.username, f"{cfg.base_url}/reset?token={raw}", RESET_MINUTES)
            background.add_task(mailer.send_quietly, cfg, user.email, subject, text, html)
            logger.info("Password reset mail queued for %s from %s", user.username, ip)
    return GENERIC_FORGOT


@router.post("/reset", status_code=status.HTTP_204_NO_CONTENT)
def reset(payload: ResetIn, session: SessionDep):
    if len(payload.new_password) < PASSWORD_MIN:
        raise HTTPException(status_code=422, detail=f"The new password must be at least {PASSWORD_MIN} characters")
    user = _consume(session, payload.token, "reset")
    if user is None or not user.is_active:
        raise HTTPException(status_code=400, detail="This link has expired or was already used")
    user.hashed_password = hash_password(payload.new_password)
    user.token_version = (user.token_version or 0) + 1
    session.add(user)
    # Any other reset link still outstanding for this account dies with this one.
    for t in session.exec(select(EmailToken).where(EmailToken.user_id == user.id, EmailToken.kind == "reset",
                                                   EmailToken.used_at == None)).all():  # noqa: E711
        t.used_at = utcnow().replace(tzinfo=None)
        session.add(t)
    session.commit()
    logger.warning("Password reset by email link: %s", user.username)


@router.get("/registration-settings")
def get_registration(_: RequireAdmin, session: SessionDep):
    return {"enabled": mailer.registration_enabled(session), "mail_ready": mailer.load(session).configured}


@router.put("/registration-settings")
def put_registration(payload: EnabledIn, admin: RequireAdmin, session: SessionDep):
    if payload.enabled and not mailer.load(session).configured:
        raise HTTPException(status_code=400, detail="Set up mail first (System → Notifications): sign-up sends an activation link")
    mailer.set_registration(session, payload.enabled)
    logger.warning("Sign-up %s by %s", "opened" if payload.enabled else "closed", admin.username)
    return {"enabled": payload.enabled, "mail_ready": True}
