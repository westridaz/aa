import logging
import re
from typing import Annotated

from authlib.integrations.starlette_client import OAuthError
from fastapi import APIRouter, BackgroundTasks, Depends, Form, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from fastapi.security import OAuth2PasswordRequestForm
from sqlmodel import func, select

from ..config import settings
from ..deps import CurrentUser, GUEST_KEY, GUEST_SUBJECT, GuestOrUser, RequireAdmin, SessionDep, guest_enabled, guest_parts, GUEST_PARTS
from ..models import AppSetting, Role, User, utcnow
from ..oidc import oauth, oidc_configured
from ..ratelimit import RateLimiter
from ..schemas import PasswordChange, ProfileUpdate, Token, TotpCode, TotpDisable, TotpPassword, UserRead
from ..security import create_access_token, decrypt_secret, encrypt_secret, hash_password, verify_password
from .. import alerts, audit, mailer, totp

router = APIRouter(prefix="/api/auth", tags=["auth"])

logger = logging.getLogger("adguard_admin.auth")

# Brute-force protection for local logins. Keyed by client IP *and* by username
# so that neither a single source hammering many accounts nor a distributed
# attempt against one account slips through.
login_limiter = RateLimiter(
    max_attempts=settings.login_max_attempts,
    window_seconds=settings.login_window_seconds,
    lockout_seconds=settings.login_lockout_seconds,
)


from ..clientip import client_ip  # noqa: E402,F401  (kept here: other modules import it from auth)


def _accept_second_step(session, user: User, code: str) -> bool:
    """An authenticator code, or one of the one-time recovery codes."""
    secret = decrypt_secret(user.totp_secret) if user.totp_secret else None
    if secret:
        step = totp.verify(secret, code, user.totp_last_step)
        if step is not None:
            user.totp_last_step = step
            session.add(user)
            session.commit()
            return True
    hashed = totp.hash_recovery(code)
    if hashed in (user.totp_recovery or []):
        user.totp_recovery = [h for h in user.totp_recovery if h != hashed]
        session.add(user)
        session.commit()
        logger.warning("Recovery code used by %s (%d left)", user.username, len(user.totp_recovery))
        return True
    return False


def _waiting_for_activation(session, user: User) -> bool:
    from .accounts import has_pending_activation
    return has_pending_activation(session, user.id)


def _find_by_username(session, name: str) -> User | None:
    """Usernames are not case-sensitive at sign-in: "admin" and "Admin" are the same account.

    An exact match always wins, so two legacy accounts that differ only by case still work."""
    name = name.strip()
    exact = session.exec(select(User).where(User.username == name)).first()
    if exact:
        return exact
    loose = session.exec(select(User).where(func.lower(User.username) == name.lower())).all()
    return loose[0] if len(loose) == 1 else None


@router.post("/token", response_model=Token)
def login(
    request: Request,
    form: Annotated[OAuth2PasswordRequestForm, Depends()],
    session: SessionDep,
    otp: Annotated[str | None, Form()] = None,
):
    ip = client_ip(request)
    keys = [f"ip:{ip}", f"user:{form.username.lower()}"]

    for key in keys:
        retry_after = login_limiter.retry_after(key)
        if retry_after:
            logger.warning("Login throttled for %s (retry in %ss)", key, retry_after)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed login attempts. Try again later.",
                headers={"Retry-After": str(retry_after)},
            )

    user = _find_by_username(session, form.username)
    if not user or not user.hashed_password or not verify_password(form.password, user.hashed_password):
        for key in keys:
            if login_limiter.record_failure(key):
                alerts.notify_login_locked_soon(key)
                audit.record(form.username[:80], "auth.locked", key, "", request)
        logger.info("Failed login for username=%r from %s", form.username, ip)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Incorrect username or password")
    if not user.is_active and user.hashed_password and _waiting_for_activation(session, user):
        # Right password, but the activation link has not been used yet: say so instead of "disabled".
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Activate your account first: open the link in the email we sent you")
    if not user.is_active:
        # Counts as a failure: otherwise a disabled account is an unlimited
        # oracle for testing passwords.
        for key in keys:
            login_limiter.record_failure(key)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account disabled")

    if user.totp_enabled:
        if not otp or not otp.strip():
            # The password was right, so say that a code is needed (the form then asks for it).
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Two-step code required",
                headers={"X-OTP-Required": "true"},
            )
        if not _accept_second_step(session, user, otp):
            for key in keys:
                if login_limiter.record_failure(key):
                    alerts.notify_login_locked_soon(key)
                    audit.record(user.username, "auth.locked", key, "", request)
            logger.info("Failed two-step code for username=%r from %s", user.username, ip)
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="That code is not correct",
                                headers={"X-OTP-Required": "true"})

    for key in keys:
        login_limiter.record_success(key)
    user.last_login_at = utcnow()
    session.add(user)
    session.commit()
    audit.record(user.username, "auth.login", "", "", request)
    return Token(access_token=_token_for(user, session))


def _token_for(user: User, session) -> str:
    from ..deps import session_minutes
    return create_access_token(str(user.id), {"role": user.role.value, "username": user.username, "tv": user.token_version or 0},
                               minutes=session_minutes(session))


@router.get("/me", response_model=UserRead)
def me(user: GuestOrUser, session: SessionDep):
    out = UserRead.model_validate(user)
    if user.role != Role.guest:
        from .. import permissions
        from ..deps import needs_two_step_setup
        out.two_step_required = needs_two_step_setup(session, user)
        out.permissions = permissions.caps_for(session, user)
    return out


# --------------------------------------------------------------------------- #
# Own profile: what people may change about themselves
# --------------------------------------------------------------------------- #
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PASSWORD_MIN = 8
AVATAR_COLORS = ("green", "blue", "purple", "pink", "orange", "teal", "red", "slate")


@router.patch("/profile", response_model=UserRead)
def update_profile(payload: ProfileUpdate, user: CurrentUser, session: SessionDep):
    data = payload.model_dump(exclude_unset=True)
    if "display_name" in data:
        name = (data["display_name"] or "").strip()
        if len(name) > 60 or any(ord(c) < 32 for c in name):
            raise HTTPException(status_code=422, detail="Display name must be at most 60 characters, on one line")
        user.display_name = name or None
    if "email" in data:
        email = (data["email"] or "").strip()
        if email and (len(email) > 254 or not _EMAIL_RE.match(email)):
            raise HTTPException(status_code=422, detail="That does not look like an email address")
        user.email = email or None
    if "avatar_color" in data:
        color = data["avatar_color"]
        if color not in (None, "") and color not in AVATAR_COLORS:
            raise HTTPException(status_code=422, detail="Choose one of the colours shown")
        user.avatar_color = color or None
    session.add(user)
    session.commit()
    session.refresh(user)
    return user


@router.post("/password")
def change_password(payload: PasswordChange, request: Request, user: CurrentUser, session: SessionDep):
    if not user.hashed_password:
        raise HTTPException(status_code=400, detail="This account signs in through single sign-on and has no password here")
    key = f"user:{user.username.lower()}"
    retry_after = login_limiter.retry_after(key)
    if retry_after:
        raise HTTPException(status_code=429, detail="Too many attempts. Try again later.", headers={"Retry-After": str(retry_after)})
    if not verify_password(payload.current_password, user.hashed_password):
        login_limiter.record_failure(key)
        raise HTTPException(status_code=400, detail="Your current password is not correct")
    if len(payload.new_password) < PASSWORD_MIN:
        raise HTTPException(status_code=422, detail=f"The new password must be at least {PASSWORD_MIN} characters")
    user.hashed_password = hash_password(payload.new_password)
    user.token_version = (user.token_version or 0) + 1          # every other session signs out
    session.add(user)
    session.commit()
    logger.info("Password changed by %s", user.username)
    audit.record(user.username, "auth.password_change", "", "", request)
    return Token(access_token=_token_for(user, session))                 # this one stays signed in


@router.post("/sessions/revoke")
def sign_out_everywhere(user: CurrentUser, session: SessionDep, request: Request):
    """Sign out every device, this one excepted (it gets a fresh token)."""
    user.token_version = (user.token_version or 0) + 1
    session.add(user)
    session.commit()
    logger.warning("%s signed out of all devices", user.username)
    audit.record(user.username, "auth.sessions_revoke", "", "", request)
    return Token(access_token=_token_for(user, session))


# --------------------------------------------------------------------------- #
# Two-step sign-in (authenticator app). Optional, per account.
# --------------------------------------------------------------------------- #
def _check_password(user: User, password: str) -> None:
    if not user.hashed_password:
        raise HTTPException(status_code=400, detail="This account signs in through single sign-on; use the second step there")
    key = f"user:{user.username.lower()}"
    retry_after = login_limiter.retry_after(key)
    if retry_after:
        raise HTTPException(status_code=429, detail="Too many attempts. Try again later.", headers={"Retry-After": str(retry_after)})
    if not verify_password(password, user.hashed_password):
        login_limiter.record_failure(key)
        raise HTTPException(status_code=400, detail="Your password is not correct")


@router.post("/totp/setup")
def totp_setup(payload: TotpPassword, user: CurrentUser, session: SessionDep):
    _check_password(user, payload.password)
    if user.totp_enabled:
        raise HTTPException(status_code=400, detail="Two-step sign-in is already on")
    secret = totp.new_secret()
    user.totp_secret = encrypt_secret(secret)        # not active until a code from the app has been confirmed
    session.add(user)
    session.commit()
    uri = totp.provisioning_uri(secret, user.username)
    return {"secret": secret, "uri": uri, "qr": totp.qr_svg(uri)}


@router.post("/totp/enable")
def totp_enable(payload: TotpCode, user: CurrentUser, session: SessionDep, request: Request):
    secret = decrypt_secret(user.totp_secret) if user.totp_secret else None
    if user.totp_enabled or not secret:
        raise HTTPException(status_code=400, detail="Start the setup first")
    key = f"user:{user.username.lower()}"
    if login_limiter.retry_after(key):
        raise HTTPException(status_code=429, detail="Too many attempts. Try again later.")
    step = totp.verify(secret, payload.code, 0)
    if step is None:
        login_limiter.record_failure(key)
        raise HTTPException(status_code=400, detail="That code is not correct")
    codes = totp.new_recovery_codes()
    user.totp_enabled = True
    user.totp_last_step = step
    user.totp_recovery = [totp.hash_recovery(c) for c in codes]
    session.add(user)
    session.commit()
    logger.warning("Two-step sign-in turned on for %s", user.username)
    audit.record(user.username, "auth.two_step_on", "", "", request)
    return {"recovery_codes": codes}


@router.post("/totp/recovery")
def totp_new_recovery_codes(payload: TotpDisable, user: CurrentUser, session: SessionDep):
    """Replace the recovery codes with a fresh set (the old ones stop working)."""
    _check_password(user, payload.password)
    if not user.totp_enabled:
        raise HTTPException(status_code=400, detail="Two-step sign-in is not on")
    if not _accept_second_step(session, user, payload.code):
        login_limiter.record_failure(f"user:{user.username.lower()}")
        raise HTTPException(status_code=400, detail="That code is not correct")
    codes = totp.new_recovery_codes()
    user.totp_recovery = [totp.hash_recovery(c) for c in codes]
    session.add(user)
    session.commit()
    logger.warning("New recovery codes made for %s", user.username)
    return {"recovery_codes": codes}


@router.post("/totp/disable", status_code=status.HTTP_204_NO_CONTENT)
def totp_disable(payload: TotpDisable, user: CurrentUser, session: SessionDep, background: BackgroundTasks, request: Request):
    _check_password(user, payload.password)
    if not user.totp_enabled:
        raise HTTPException(status_code=400, detail="Two-step sign-in is not on")
    if not _accept_second_step(session, user, payload.code):
        login_limiter.record_failure(f"user:{user.username.lower()}")
        raise HTTPException(status_code=400, detail="That code is not correct")
    user.totp_enabled = False
    user.totp_secret = None
    user.totp_recovery = []
    user.totp_last_step = 0
    session.add(user)
    session.commit()
    logger.warning("Two-step sign-in turned off for %s", user.username)
    audit.record(user.username, "auth.two_step_off", "", "", request)
    background.add_task(alerts.notify_two_step_off, user.username)


# --------------------------------------------------------------------------- #
# Guest access: off until an admin turns it on. A guest has no account; the
# token carries role "guest" and only endpoints that take GuestOrUser accept it.
# --------------------------------------------------------------------------- #
GUEST_TOKEN_MINUTES = 4 * 60
guest_limiter = RateLimiter(max_attempts=40, window_seconds=600, lockout_seconds=600)


@router.post("/guest", response_model=Token)
def guest_login(request: Request, session: SessionDep):
    ip = client_ip(request)
    key = f"guest:{ip}"
    retry_after = guest_limiter.retry_after(key)
    if retry_after:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )
    if not guest_enabled(session):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Guest access is turned off")
    guest_limiter.record_failure(key)      # every sign-in counts, so one address cannot mint tokens in a loop
    logger.info("Guest sign-in from %s", ip)
    token = create_access_token(GUEST_SUBJECT, {"role": Role.guest.value, "username": "guest"}, minutes=GUEST_TOKEN_MINUTES)
    return Token(access_token=token)


@router.get("/guest-access")
def my_guest_access(_: GuestOrUser, session: SessionDep):
    """The parts a guest may see, so the UI can hide the rest."""
    return guest_parts(session)


@router.get("/guest-settings")
def get_guest_settings(_: RequireAdmin, session: SessionDep):
    return {"enabled": guest_enabled(session), "show": guest_parts(session)}


@router.put("/guest-settings")
def put_guest_settings(payload: dict, user: RequireAdmin, session: SessionDep):
    enabled = bool(payload.get("enabled", guest_enabled(session)))
    show = guest_parts(session)
    sent = payload.get("show")
    if isinstance(sent, dict):
        show.update({p: bool(sent[p]) for p in GUEST_PARTS if p in sent})
    value = {"enabled": enabled, "show": show}
    row = session.get(AppSetting, GUEST_KEY)
    if row is None:
        row = AppSetting(key=GUEST_KEY, value=value)
    else:
        row.value = value
    session.add(row)
    session.commit()
    logger.warning("Guest access %s by %s", "enabled" if enabled else "disabled", user.username)
    return {"enabled": enabled, "show": show}


from .general import get_appearance  # noqa: E402


@router.get("/config")
def auth_config(session: SessionDep):
    mail_ready = mailer.load(session).configured
    """Public endpoint so the SPA can decide whether to show the OIDC button."""
    return {
        "oidc_enabled": oidc_configured(),
        "oidc_label": settings.oidc_button_label,
        "oidc_display_name": settings.oidc_display_name,
        "guest_enabled": guest_enabled(session),
        "signup_enabled": mailer.registration_enabled(session) and mail_ready,
        "reset_enabled": mail_ready,
        "appearance": get_appearance(session),
    }


# --------------------------------------------------------------------------- #
# OIDC
# --------------------------------------------------------------------------- #
@router.get("/oidc/login")
async def oidc_login(request: Request):
    if not oidc_configured():
        raise HTTPException(status_code=404, detail="OIDC not configured")
    return await oauth.oidc.authorize_redirect(request, settings.oidc_redirect_uri)


def _claim_groups(raw) -> list[str]:
    """Normalise whatever the provider put in the `groups` claim into names.

    Most providers send a JSON array; some send one delimited string. Splitting
    that string keeps matching *exact* — a plain substring test would make
    OIDC_ADMIN_GROUP="admins" match a group called "not-admins".
    """
    if isinstance(raw, str):
        return [g for g in re.split(r"[,\s]+", raw) if g]
    if isinstance(raw, (list, tuple)):
        return [g.strip() for g in raw if isinstance(g, str) and g.strip()]
    return []


def _in_admin_group(groups: list[str]) -> bool:
    """True when OIDC_ADMIN_GROUP names one of the groups the IdP sent.

    Kanidm identifies groups by SPN ("adguard-admins@idm.example.com") and also
    sends their UUIDs, so an operator who configured the bare name would never
    match. A bare name therefore also matches an SPN's local part; a configured
    SPN is compared whole, so "ops@a.example.com" never matches
    "ops@b.example.com". Matching stays case-sensitive and exact per component.
    """
    wanted = settings.oidc_admin_group.strip()
    if not wanted:
        return False
    wanted_is_bare = "@" not in wanted
    for group in groups:
        if group == wanted:
            return True
        if wanted_is_bare and group.split("@", 1)[0] == wanted:
            return True
    return False


def _resolve_oidc_user(session, sub: str, username: str, email: str | None) -> User | None:
    """Find the account this OIDC subject already owns, if any.

    Matching on `sub` is always safe — it is the provider's stable identifier and
    we set it ourselves. Matching on a *username* is not: `preferred_username` is
    attacker-controlled at many IdPs, so claiming an existing local account by
    naming yourself after it would be account takeover. Username linking is
    therefore opt-in (OIDC_ALLOW_USERNAME_LINKING) and still refuses any account
    that has a local password, which is the case that actually matters.
    """
    user = session.exec(select(User).where(User.oidc_sub == sub)).first()
    if user:
        return user

    if not settings.oidc_allow_username_linking:
        return None

    candidate = session.exec(select(User).where(User.username == username)).first()
    if candidate is None:
        return None
    if candidate.oidc_sub and candidate.oidc_sub != sub:
        logger.warning(
            "OIDC sub %r tried to link to account %r already bound to a different subject",
            sub, username,
        )
        return None
    if candidate.hashed_password:
        logger.warning(
            "OIDC sub %r matched local account %r by username; refusing to adopt an "
            "account that has a local password.", sub, username,
        )
        return None
    return candidate


@router.get("/oidc/callback")
async def oidc_callback(request: Request, session: SessionDep):
    if not oidc_configured():
        raise HTTPException(status_code=404, detail="OIDC not configured")
    try:
        token = await oauth.oidc.authorize_access_token(request)
    except OAuthError as exc:
        raise HTTPException(status_code=400, detail=f"OIDC error: {exc.error}")

    claims = token.get("userinfo") or {}
    sub = claims.get("sub")
    if not sub:
        raise HTTPException(status_code=400, detail="OIDC response missing subject")

    # Only trust an address the provider says it verified — an unverified email
    # is self-asserted and must not become an identity we key anything on.
    email = claims.get("email") if claims.get("email_verified") else None
    username = claims.get("preferred_username") or email or sub
    groups = _claim_groups(claims.get("groups"))

    is_admin_group = _in_admin_group(groups)

    user = _resolve_oidc_user(session, sub, username, email)

    if not user:
        # Never silently collide with an existing local account.
        if session.exec(select(User).where(User.username == username)).first():
            logger.warning("OIDC login for %r blocked: username already taken locally", username)
            raise HTTPException(
                status_code=409,
                detail=(
                    "An account with this username already exists. An administrator must "
                    "link it to your identity provider."
                ),
            )
        role = Role.admin if is_admin_group else Role(settings.oidc_default_role)
        user = User(username=username, email=email, oidc_sub=sub, role=role, is_active=True)
        session.add(user)
    else:
        user.oidc_sub = sub
        if email:
            user.email = email
        # Promote to admin if they're in the admin group; never auto-demote.
        if is_admin_group:
            user.role = Role.admin
        session.add(user)
    session.commit()
    session.refresh(user)

    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account disabled")

    user.last_login_at = utcnow()
    session.add(user)
    session.commit()
    access = _token_for(user, session)
    # Hand the token to the SPA via fragment so it never hits server logs.
    return RedirectResponse(url=f"{settings.frontend_url}/login#token={access}")
