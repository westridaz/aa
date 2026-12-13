from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from sqlmodel import Session

from .database import get_session
from .config import settings
from .models import AppSetting, Role, User
from .security import decode_access_token

GUEST_SUBJECT = "guest"
GUEST_KEY = "guest_access"

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/token", auto_error=True)

SessionDep = Annotated[Session, Depends(get_session)]


SECURITY_KEY = "security"
# What a person who still has to set up two-step sign-in may do: see who they are, set it up, and (admins) change the rule.
_TWO_STEP_OK = ("/api/auth/me", "/api/auth/totp/setup", "/api/auth/totp/enable", "/api/security-settings")   # the last one lets an admin always switch the rule off


SESSION_CHOICES = (1, 4, 12, 24, 168)          # hours a sign-in lasts; 12 is the long-standing default


def session_hours(session: Session) -> int:
    """How long a new sign-in stays valid, as the admin set it (existing tokens keep their own expiry)."""
    row = session.get(AppSetting, SECURITY_KEY)
    hours = row.value.get("session_hours") if row and isinstance(row.value, dict) else None
    return hours if hours in SESSION_CHOICES else 12


def session_minutes(session: Session) -> int:
    """Token lifetime: the admin's choice if there is one, else ACCESS_TOKEN_EXPIRE_MINUTES (12 h by default)."""
    row = session.get(AppSetting, SECURITY_KEY)
    if row and isinstance(row.value, dict) and row.value.get("session_hours") in SESSION_CHOICES:
        return row.value["session_hours"] * 60
    return settings.access_token_expire_minutes


def two_step_required(session: Session) -> bool:
    """The admin switch: everybody who signs in with a password must use two-step sign-in."""
    row = session.get(AppSetting, SECURITY_KEY)
    return bool(row and isinstance(row.value, dict) and row.value.get("require_two_step"))


def needs_two_step_setup(session: Session, user: User) -> bool:
    """True for someone who must set it up before doing anything else. Single sign-on users are
    exempt: their identity provider decides how they prove who they are."""
    return bool(two_step_required(session) and not user.totp_enabled and not user.oidc_sub)


def get_current_user(
    token: Annotated[str, Depends(oauth2_scheme)],
    session: SessionDep,
    request: Request = None,
) -> User:
    credentials_exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = decode_access_token(token)
        user_id = payload.get("sub")
        if user_id is None:
            raise credentials_exc
    except jwt.PyJWTError:
        raise credentials_exc

    if user_id == GUEST_SUBJECT:
        # A guest token is valid only on the few endpoints that ask for it with
        # GuestOrUser. Everywhere else it is refused, so new endpoints stay closed.
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not available to guests")
    try:
        user = session.get(User, int(user_id))
    except (TypeError, ValueError):
        raise credentials_exc
    if user is None or not user.is_active:
        raise credentials_exc
    if int(payload.get("tv", 0)) != (user.token_version or 0):
        raise credentials_exc               # signed out everywhere (or the password changed) since this token was made
    if request is not None and request.url.path not in _TWO_STEP_OK and needs_two_step_setup(session, user):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="two_step_required")
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def get_user_or_guest(
    token: Annotated[str, Depends(oauth2_scheme)],
    session: SessionDep,
    request: Request = None,
) -> User:
    """Like get_current_user, but also accepts a guest token (never stored; role guest)."""
    try:
        payload = decode_access_token(token)
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if payload.get("sub") == GUEST_SUBJECT and payload.get("role") == Role.guest.value:
        if not guest_enabled(session):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Guest access is turned off")
        return User(id=0, username="guest", role=Role.guest, is_active=True)
    return get_current_user(token, session, request)


GuestOrUser = Annotated[User, Depends(get_user_or_guest)]


def guest_enabled(session: Session) -> bool:
    row = session.get(AppSetting, GUEST_KEY)
    return bool(row and isinstance(row.value, dict) and row.value.get("enabled"))


GUEST_PARTS = ("backends", "lists", "sources", "insights")


def guest_parts(session: Session) -> dict[str, bool]:
    """Which parts a guest may see. Everything is on until an admin turns a part off."""
    row = session.get(AppSetting, GUEST_KEY)
    saved = row.value.get("show", {}) if row and isinstance(row.value, dict) else {}
    return {p: bool(saved.get(p, True)) for p in GUEST_PARTS}


def guest_gate(session: Session, user: User, part: str) -> None:
    """Refuse a guest the part an admin switched off; other users pass."""
    if user.role == Role.guest and not guest_parts(session)[part]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not shown to guests")

# Role hierarchy: admin > editor > viewer
_ROLE_RANK = {Role.guest: -1, Role.viewer: 0, Role.editor: 1, Role.admin: 2}


def user_has_role(user: User, minimum: Role) -> bool:
    """True when `user` holds at least `minimum`. Shared with the UI proxy, which
    authorizes from a cookie rather than through the dependency chain."""
    return _ROLE_RANK.get(user.role, -1) >= _ROLE_RANK[minimum]


def require_role(minimum: Role):
    def checker(user: CurrentUser) -> User:
        if not user_has_role(user, minimum):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires {minimum.value} role or higher",
            )
        return user

    return checker


def require_cap(cap: str):
    """Allowed for admins, and for editors and viewers when the admin has granted `cap` to their role."""
    def checker(user: CurrentUser, session: SessionDep) -> User:
        from . import permissions
        if not permissions.can(session, user, cap):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Your role may not do this")
        return user

    return checker


def cap_dep(cap: str):
    return Annotated[User, Depends(require_cap(cap))]


RequireEditor = Annotated[User, Depends(require_role(Role.editor))]
RequireAdmin = Annotated[User, Depends(require_role(Role.admin))]
