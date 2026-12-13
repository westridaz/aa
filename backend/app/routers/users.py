import logging

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, status
from sqlmodel import func, select

from .. import alerts, audit
from ..deps import RequireAdmin, SessionDep
from ..models import User
from ..schemas import UserCreate, UserRead, UserUpdate
from ..security import hash_password

def _taken(session, name: str, except_id: int | None = None) -> bool:
    rows = session.exec(select(User).where(func.lower(User.username) == name.lower())).all()
    return any(r.id != except_id for r in rows)


router = APIRouter(prefix="/api/users", tags=["users"])


@router.get("", response_model=list[UserRead])
def list_users(_: RequireAdmin, session: SessionDep):
    from .accounts import has_pending_activation
    out = []
    for u in session.exec(select(User)).all():
        row = UserRead.model_validate(u)
        row.pending_activation = (not u.is_active) and has_pending_activation(session, u.id)
        out.append(row)
    return out


@router.post("", response_model=UserRead, status_code=status.HTTP_201_CREATED)
def create_user(payload: UserCreate, admin: RequireAdmin, session: SessionDep, background: BackgroundTasks, request: Request):
    name = payload.username.strip()
    if not name:
        raise HTTPException(status_code=422, detail="Username is required")
    if _taken(session, name):
        raise HTTPException(status_code=409, detail="Username already exists")
    user = User(
        username=name,
        email=payload.email,
        role=payload.role,
        hashed_password=hash_password(payload.password),
    )
    session.add(user)
    session.commit()
    session.refresh(user)
    background.add_task(alerts.notify_user_changed, admin.username, f"added the user {user.username} ({user.role.value})")
    audit.record(admin.username, "user.create", user.username, f"role {user.role.value}", request)
    return user


@router.patch("/{user_id}", response_model=UserRead)
def update_user(user_id: int, payload: UserUpdate, admin: RequireAdmin, session: SessionDep, background: BackgroundTasks, request: Request):
    user = session.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    data = payload.model_dump(exclude_unset=True)
    password_set = bool(data.get("password"))
    old_role, old_active = user.role.value, user.is_active
    if "password" in data and data["password"]:
        user.hashed_password = hash_password(data.pop("password"))
        user.token_version = (user.token_version or 0) + 1
    else:
        data.pop("password", None)
    # Guard against an admin locking themselves out.
    if user.id == admin.id and ("role" in data and data["role"] != user.role.value or data.get("is_active") is False):
        raise HTTPException(status_code=400, detail="You cannot change your own role or disable yourself")
    if "username" in data:
        name = (data["username"] or "").strip()
        if not name:
            raise HTTPException(status_code=422, detail="Username is required")
        if _taken(session, name, user.id):
            raise HTTPException(status_code=409, detail="Username already exists")
        data["username"] = name
    for key, value in data.items():
        setattr(user, key, value)
    session.add(user)
    session.commit()
    session.refresh(user)
    if password_set:
        background.add_task(alerts.notify_password_set, admin.username, user.username)
        audit.record(admin.username, "user.password_set", user.username, "", request)
    if user.role.value != old_role:
        background.add_task(alerts.notify_user_changed, admin.username, f"changed the role of {user.username} from {old_role} to {user.role.value}")
        audit.record(admin.username, "user.update", user.username, f"role {old_role} to {user.role.value}", request)
    if user.is_active != old_active:
        background.add_task(alerts.notify_user_changed, admin.username, f"{'enabled' if user.is_active else 'disabled'} the user {user.username}")
        audit.record(admin.username, "user.update", user.username, "enabled" if user.is_active else "disabled", request)
    return user


@router.post("/{user_id}/resend-activation")
def resend_activation(user_id: int, admin: RequireAdmin, session: SessionDep, request: Request):
    """A new activation link for someone who signed up but never clicked the first one."""
    from .. import mail_templates, mailer
    from ..models import EmailToken, utcnow
    from .accounts import ACTIVATE_HOURS, _issue

    user = session.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if user.is_active:
        raise HTTPException(status_code=400, detail="This account is already active")
    if not user.email:
        raise HTTPException(status_code=400, detail="This account has no email address")
    cfg = mailer.load(session)
    if not cfg.configured:
        raise HTTPException(status_code=400, detail="Set up an email channel first (System → Notifications)")
    now = utcnow().replace(tzinfo=None)
    for old in session.exec(select(EmailToken).where(EmailToken.user_id == user.id, EmailToken.kind == "activate", EmailToken.used_at == None)).all():  # noqa: E711
        old.used_at = now                                      # the earlier links stop working
        session.add(old)
    session.commit()
    from datetime import timedelta
    raw = _issue(session, user, "activate", timedelta(hours=ACTIVATE_HOURS))
    subject, text, html = mail_templates.activation(user.display_name or user.username, f"{cfg.base_url}/activate?token={raw}", ACTIVATE_HOURS)
    try:
        mailer.send(cfg, user.email, subject, text, html)
    except mailer.MailError as exc:
        raise HTTPException(status_code=502, detail=f"The email could not be sent: {exc}")
    logging.getLogger("adguard_admin.users").warning("Activation email sent again to %s by %s", user.username, admin.username)
    audit.record(admin.username, "user.resend_activation", user.username, "", request)
    return {"sent_to": user.email}


@router.post("/{user_id}/totp-reset", status_code=status.HTTP_204_NO_CONTENT)
def reset_totp(user_id: int, admin: RequireAdmin, session: SessionDep, background: BackgroundTasks, request: Request):
    """For someone who lost their phone and their recovery codes."""
    user = session.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    user.totp_enabled = False
    user.totp_secret = None
    user.totp_recovery = []
    user.totp_last_step = 0
    session.add(user)
    session.commit()
    logging.getLogger("adguard_admin.users").warning("Two-step sign-in reset for %s by %s", user.username, admin.username)
    background.add_task(alerts.notify_two_step_off, user.username, admin.username)
    audit.record(admin.username, "user.two_step_reset", user.username, "", request)


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(user_id: int, admin: RequireAdmin, session: SessionDep, background: BackgroundTasks, request: Request):
    user = session.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if user.id == admin.id:
        raise HTTPException(status_code=400, detail="You cannot delete yourself")
    from ..models import EmailToken
    for t in session.exec(select(EmailToken).where(EmailToken.user_id == user.id)).all():
        session.delete(t)
    gone = user.username
    session.delete(user)
    session.commit()
    background.add_task(alerts.notify_user_changed, admin.username, f"removed the user {gone}")
    audit.record(admin.username, "user.delete", gone, "", request)
