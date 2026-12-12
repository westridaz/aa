"""What each role may do.

Administrators may do everything. For Editors and Viewers the admin chooses, per area, whether they
may make changes there. The defaults match the roles before this was configurable: an Editor may
change everything an admin may except users, backups, notifications and settings of the app itself;
a Viewer may only look. Guests never get any of these.
"""
from __future__ import annotations

from sqlmodel import Session

from .models import AppSetting, Role, User

KEY = "permissions"

# key, group. Labels live in the UI so they can be translated.
CAPS: list[tuple[str, str]] = [
    ("zones", "Fleet"),
    ("servers", "Fleet"),
    ("load_balancers", "Fleet"),
    ("provision", "Fleet"),
    ("sync", "Fleet"),
    ("updates", "Fleet"),
    ("server_ui", "Fleet"),
    ("records", "DNS"),
    ("upstreams", "DNS"),
    ("filtering", "DNS"),
    ("lists", "DNS"),
    ("clients", "DNS"),
    ("settings", "DNS"),
    ("querylog", "Insights"),
]
CAP_KEYS = [k for k, _ in CAPS]
READ_ONLY = {"querylog"}                        # things a viewer may do by default (looking, not changing)

DEFAULTS = {
    "editor": list(CAP_KEYS),
    "viewer": sorted(READ_ONLY),
}


def get_matrix(session: Session) -> dict[str, list[str]]:
    row = session.get(AppSetting, KEY)
    saved = row.value if row and isinstance(row.value, dict) else {}
    out: dict[str, list[str]] = {}
    for role in ("editor", "viewer"):
        have = saved.get(role)
        if isinstance(have, list):
            out[role] = [k for k in CAP_KEYS if k in have]
        else:
            out[role] = list(DEFAULTS[role])
    return out


def save_matrix(session: Session, matrix: dict[str, list[str]]) -> dict[str, list[str]]:
    clean = {role: [k for k in CAP_KEYS if k in set(matrix.get(role, []))] for role in ("editor", "viewer")}
    row = session.get(AppSetting, KEY)
    if row is None:
        row = AppSetting(key=KEY, value=clean)
    else:
        row.value = clean
    session.add(row)
    session.commit()
    return clean


def reset(session: Session) -> None:
    row = session.get(AppSetting, KEY)
    if row is not None:
        session.delete(row)
        session.commit()


def caps_for(session: Session, user: User) -> list[str]:
    if user.role == Role.admin:
        return list(CAP_KEYS)
    if user.role in (Role.editor, Role.viewer):
        return get_matrix(session)[user.role.value]
    return []


def can(session: Session, user: User, cap: str) -> bool:
    return cap in caps_for(session, user)
