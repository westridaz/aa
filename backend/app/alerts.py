"""Mail alerts: a backend that stays down, a list source that keeps failing, a list that changes a lot.

A loop looks at the stored state once a minute and sends one digest per round, so a power cut that
takes three servers down is one email, not three. An item has to stay wrong for a while before it
is reported (so a restart does not page anyone), and is reported once, plus once when it recovers.
"""
from __future__ import annotations

import asyncio
import logging
import re
from datetime import datetime, timezone
from typing import Any

from sqlmodel import Session, select

from . import mail_templates, mailer
from .database import engine
from .models import AppSetting, ListEvent, ListSource, Role, Server, SyncStatus, User

logger = logging.getLogger("adguard_admin.alerts")

SETTINGS_KEY = "alerts"
STATE_KEY = "alert_state"
LOG_KEY = "alert_log"
CHECK_SECONDS = 60
DOWN_AFTER = 3          # checks in a row before a backend counts as down (about 3 minutes)
FAIL_AFTER = 10         # checks in a row before a source counts as failing (about 10 minutes)
LOG_KEEP = 30
MAX_RECIPIENTS = 20

EVENTS = {
    "backend_down": "A backend stops answering",
    "backend_recovered": "A backend comes back",
    "source_failing": "A list source keeps failing",
    "source_recovered": "A failing list source recovers",
    "list_change": "A list source changes a lot at once",
    "signup": "Someone activates a new account",
    "backup_failed": "A scheduled backup fails",
    "backup_restored": "A backup is restored",
}
DEFAULTS: dict[str, Any] = {
    "enabled": False,
    "recipients": [],
    "events": {k: True for k in EVENTS},
    "change_percent": 10,
}
_EMAIL_RE = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$")


# --------------------------------------------------------------------------- #
# settings
# --------------------------------------------------------------------------- #
def get_settings(session: Session) -> dict:
    row = session.get(AppSetting, SETTINGS_KEY)
    saved = row.value if row and isinstance(row.value, dict) else {}
    events = {k: bool((saved.get("events") or {}).get(k, True)) for k in EVENTS}
    pct = saved.get("change_percent", DEFAULTS["change_percent"])
    return {
        "enabled": bool(saved.get("enabled", False)),
        "recipients": [r for r in saved.get("recipients", []) if isinstance(r, str)],
        "events": events,
        "change_percent": pct if isinstance(pct, int) and 1 <= pct <= 100 else DEFAULTS["change_percent"],
    }


def save_settings(session: Session, data: dict) -> None:
    row = session.get(AppSetting, SETTINGS_KEY)
    if row is None:
        row = AppSetting(key=SETTINGS_KEY, value=data)
    else:
        row.value = data
    session.add(row)
    session.commit()


def parse_recipients(raw: str | list[str]) -> list[str]:
    items = re.split(r"[,;\s]+", raw) if isinstance(raw, str) else list(raw)
    out: list[str] = []
    for item in items:
        item = item.strip()
        if not item:
            continue
        if not _EMAIL_RE.match(item) or len(item) > 254:
            raise ValueError(f"'{item}' is not an email address")
        if item.lower() not in [o.lower() for o in out]:
            out.append(item)
    if len(out) > MAX_RECIPIENTS:
        raise ValueError(f"At most {MAX_RECIPIENTS} recipients")
    return out


def effective_recipients(session: Session, settings: dict | None = None) -> list[str]:
    """The addresses that get alerts: the list an admin typed, or else every active admin with an email."""
    s = settings or get_settings(session)
    if s["recipients"]:
        return s["recipients"]
    rows = session.exec(select(User).where(User.role == Role.admin, User.is_active == True)).all()  # noqa: E712
    return [u.email for u in rows if u.email]


def get_log(session: Session) -> list[dict]:
    row = session.get(AppSetting, LOG_KEY)
    return list(row.value) if row and isinstance(row.value, list) else []


def _append_log(session: Session, items: list[tuple[str, str, str]]) -> None:
    log = get_log(session)
    now = datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds")
    log = ([{"at": now, "level": lvl, "kind": kind, "text": text} for lvl, kind, text in reversed(items)] + log)[:LOG_KEEP]
    row = session.get(AppSetting, LOG_KEY)
    if row is None:
        row = AppSetting(key=LOG_KEY, value=log)
    else:
        row.value = log
    session.add(row)
    session.commit()


# --------------------------------------------------------------------------- #
# the check
# --------------------------------------------------------------------------- #
def _load_state(session: Session) -> dict:
    row = session.get(AppSetting, STATE_KEY)
    st = dict(row.value) if row and isinstance(row.value, dict) else {}
    st.setdefault("servers", {})
    st.setdefault("sources", {})
    return st


def _save_state(session: Session, st: dict) -> None:
    row = session.get(AppSetting, STATE_KEY)
    if row is None:
        row = AppSetting(key=STATE_KEY, value=st)
    else:
        row.value = st
    session.add(row)
    session.commit()


def collect(session: Session, settings: dict) -> list[tuple[str, str, str]]:
    """Update the stored state from what the app knows now; return what is worth telling: (level, kind, text)."""
    st = _load_state(session)
    ev = settings["events"]
    found: list[tuple[str, str, str]] = []

    # ---- backends ----
    seen = set()
    for s in session.exec(select(Server)).all():
        key = str(s.id)
        seen.add(key)
        rec = st["servers"].setdefault(key, {"down": 0, "notified": False})
        if not s.enabled or s.status == SyncStatus.provisioning:
            continue
        if s.status == SyncStatus.online:
            if rec["notified"] and ev["backend_recovered"]:
                found.append(("ok", "backend_recovered", f"Backend {s.name} is back online."))
            rec["down"], rec["notified"] = 0, False
        else:
            rec["down"] += 1
            if rec["down"] >= DOWN_AFTER and not rec["notified"]:
                rec["notified"] = True
                if ev["backend_down"]:
                    found.append(("bad", "backend_down", f"Backend {s.name} is not answering ({s.status.value})."))
    for key in list(st["servers"]):
        if key not in seen:
            del st["servers"][key]

    # ---- list sources ----
    seen = set()
    sources = session.exec(select(ListSource)).all()
    for src in sources:
        key = str(src.id)
        seen.add(key)
        rec = st["sources"].setdefault(key, {"fail": 0, "notified": False})
        if src.enabled and src.last_error:
            rec["fail"] += 1
            if rec["fail"] >= FAIL_AFTER and not rec["notified"]:
                rec["notified"] = True
                if ev["source_failing"]:
                    found.append(("bad", "source_failing", f"List source {src.name} keeps failing to refresh."))
        else:
            if rec["notified"] and ev["source_recovered"]:
                found.append(("ok", "source_recovered", f"List source {src.name} refreshes again."))
            rec["fail"], rec["notified"] = 0, False
    for key in list(st["sources"]):
        if key not in seen:
            del st["sources"][key]

    # ---- big changes (only what happened since the last look) ----
    names = {s.id: s.name for s in sources}
    last = st.get("last_event_id")
    newest = session.exec(select(ListEvent).order_by(ListEvent.id.desc()).limit(1)).first()
    if last is None:
        st["last_event_id"] = newest.id if newest else 0       # do not report history on the first look
    elif newest and newest.id > last:
        for e in session.exec(select(ListEvent).where(ListEvent.id > last).order_by(ListEvent.id)).all():
            if e.ok and e.total and e.added is not None:
                pct = (e.added + (e.removed or 0)) * 100 / max(e.total, 1)
                if pct >= settings["change_percent"] and ev["list_change"] and (e.added + (e.removed or 0)) >= 100:
                    found.append(("info", "list_change", f"{names.get(e.source_id, 'A source')} changed by {pct:.0f}%: "
                                  f"{e.added:,} added, {(e.removed or 0):,} removed (now {e.total:,} rules)."))
        st["last_event_id"] = newest.id
    _save_state(session, st)
    return found


def _subject(items: list[tuple[str, str, str]]) -> str:
    bad = [i for i in items if i[0] == "bad"]
    if len(items) == 1:
        return "AdGuard Admin: " + items[0][2].rstrip(".")
    return f"AdGuard Admin: {len(bad)} problem{'s' if len(bad) != 1 else ''}, {len(items)} updates" if bad else f"AdGuard Admin: {len(items)} updates"


def deliver(session: Session, items: list[tuple[str, str, str]], settings: dict | None = None) -> int:
    """Mail one digest to everyone who should get it. Returns how many addresses it went to."""
    if not items:
        return 0
    cfg = mailer.load(session)
    to = effective_recipients(session, settings)
    if not cfg.configured or not to:
        logger.warning("Alert not sent: %s", "mail is not set up" if not cfg.configured else "no recipients")
        return 0
    subject, text, html = mail_templates.alert_digest([(lvl, txt) for lvl, _k, txt in items], cfg.base_url, _subject(items))
    for addr in to:
        mailer.send_quietly(cfg, addr, subject, text, html)
    _append_log(session, items)
    logger.info("Alert digest (%d items) sent to %d address(es)", len(items), len(to))
    return len(to)


def run_check() -> int:
    with Session(engine) as session:
        settings = get_settings(session)
        if not settings["enabled"]:
            return 0
        items = collect(session, settings)
        return deliver(session, items, settings)


async def alert_loop() -> None:
    await asyncio.sleep(30)                     # let the first reconcile run before looking
    while True:
        try:
            await asyncio.to_thread(run_check)
        except asyncio.CancelledError:
            raise
        except Exception:                       # never let one bad round stop the loop
            logger.exception("Alert check failed")
        await asyncio.sleep(CHECK_SECONDS)


def notify_signup(user_name: str, email: str | None) -> None:
    """A new account has just been activated. Runs in a background task."""
    with Session(engine) as session:
        s = get_settings(session)
        if s["enabled"] and s["events"]["signup"]:
            deliver(session, [("info", "signup", f"{user_name}{' (' + email + ')' if email else ''} activated a new account (Viewer).")], s)


def notify_backup_failed(reason: str) -> None:
    """The scheduled backup did not work. Called from the backup loop (a worker thread)."""
    with Session(engine) as session:
        s = get_settings(session)
        if s["enabled"] and s["events"]["backup_failed"]:
            deliver(session, [("bad", "backup_failed", f"The scheduled backup failed: {reason}")], s)


def notify_backup_restored(by: str, source: str, before: dict | None = None) -> None:
    """The database was replaced by a backup. `before` is the alert setup from before the restore, so
    an old backup that predates the alert settings cannot silence the very mail that reports it."""
    with Session(engine) as session:
        s = before or get_settings(session)
        if s["enabled"] and s["events"].get("backup_restored", True):
            deliver(session, [("info", "backup_restored", f"The database was restored from {source} by {by}.")], s)
