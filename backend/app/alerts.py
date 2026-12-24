"""Alerts: a backend that stays down, a list source that keeps failing, a list that changes a lot,
backups, new accounts.

A loop looks at the stored state once a minute and sends one digest per channel per round, so a power
cut that takes three servers down is one message, not three. An item has to stay wrong for a while
before it is reported (so a restart does not page anyone), and is reported once, plus once when it
recovers. Where it goes is up to the notification channels an admin set up: each one is an email list
or a set of webhook URLs (Apprise), and each picks the events it wants.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
from datetime import datetime, timedelta, timezone

from sqlmodel import Session, select

from . import mail_templates, mailer
from .database import engine
from .models import AppSetting, ListEvent, ListSource, NotificationChannel, Role, Server, SyncStatus, User
from .security import decrypt_secret, encrypt_secret

logger = logging.getLogger("adguard_admin.alerts")

SETTINGS_KEY = "alerts"          # now only holds the list-change threshold (and, from older versions, a single email setup)
STATE_KEY = "alert_state"
LOG_KEY = "alert_log"
MIGRATED_KEY = "alert_channels_migrated"
CHECK_SECONDS = 60
DOWN_AFTER = 3          # checks in a row before a backend counts as down (about 3 minutes)
FAIL_AFTER = 10         # checks in a row before a source counts as failing (about 10 minutes)
LOG_KEEP = 30
BACKUP_MISSING_AFTER = timedelta(hours=36)
DISK_LOW_BYTES = 1024**3        # under 1 GB free
DISK_LOW_PERCENT = 5            # or under 5% free
MAX_RECIPIENTS = 20
MAX_CHANNELS = 20
MAX_URLS = 10

EVENTS = {
    "backend_down": "A backend stops answering",
    "backend_recovered": "A backend comes back",
    "source_failing": "A list source keeps failing",
    "source_recovered": "A failing list source recovers",
    "list_change": "A list source changes a lot at once",
    "signup": "Someone activates a new account",
    "backup_failed": "A scheduled backup fails",
    "backup_done": "A scheduled backup succeeds",
    "backup_restored": "A backup is restored",
    "backup_recovered": "A backup works again after a failure",
    "backup_missing": "No successful backup for 36 hours",
    "disk_low": "Free space on the server is low",
    "user_changed": "An admin adds, removes or changes a user",
    "password_set": "An admin sets someone's password",
    "two_step_off": "Someone's two-step sign-in is turned off",
    "security_changed": "The two-step requirement or role permissions change",
    "login_locked": "Sign-ins are locked after repeated failures",
    "cert_expiring": "A certificate is about to expire or has expired",
    "cert_renewed": "A renewed certificate was imported",
    "cert_delivery_failed": "A host does not accept a certificate",
    "cert_import_failed": "The certificate importer fails or no longer reports",
    "cert_foreign_writer": "Something else writes the certificate files on a host",
}
EVENT_GROUPS = [
    ("Servers", ["backend_down", "backend_recovered"]),
    ("Lists", ["source_failing", "source_recovered", "list_change"]),
    ("Accounts", ["signup"]),
    ("Certificates", ["cert_expiring", "cert_renewed", "cert_import_failed", "cert_delivery_failed", "cert_foreign_writer"]),
    ("Backups", ["backup_failed", "backup_recovered", "backup_missing", "backup_done", "backup_restored", "disk_low"]),
    ("Security", ["user_changed", "password_set", "two_step_off", "security_changed", "login_locked"]),
]
EVENT_DEFAULT_OFF = {"backup_done", "disk_low"}       # a daily "all fine" would only be noise unless asked for
DEFAULT_PERCENT = 10
BLOCKED_SCHEMES = {"dbus", "kde", "qt", "glib", "gnome", "macosx", "windows", "syslog", "xbmc", "kodi"}
_EMAIL_RE = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$")


# --------------------------------------------------------------------------- #
# settings
# --------------------------------------------------------------------------- #
def _legacy(session: Session) -> dict:
    row = session.get(AppSetting, SETTINGS_KEY)
    return dict(row.value) if row and isinstance(row.value, dict) else {}


def get_threshold(session: Session) -> int:
    pct = _legacy(session).get("change_percent", DEFAULT_PERCENT)
    return pct if isinstance(pct, int) and 1 <= pct <= 100 else DEFAULT_PERCENT


def set_threshold(session: Session, pct: int) -> None:
    data = _legacy(session)
    data["change_percent"] = pct
    row = session.get(AppSetting, SETTINGS_KEY)
    if row is None:
        row = AppSetting(key=SETTINGS_KEY, value=data)
    else:
        row.value = data
    session.add(row)
    session.commit()


def default_events() -> dict[str, bool]:
    return {k: k not in EVENT_DEFAULT_OFF for k in EVENTS}


def clean_events(raw: dict | None, fallback_on: bool = True) -> dict[str, bool]:
    raw = raw or {}
    base = default_events()
    return {k: bool(raw[k]) if k in raw else (base[k] if fallback_on else False) for k in EVENTS}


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


def parse_urls(raw: str | list[str]) -> list[str]:
    """Webhook URLs, one per line; each must be something Apprise understands."""
    import apprise

    items = [u.strip() for u in (raw.splitlines() if isinstance(raw, str) else raw)]
    items = [u for u in items if u and not u.startswith("#")]
    if not items:
        raise ValueError("Enter at least one webhook URL")
    if len(items) > MAX_URLS:
        raise ValueError(f"At most {MAX_URLS} URLs per channel")
    out: list[str] = []
    for u in items:
        scheme = u.split(":", 1)[0].lower()
        if len(u) > 2000 or "://" not in u or scheme in BLOCKED_SCHEMES:
            raise ValueError(f"'{u[:60]}' is not a supported URL")
        if not apprise.Apprise().add(u):
            raise ValueError(f"'{u[:60]}' is not a URL any of the built-in channels understand")
        out.append(u)
    return out


# --------------------------------------------------------------------------- #
# channels
# --------------------------------------------------------------------------- #
def channel_urls(ch: NotificationChannel) -> list[str]:
    raw = decrypt_secret(ch.urls_enc) if ch.urls_enc else None
    try:
        data = json.loads(raw) if raw else []
    except ValueError:
        return []
    return [u for u in data if isinstance(u, str)]


def set_channel_urls(ch: NotificationChannel, urls: list[str]) -> None:
    ch.urls_enc = encrypt_secret(json.dumps(urls)) if urls else None


def channels(session: Session) -> list[NotificationChannel]:
    return list(session.exec(select(NotificationChannel).order_by(NotificationChannel.id)).all())


def active_channels(session: Session) -> list[NotificationChannel]:
    return [c for c in channels(session) if c.enabled]


def snapshot(session: Session) -> list[dict]:
    """The enabled channels as plain data, so they can still be used after the database is replaced."""
    return [{"kind": c.kind, "recipients": list(c.recipients or []), "urls": channel_urls(c), "events": clean_events(c.events),
             "mail": mailer.from_channel(c) if c.kind == "email" else None}
            for c in active_channels(session)]


def admin_emails(session: Session) -> list[str]:
    rows = session.exec(select(User).where(User.role == Role.admin, User.is_active == True)).all()  # noqa: E712
    return [u.email for u in rows if u.email]


def migrate(session: Session) -> None:
    migrate_legacy(session)
    migrate_mail(session)


def migrate_mail(session: Session) -> None:
    """Older versions had one mail server for the whole app. It now lives on the email channels: copy it to
    each one that has none, and mark one of them for account emails, so nothing stops working."""
    if session.get(AppSetting, "mail_moved") is not None:
        return
    row = session.get(AppSetting, mailer.MAIL_KEY)
    if row is not None and isinstance(row.value, dict) and row.value.get("host") and row.value.get("from_address"):
        old = dict(row.value)
        emails = [c for c in channels(session) if c.kind == "email"]
        if not emails:
            ch = NotificationChannel(name="Email", kind="email", enabled=False, recipients=[], events=clean_events(None))
            session.add(ch)
            emails = [ch]
        for c in emails:
            if not mailer.from_channel(c).configured:
                c.smtp = dict(old)
        first = next((c for c in emails if c.enabled), emails[0])
        first.account_mail = True
        session.add_all(emails)
        session.delete(row)
    session.add(AppSetting(key="mail_moved", value={"done": True}))
    session.commit()


def migrate_legacy(session: Session) -> None:
    """Older versions had one email setup. Turn it into a channel once, so nothing stops working."""
    if session.get(AppSetting, MIGRATED_KEY) is not None:
        return
    old = _legacy(session)
    if old.get("enabled"):
        ch = NotificationChannel(name="Email", kind="email", enabled=True, recipients=[r for r in old.get("recipients", []) if isinstance(r, str)],
                                 events=clean_events(old.get("events")))
        session.add(ch)
    session.add(AppSetting(key=MIGRATED_KEY, value={"done": True}))
    session.commit()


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
            if e.ok and e.total and e.added is not None and ev["list_change"]:
                name = names.get(e.source_id, "A source")
                added, removed = e.added, (e.removed or 0)
                grew = added * 100 / max(e.total, 1) >= settings["change_percent"] and added >= 100
                shrank = removed * 100 / max(e.total, 1) >= settings["change_percent"] and removed >= 100
                if grew or shrank:                                     # each direction on its own: more rules, or fewer
                    parts = []
                    if grew:
                        parts.append(f"grew by {added * 100 / max(e.total, 1):.0f}% ({added:,} added)")
                    if shrank:
                        parts.append(f"shrank by {removed * 100 / max(e.total, 1):.0f}% ({removed:,} removed)")
                    found.append(("info", "list_change", f"{name} {' and '.join(parts)} (now {e.total:,} rules)."))
        st["last_event_id"] = newest.id
    found += _backup_checks(session, st, ev)
    from . import certdelivery
    found += certdelivery.notifications(session, st, ev)
    _save_state(session, st)
    return found


def _backup_checks(session: Session, st: dict, ev: dict) -> list[tuple[str, str, str]]:
    """Two things nobody would otherwise notice: no backup for a day and a half, and a nearly full disk."""
    from . import backup
    found: list[tuple[str, str, str]] = []
    if not backup.supported():
        return found
    cfg = backup.get_settings(session)
    last = backup.get_state(session).get("last_ok_at")
    stale = False
    if cfg["enabled"] and last:
        try:
            stale = datetime.now(timezone.utc).replace(tzinfo=None) - datetime.fromisoformat(last) > BACKUP_MISSING_AFTER
        except ValueError:
            stale = False
    if stale and not st.get("backup_missing"):
        if ev["backup_missing"]:
            found.append(("bad", "backup_missing", "No automatic backup has succeeded for more than 36 hours. Look at Backup & Recovery."))
        st["backup_missing"] = True
    elif not stale:
        st["backup_missing"] = False

    disk = backup.disk_space()
    low = bool(disk and disk["total"] and (disk["free"] < DISK_LOW_BYTES or disk["free"] * 100 / disk["total"] < DISK_LOW_PERCENT))
    if low and not st.get("disk_low"):
        if ev["disk_low"]:
            found.append(("bad", "disk_low", f"Free space on the server is low: {disk['free'] / 1024**3:.1f} GB left of {disk['total'] / 1024**3:.0f} GB."))
        st["disk_low"] = True
    elif not low:
        st["disk_low"] = False
    return found


def _subject(items: list[tuple[str, str, str]]) -> str:
    bad = [i for i in items if i[0] == "bad"]
    if len(items) == 1:
        return "AdGuard Admin: " + items[0][2].rstrip(".")
    return f"AdGuard Admin: {len(bad)} problem{'s' if len(bad) != 1 else ''}, {len(items)} updates" if bad else f"AdGuard Admin: {len(items)} updates"


def send_webhooks(urls: list[str], subject: str, items: list[tuple[str, str, str]]) -> bool:
    """Send one message to every URL. True when every one of them took it."""
    import apprise

    kind = apprise.NotifyType.FAILURE if any(i[0] == "bad" for i in items) else (apprise.NotifyType.SUCCESS if all(i[0] == "ok" for i in items) else apprise.NotifyType.INFO)
    body = "\n".join(f"\u2022 {text}" for _l, _k, text in items) if len(items) > 1 else items[0][2]
    ok = True
    for u in urls:                      # one at a time, so a failing one is named in the log without its token
        a = apprise.Apprise()
        if not a.add(u):
            ok = False
            continue
        try:
            if not a.notify(title=subject, body=body, notify_type=kind):
                logger.warning("A webhook (%s) did not accept the message", u.split(":", 1)[0])
                ok = False
        except Exception:
            logger.warning("A webhook (%s) failed", u.split(":", 1)[0], exc_info=False)
            ok = False
    return ok


def send_to_channel(session: Session, ch: dict, items: list[tuple[str, str, str]], strict: bool = False) -> bool:
    """Deliver items (already filtered) through one channel. True when it went out.
    With strict, a mail problem is raised (so a test can say why) instead of only being logged."""
    subject = _subject(items)
    if ch["kind"] == "webhook":
        return send_webhooks(ch["urls"], subject, items)
    cfg = ch.get("mail") or mailer.MailConfig()
    to = ch["recipients"] or admin_emails(session)
    if not cfg.configured or not to:
        logger.warning("Alert not sent by email: %s", "mail is not set up" if not cfg.configured else "no recipients")
        return False
    subject, text, html = mail_templates.alert_digest([(lvl, txt) for lvl, _k, txt in items], cfg.base_url, subject)
    for addr in to:
        (mailer.send if strict else mailer.send_quietly)(cfg, addr, subject, text, html)
    return True


def deliver(session: Session, items: list[tuple[str, str, str]], chans: list[dict] | None = None) -> int:
    """Send each enabled channel the part of items it asked for. Returns how many channels it went to."""
    if not items:
        return 0
    chans = snapshot(session) if chans is None else chans
    sent = 0
    logged: list[tuple[str, str, str]] = []
    for ch in chans:
        mine = [i for i in items if ch["events"].get(i[1], False)]
        if mine and send_to_channel(session, ch, mine):
            sent += 1
            logged += [i for i in mine if i not in logged]
    if logged:
        _append_log(session, logged)
    logger.info("Alert digest (%d items) went to %d channel(s)", len(items), sent)
    return sent


def run_check() -> int:
    with Session(engine) as session:
        migrate(session)
        chans = snapshot(session)
        if not chans:
            return 0
        wanted = {k: any(c["events"].get(k) for c in chans) for k in EVENTS}
        items = collect(session, {"events": wanted, "change_percent": get_threshold(session)})
        return deliver(session, items, chans)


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


def _notify(item: tuple[str, str, str], chans: list[dict] | None = None) -> None:
    with Session(engine) as session:
        deliver(session, [item], chans)


def notify_signup(user_name: str, email: str | None) -> None:
    """A new account has just been activated. Runs in a background task."""
    _notify(("info", "signup", f"{user_name}{' (' + email + ')' if email else ''} activated a new account (Viewer)."))


def notify_backup_failed(reason: str) -> None:
    _notify(("bad", "backup_failed", f"The scheduled backup failed: {reason}"))


def notify_backup_done(name: str) -> None:
    _notify(("ok", "backup_done", f"The scheduled backup {name} was made."))


def notify_backup_recovered(name: str) -> None:
    _notify(("ok", "backup_recovered", f"The scheduled backup works again ({name})."))


def notify_user_changed(by: str, what: str) -> None:
    _notify(("info", "user_changed", f"{by} {what}."))


def notify_password_set(by: str, user_name: str) -> None:
    _notify(("info", "password_set", f"{by} set a new password for {user_name}."))


def notify_two_step_off(user_name: str, by: str | None = None) -> None:
    who = f"{by} turned off" if by and by != user_name else "turned off"
    _notify(("info", "two_step_off", f"Two-step sign-in was {who} for {user_name}." if by and by != user_name else f"{user_name} turned off two-step sign-in."))


def notify_security_changed(by: str, what: str) -> None:
    _notify(("info", "security_changed", f"{by} {what}."))


def notify_login_locked(key: str) -> None:
    kind, _, who = key.partition(":")
    _notify(("bad", "login_locked", f"Sign-ins for {'the user ' + who if kind == 'user' else 'the address ' + who} are locked for a while after repeated failures."))


def notify_login_locked_soon(key: str) -> None:
    """The failed-login response is an error, which drops background tasks, so send from a short thread."""
    import threading
    threading.Thread(target=notify_login_locked, args=(key,), daemon=True).start()


def notify_backup_restored(by: str, source: str, before: list[dict] | None = None) -> None:
    """The database was replaced by a backup. `before` is the channel setup from before the restore, so
    an old backup that predates the channels cannot silence the very message that reports it."""
    _notify(("info", "backup_restored", f"The database was restored from {source} by {by}."), before)
