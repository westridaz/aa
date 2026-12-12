"""Refreshing sources, rendering lists, and subscribing them on servers."""
from __future__ import annotations

from email.utils import format_datetime
import asyncio
import logging
import secrets
from datetime import datetime, timedelta, timezone
from typing import Iterator

from sqlmodel import Session, select

from ..config import settings
from ..database import engine as db_engine
from ..models import (
    ConfigScope, DomainList, FilterKind, FilterList, ListEvent, ListSource, LocalEntry, SourceKind,
)
from . import custom, domains, store

logger = logging.getLogger("adguard_admin.lists")

RETRY_AFTER = timedelta(minutes=5)

# The lists a new install starts with. Empty and switched off, so nothing changes on any
# server until you add sources and choose where a list applies.
STARTER_LISTS = (
    ("block-all", "Block All", "Everything you want blocked. Add sources to it.", FilterKind.blocklist, False),
    ("managed-blocklist", "Managed Blocklist", "Domains you block by hand (Domains I always block).", FilterKind.blocklist, True),
    ("allow-all", "Allow All", "Everything you want allowed. Add sources to it.", FilterKind.allowlist, False),
    ("managed-allowlist", "Managed Allowlist", "Domains you allow by hand (Domains I always allow).", FilterKind.allowlist, True),
)


def ensure_starter_lists(session: Session) -> None:
    """On a first start (no lists at all) create the four starter lists. Never again
    after that, so deleting one keeps it deleted."""
    if session.exec(select(DomainList).limit(1)).first() is not None:
        return
    for slug, name, desc, kind, local in STARTER_LISTS:
        session.add(DomainList(slug=slug, name=name, description=desc, kind=kind, include_local=local, enabled=False))
    session.commit()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def extra_exclusions() -> None:
    domains.set_extra_exclusions(settings.exclude_domains.split(","))


# --------------------------------------------------------------------------- #
# Refreshing a source
# --------------------------------------------------------------------------- #
def _fetch_domains(src: ListSource) -> set[str]:
    if src.kind != SourceKind.custom:
        raise ValueError("this kind of source is no longer supported; delete it and add the list by its web address")
    text = custom.download(src.url)
    found = custom.parse_text(text, src.format, limit=settings.lists_custom_max_domains)
    if not found:
        raise custom.ImportError_("no domains found; the list is empty or in another format")
    return found


def refresh_source(source_id: int) -> dict:
    """Download and store one source now. Never raises: the outcome is recorded
    on the source and returned. A failed refresh keeps the previous domains."""
    extra_exclusions()
    with Session(db_engine) as session:
        src = session.get(ListSource, source_id)
        if src is None:
            return {"ok": False, "message": "source not found"}
        src.last_attempt_at = _now()
        session.add(src)
        session.commit()
        try:
            domains = _fetch_domains(src)
            if not domains:
                raise ValueError("no domains found")
            total, added, removed = store.write(src.key, domains)
            src.domain_count = total
            src.last_ok_at = _now()
            src.last_error = None
            message = f"{total:,} domains (+{added:,} / -{removed:,})"
            session.add(ListEvent(source_id=src.id, ok=True, message=message, added=added, removed=removed, total=total))
            result = {"ok": True, "message": message, "total": total, "added": added, "removed": removed}
        except (ValueError, OSError) as exc:
            src.last_error = str(exc)[:300]
            session.add(ListEvent(source_id=src.id, ok=False, message=src.last_error))
            result = {"ok": False, "message": src.last_error}
            logger.warning("list source %s refresh failed: %s", src.key, src.last_error)
        session.add(src)
        session.commit()
        _trim_events(session, src.id)
        return result


def _trim_events(session: Session, source_id: int, keep: int = 200) -> None:
    rows = session.exec(
        select(ListEvent).where(ListEvent.source_id == source_id).order_by(ListEvent.at.desc()).offset(keep)
    ).all()
    for r in rows:
        session.delete(r)
    if rows:
        session.commit()


def due_sources(session: Session, now: datetime | None = None) -> list[int]:
    now = now or _now()
    due = []
    for s in session.exec(select(ListSource).where(ListSource.enabled == True)).all():  # noqa: E712
        attempt = s.last_attempt_at
        if attempt is not None and attempt.tzinfo is None:
            attempt = attempt.replace(tzinfo=timezone.utc)
        if attempt is None:
            due.append(s.id)
        elif s.last_error and now - attempt >= RETRY_AFTER:
            due.append(s.id)
        elif now - attempt >= timedelta(hours=max(1, s.interval_hours)):
            due.append(s.id)
    return due


async def refresh_loop() -> None:
    """Background task: refresh what is due, one source at a time."""
    await asyncio.sleep(20)
    while True:
        try:
            if settings.lists_refresh_enabled:
                with Session(db_engine) as session:
                    ids = due_sources(session)
                for sid in ids:
                    await asyncio.to_thread(refresh_source, sid)
        except asyncio.CancelledError:
            raise
        except Exception:  # keep the loop alive whatever one pass hits
            logger.exception("list refresh pass failed")
        await asyncio.sleep(60)


# --------------------------------------------------------------------------- #
# Rendering a list
# --------------------------------------------------------------------------- #
def list_paths(slug: str) -> str:
    return f"/lists/{slug}.txt"


def public_url(slug: str) -> str:
    return settings.public_base_url.rstrip("/") + list_paths(slug)


def _source_keys(session: Session, dl: DomainList) -> list[str]:
    rows = session.exec(select(ListSource).where(ListSource.id.in_(dl.source_ids or [0]))).all()
    keys = []
    for s in rows:
        if not s.enabled:
            continue
        if (s.role == FilterKind.allowlist) != (dl.kind == FilterKind.allowlist):
            continue    # a list never mixes rule types
        keys.append(s.key)
    return keys


def clean_note(text: str | None) -> str:
    """A note as stored: one thought per line, spaces tidied, no blank edges."""
    lines = [" ".join(ln.split()) for ln in (text or "").splitlines()]
    return "\n".join(lines).strip()[:1000]


# Optional header lines an admin can add to a list, in the order they are written.
NOTE_FIELDS = ("note", "important", "warning", "caution")


def note_lines(label: str, text: str | None) -> Iterator[str]:
    """One `! Label:` header, wrapped so a long text stays readable in the file,
    with continuation lines indented under the first word. Every line is a
    comment, so AdGuard ignores the extra ones. Nothing is written when empty."""
    import textwrap
    note = clean_note(text)
    if not note:
        return
    head = f"! {label.capitalize()}: "
    first = True
    for para in note.split("\n"):
        for chunk in textwrap.wrap(para, width=80 - len(head)) or [""]:
            yield ((head if first else "!" + " " * (len(head) - 1)) + chunk).rstrip() + "\n"
            first = False


def render(session: Session, dl: DomainList) -> Iterator[str]:
    """The list as text in AdGuard filter syntax, line by line."""
    allow = dl.kind == FilterKind.allowlist
    keys = _source_keys(session, dl)
    local = []
    if dl.include_local:
        local = [e.domain for e in session.exec(select(LocalEntry).where(LocalEntry.kind == dl.kind)).all()]
    now = _now()
    total = sum(1 for _ in store.merged(keys, local))
    srcs = session.exec(select(ListSource).where(ListSource.id.in_(dl.source_ids or [0]))).all()
    hours = min([s.interval_hours for s in srcs] or [6])
    desc = " ".join(dl.description.split()) or f"Combined DNS {'allowlist' if allow else 'blocklist'}"
    yield f"! Title: {dl.name}\n"
    yield f"! Description: {desc}\n"
    for field in NOTE_FIELDS:
        yield from note_lines(field, getattr(dl, field, ""))
    yield f"! Sources: {len(keys)}{' + local entries' if local else ''}\n"
    yield f"! Last modified: {format_datetime(now)}\n"
    yield f"! Version: {now.strftime('%Y%m%d%H%M%S')}\n"
    yield f"! Unique domains: {total:,}\n"
    yield f"! Expires: {hours} hours\n"
    yield f"! Homepage: {settings.public_base_url.rstrip('/')}\n"
    yield "! Generator: AdGuard Admin\n"
    yield "!\n"
    prefix, suffix = ("@@||", "^") if allow else ("||", "^")
    for d in store.merged(keys, local):
        yield f"{prefix}{d}{suffix}\n"


def count_domains(session: Session, dl: DomainList) -> int:
    keys = _source_keys(session, dl)
    local = []
    if dl.include_local:
        local = [e.domain for e in session.exec(select(LocalEntry).where(LocalEntry.kind == dl.kind)).all()]
    return sum(1 for _ in store.merged(keys, local))


# --------------------------------------------------------------------------- #
# Subscribing a list on servers (the zone picker)
# --------------------------------------------------------------------------- #
def sync_subscription(session: Session, dl: DomainList) -> None:
    """Keep the FilterList row of `dl` in step with its scope. The sync engine
    then pushes that row to the matching servers like any other list."""
    row = session.exec(select(FilterList).where(FilterList.list_id == dl.id)).first()
    if not dl.enabled:
        if row is not None:
            session.delete(row)
            session.commit()
        return
    if row is None:
        row = FilterList(name=dl.name, url=public_url(dl.slug), kind=dl.kind, list_id=dl.id)
    row.name = dl.name
    row.url = public_url(dl.slug)
    row.kind = dl.kind
    row.scope = dl.scope
    row.zone_ids = list(dl.zone_ids or []) if dl.scope == ConfigScope.zone else []
    row.server_id = dl.server_id if dl.scope == ConfigScope.server else None
    row.enabled = True
    row.description = dl.description or None
    session.add(row)
    session.commit()


def new_custom_key() -> str:
    return "custom-" + secrets.token_hex(4)
