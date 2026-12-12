"""Lists: sources, the lists built from them, and the public list files.

A list is published at /lists/<slug>.txt. Choosing where it applies (all
servers, some zones, one server) keeps a FilterList row in step, so the normal
sync pushes it to AdGuard; nothing here talks to AdGuard directly.
"""
from __future__ import annotations

import asyncio
import re
from datetime import timedelta

from fastapi import APIRouter, BackgroundTasks, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from sqlmodel import func, Session, select

from ..database import engine as db_engine
from ..deps import CurrentUser, GuestOrUser, RequireEditor, SessionDep, guest_gate
from ..lists import custom, engine as lists_engine, store
from ..models import AppSetting, Role, utcnow
from ..models import (
    ConfigScope, DomainList, FilterKind, ListEvent, ListSource, LocalEntry, SourceKind,
)
from ..schemas import (
    DomainListCreate, DomainListRead, DomainListUpdate, GuideRead, GuideWrite, ListEventRead, ListSourceCreate, ListSourceRead, PublicListRead,
    ListSourceUpdate, LocalEntryCreate, LocalEntryRead,
)
from ..validators import ValidationError, validate_display_name, validate_domain
from .filters import _validate_scope

router = APIRouter(prefix="/api/lists", tags=["lists"])
public_router = APIRouter(tags=["lists"])

_SLUG_RE = re.compile(r"[^a-z0-9]+")
_DEFAULT_SLUGS = ["block-all", "managed-blocklist", "allow-all", "managed-allowlist"]
_count_cache: dict[int, tuple[tuple, int]] = {}


def _bad(exc: ValidationError) -> HTTPException:
    return HTTPException(status_code=400, detail=str(exc))


def _slug_for(session: Session, name: str, wanted: str | None = None, own_id: int | None = None) -> str:
    if wanted:
        slug = wanted.strip().lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}[a-z0-9]?", slug):
            raise HTTPException(status_code=400, detail="the address name may use letters, digits and hyphens only")
        other = session.exec(select(DomainList).where(DomainList.slug == slug)).first()
        if other is not None and other.id != own_id:
            raise HTTPException(status_code=409, detail=f"a list at /lists/{slug}.txt already exists")
        return slug
    base = _SLUG_RE.sub("-", name.lower()).strip("-")[:48] or "list"
    slug, n = base, 2
    taken = {d.slug for d in session.exec(select(DomainList)).all()}
    while slug in taken:
        slug = f"{base}-{n}"
        n += 1
    return slug


def _refresh_info(session: Session, dl: DomainList) -> dict:
    """When the sources of a list last refreshed, when they next will, and what
    the latest refresh of each added and removed (summed)."""
    srcs = session.exec(select(ListSource).where(ListSource.id.in_(dl.source_ids or [0]))).all()
    refreshed = [s.last_ok_at for s in srcs if s.last_ok_at]
    added = removed = None
    for s in srcs:
        ev = session.exec(
            select(ListEvent).where(ListEvent.source_id == s.id, ListEvent.ok == True)  # noqa: E712
            .order_by(ListEvent.at.desc()).limit(1)
        ).first()
        if ev is not None and ev.added is not None:
            added = (added or 0) + ev.added
            removed = (removed or 0) + (ev.removed or 0)
    # Same rule the Sources tab uses: a failing source is retried after 5 minutes.
    due = [
        s.last_attempt_at + timedelta(hours=5 / 60 if s.last_error else max(1, s.interval_hours))
        for s in srcs if s.enabled and s.last_attempt_at
    ]
    return dict(
        last_refresh=max(refreshed, default=None), next_refresh=min(due, default=None),
        added=added, removed=removed,
        refresh_pending=any(s.enabled and not s.last_attempt_at for s in srcs),
    )


def _read(session: Session, dl: DomainList, with_counts: bool) -> DomainListRead:
    out = DomainListRead(
        id=dl.id, slug=dl.slug, name=dl.name, description=dl.description, kind=dl.kind,
        source_ids=dl.source_ids or [], include_local=dl.include_local, builtin=dl.builtin,
        enabled=dl.enabled, note=dl.note or "", important=dl.important or "", warning=dl.warning or "", caution=dl.caution or "", show_on_login=dl.show_on_login, scope=dl.scope, zone_ids=dl.zone_ids or [], server_id=dl.server_id,
        url=lists_engine.public_url(dl.slug),
    )
    if with_counts:
        out.domains = _count(session, dl)
        info = _refresh_info(session, dl)
        out.last_refresh, out.added, out.removed = info["last_refresh"], info["added"], info["removed"]
    return out


def _count(session: Session, dl: DomainList) -> int:
    """Exact size of a list, cached until a source or a local entry changes."""
    srcs = session.exec(select(ListSource).where(ListSource.id.in_(dl.source_ids or [0]))).all()
    locals_ = session.exec(select(LocalEntry).where(LocalEntry.kind == dl.kind)).all() if dl.include_local else []
    stamp = (
        tuple(sorted((s.id, s.enabled, s.role.value, s.last_ok_at.isoformat() if s.last_ok_at else "") for s in srcs)),
        dl.include_local, len(locals_), max((e.id for e in locals_), default=0),
    )
    hit = _count_cache.get(dl.id)
    if hit and hit[0] == stamp:
        return hit[1]
    n = lists_engine.count_domains(session, dl)
    _count_cache[dl.id] = (stamp, n)
    return n


# --------------------------------------------------------------------------- #
# Lists
# --------------------------------------------------------------------------- #
@router.get("", response_model=list[DomainListRead])
def list_lists(user: GuestOrUser, session: SessionDep, kind: FilterKind | None = Query(default=None)):
    guest_gate(session, user, "lists")
    stmt = select(DomainList)
    if kind is not None:
        stmt = stmt.where(DomainList.kind == kind)
    out = [_read(session, d, True) for d in _ordered(session.exec(stmt).all())]
    if user.role == Role.guest:
        for r in out:                    # which zones and servers use a list stays private
            r.zone_ids, r.server_id = [], None
    return out


def _ordered(rows: list[DomainList]) -> list[DomainList]:
    """The default lists first, in a fixed order; everything else A to Z."""
    return sorted(rows, key=lambda d: (
        0 if d.slug in _DEFAULT_SLUGS or d.builtin else 1,
        _DEFAULT_SLUGS.index(d.slug) if d.slug in _DEFAULT_SLUGS else len(_DEFAULT_SLUGS),
        d.name.lower(), d.id,
    ))


def _check_sources(session: Session, ids: list[int], kind: FilterKind) -> list[int]:
    ids = list(dict.fromkeys(ids))
    for sid in ids:
        src = session.get(ListSource, sid)
        if src is None:
            raise HTTPException(status_code=400, detail=f"source {sid} does not exist")
        if (src.role == FilterKind.allowlist) != (kind == FilterKind.allowlist):
            raise HTTPException(status_code=400, detail=f"source '{src.name}' is a {src.role.value}; a list cannot mix blocking and allowing sources")
    return ids


@router.post("", response_model=DomainListRead, status_code=status.HTTP_201_CREATED)
def create_list(payload: DomainListCreate, _: RequireEditor, session: SessionDep):
    try:
        name = validate_display_name(payload.name)
    except ValidationError as exc:
        raise _bad(exc)
    _validate_scope(session, payload.scope, payload.zone_ids, payload.server_id)
    ids = _check_sources(session, payload.source_ids, payload.kind)
    dl = DomainList(
        slug=_slug_for(session, name, payload.slug), name=name, description=payload.description.strip()[:300],
        note=lists_engine.clean_note(payload.note), important=lists_engine.clean_note(payload.important),
        warning=lists_engine.clean_note(payload.warning), caution=lists_engine.clean_note(payload.caution),
        kind=payload.kind, source_ids=ids, include_local=payload.include_local, enabled=payload.enabled,
        show_on_login=payload.show_on_login, scope=payload.scope, zone_ids=payload.zone_ids if payload.scope == ConfigScope.zone else [],
        server_id=payload.server_id if payload.scope == ConfigScope.server else None,
    )
    session.add(dl)
    session.commit()
    session.refresh(dl)
    lists_engine.sync_subscription(session, dl)
    return _read(session, dl, True)


@router.patch("/{list_id}", response_model=DomainListRead)
def update_list(list_id: int, payload: DomainListUpdate, _: RequireEditor, session: SessionDep):
    dl = session.get(DomainList, list_id)
    if dl is None:
        raise HTTPException(status_code=404, detail="list not found")
    data = payload.model_dump(exclude_unset=True)
    scope = data.get("scope", dl.scope)
    zone_ids = data.get("zone_ids", dl.zone_ids)
    server_id = data.get("server_id", dl.server_id)
    if "scope" in data or "zone_ids" in data or "server_id" in data:
        _validate_scope(session, scope, zone_ids, server_id)
    if "name" in data:
        try:
            dl.name = validate_display_name(data["name"])
        except ValidationError as exc:
            raise _bad(exc)
    if "slug" in data and (data["slug"] or "").strip():
        dl.slug = _slug_for(session, dl.name, data["slug"], own_id=dl.id)
    if "description" in data:
        dl.description = (data["description"] or "").strip()[:300]
    for field in lists_engine.NOTE_FIELDS:
        if field in data:
            setattr(dl, field, lists_engine.clean_note(data[field]))
    if "source_ids" in data:
        dl.source_ids = _check_sources(session, data["source_ids"], dl.kind)
    if "include_local" in data:
        dl.include_local = data["include_local"]
    if "enabled" in data:
        dl.enabled = data["enabled"]
    if "show_on_login" in data:
        dl.show_on_login = bool(data["show_on_login"])
    dl.scope = scope
    dl.zone_ids = list(zone_ids or []) if scope == ConfigScope.zone else []
    dl.server_id = server_id if scope == ConfigScope.server else None
    session.add(dl)
    session.commit()
    session.refresh(dl)
    lists_engine.sync_subscription(session, dl)
    return _read(session, dl, True)


@router.delete("/{list_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_list(list_id: int, _: RequireEditor, session: SessionDep):
    dl = session.get(DomainList, list_id)
    if dl is None:
        raise HTTPException(status_code=404, detail="list not found")
    dl.enabled = False
    lists_engine.sync_subscription(session, dl)
    session.delete(dl)
    session.commit()
    _count_cache.pop(list_id, None)


# --------------------------------------------------------------------------- #
# Sources
# --------------------------------------------------------------------------- #
def _source_role(fmt: str) -> FilterKind:
    return FilterKind.allowlist if custom.is_allow_format(fmt) else FilterKind.blocklist


@router.get("/insights")
def list_insights(user: GuestOrUser, session: SessionDep, days: int = Query(default=14, ge=3, le=90),
                  list_id: int | None = None):
    """Numbers and series for the Insights → Lists page, from the refresh history."""
    guest_gate(session, user, "insights")
    now = utcnow().replace(tzinfo=None)      # the database keeps naive UTC
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    day_starts = [today - timedelta(days=days - 1 - i) for i in range(days)]
    since = day_starts[0]
    lists = _ordered(session.exec(select(DomainList)).all())
    sources = session.exec(select(ListSource)).all()
    by_id = {s.id: s for s in sources}
    events = session.exec(select(ListEvent).where(ListEvent.at >= since).order_by(ListEvent.at)).all()

    # Added and removed per day, all sources together.
    daily = [{"day": d.isoformat(), "added": 0, "removed": 0} for d in day_starts]
    week = now - timedelta(days=7)
    added_7d = removed_7d = 0
    for ev in events:
        if not ev.ok or ev.added is None:
            continue
        i = min(len(daily) - 1, max(0, (ev.at.replace(hour=0, minute=0, second=0, microsecond=0) - since).days))
        daily[i]["added"] += ev.added
        daily[i]["removed"] += ev.removed or 0
        if ev.at >= week:
            added_7d += ev.added
            removed_7d += ev.removed or 0

    # Size of the chosen list over time: each source's latest known total at the end of every day.
    chosen = next((d for d in lists if d.id == list_id), None) or next((d for d in lists if d.kind == FilterKind.blocklist), None)
    over_time = []
    top_sources = []
    if chosen is not None:
        ids = [i for i in (chosen.source_ids or []) if i in by_id]
        level = {}
        for i in ids:      # what each source held before the window opened
            ev = session.exec(
                select(ListEvent).where(ListEvent.source_id == i, ListEvent.ok == True, ListEvent.at < since)  # noqa: E712
                .order_by(ListEvent.at.desc()).limit(1)
            ).first()
            level[i] = ev.total if ev is not None and ev.total is not None else None
        mine = [ev for ev in events if ev.source_id in level and ev.ok and ev.total is not None]
        k = 0
        for d in day_starts:
            end = d + timedelta(days=1)
            while k < len(mine) and mine[k].at < end:
                level[mine[k].source_id] = mine[k].total
                k += 1
            known = [v for v in level.values() if v is not None]
            over_time.append({"ts": d.isoformat(), "domains": sum(known) if known and d <= now else None})
        top_sources = sorted(
            ({"name": by_id[i].name, "domains": by_id[i].domain_count} for i in ids if by_id[i].enabled),
            key=lambda r: -r["domains"],
        )[:8]

    # How every source is doing.
    fails = {}
    for ev in events:
        if not ev.ok and ev.at >= week:
            fails[ev.source_id] = fails.get(ev.source_id, 0) + 1
    health = []
    for s in sources:
        if not s.enabled:
            state = "off"
        elif s.last_error:
            state = "failing"
        elif not s.last_ok_at:
            state = "new"
        elif now - s.last_ok_at.replace(tzinfo=None) > timedelta(hours=max(1, s.interval_hours) * 2 + 1):
            state = "stale"
        else:
            state = "ok"
        health.append({
            "id": s.id, "name": s.name, "role": s.role.value, "state": state, "interval_hours": s.interval_hours,
            "domains": s.domain_count, "last_ok_at": s.last_ok_at,
            "last_error": ("Last fetch failed" if user.role == Role.guest else s.last_error) if s.last_error else s.last_error,
            "failures_7d": fails.get(s.id, 0),
        })
    order = {"failing": 0, "stale": 1, "new": 2, "ok": 3, "off": 4}
    health.sort(key=lambda r: (order[r["state"]], r["name"].lower()))

    sizes = [{"id": d.id, "name": d.name, "kind": d.kind.value, "domains": _count(session, d)} for d in lists]
    return {
        "days": days,
        "totals": {
            "blocking": sum(r["domains"] for r in sizes if r["kind"] == "blocklist"),
            "exceptions": sum(r["domains"] for r in sizes if r["kind"] == "allowlist"),
            "added_7d": added_7d, "removed_7d": removed_7d,
        },
        "lists": [{"id": d.id, "name": d.name, "kind": d.kind.value} for d in lists],
        "chosen": chosen.id if chosen is not None else None,
        "over_time": over_time, "daily": daily, "top_sources": top_sources, "sizes": sizes, "health": health,
    }


@router.get("/sources", response_model=list[ListSourceRead])
def list_sources(user: GuestOrUser, session: SessionDep):
    guest_gate(session, user, "sources")
    rows = session.exec(select(ListSource).order_by(func.lower(ListSource.name), ListSource.id)).all()
    if user.role != Role.guest:
        return rows
    out = [ListSourceRead.model_validate(r) for r in rows]
    for r in out:                        # error text can name internal hosts
        if r.last_error:
            r.last_error = "Last fetch failed"
    return out


@router.post("/sources", response_model=ListSourceRead, status_code=status.HTTP_201_CREATED)
def create_source(payload: ListSourceCreate, _: RequireEditor, session: SessionDep, background: BackgroundTasks):
    if not 1 <= payload.interval_hours <= 24 * 30:
        raise HTTPException(status_code=400, detail="interval_hours must be between 1 and 720")
    try:
        name = validate_display_name(payload.name or "")
    except ValidationError as exc:
        raise _bad(exc)
    url = (payload.url or "").strip()
    problem = custom.url_problem(url)
    if problem:
        raise HTTPException(status_code=400, detail=problem)
    if payload.format not in custom.FORMATS:
        raise HTTPException(status_code=400, detail=f"format must be one of {', '.join(custom.FORMATS)}")
    if len(session.exec(select(ListSource).where(ListSource.kind == SourceKind.custom)).all()) >= 100:
        raise HTTPException(status_code=400, detail="at most 100 imported sources")
    src = ListSource(
        key=lists_engine.new_custom_key(), name=name, kind=SourceKind.custom, url=url, format=payload.format,
        role=_source_role(payload.format), enabled=payload.enabled, interval_hours=payload.interval_hours,
    )
    session.add(src)
    session.commit()
    session.refresh(src)
    if src.enabled:
        # Fetch it right away instead of waiting for the next background pass.
        background.add_task(lists_engine.refresh_source, src.id)
    return src


@router.patch("/sources/{source_id}", response_model=ListSourceRead)
def update_source(source_id: int, payload: ListSourceUpdate, _: RequireEditor, session: SessionDep):
    src = session.get(ListSource, source_id)
    if src is None:
        raise HTTPException(status_code=404, detail="source not found")
    data = payload.model_dump(exclude_unset=True)
    if "interval_hours" in data:
        if not 1 <= data["interval_hours"] <= 24 * 30:
            raise HTTPException(status_code=400, detail="interval_hours must be between 1 and 720")
        src.interval_hours = data["interval_hours"]
    if "enabled" in data:
        src.enabled = data["enabled"]
    if "name" in data:
        try:
            src.name = validate_display_name(data["name"])
        except ValidationError as exc:
            raise _bad(exc)
    if "url" in data:
        problem = custom.url_problem(data["url"].strip())
        if problem:
            raise HTTPException(status_code=400, detail=problem)
        src.url = data["url"].strip()
        src.last_attempt_at = None      # fetch the new address at the next pass
    if "format" in data:
        if data["format"] not in custom.FORMATS:
            raise HTTPException(status_code=400, detail=f"format must be one of {', '.join(custom.FORMATS)}")
        new_role = _source_role(data["format"])
        if new_role != src.role and any(src.id in (d.source_ids or []) for d in session.exec(select(DomainList)).all()):
            raise HTTPException(status_code=409, detail="remove this source from its lists before switching it between block and allow")
        src.format, src.role = data["format"], new_role
        src.last_attempt_at = None
    session.add(src)
    session.commit()
    session.refresh(src)
    return src


@router.delete("/sources/{source_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_source(source_id: int, _: RequireEditor, session: SessionDep):
    src = session.get(ListSource, source_id)
    if src is None:
        raise HTTPException(status_code=404, detail="source not found")
    for dl in session.exec(select(DomainList)).all():
        if src.id in (dl.source_ids or []):
            dl.source_ids = [i for i in dl.source_ids if i != src.id]
            session.add(dl)
    for ev in session.exec(select(ListEvent).where(ListEvent.source_id == src.id)).all():
        session.delete(ev)
    session.delete(src)
    session.commit()
    store.delete(src.key)


@router.post("/sources/{source_id}/refresh")
async def refresh_now(source_id: int, _: RequireEditor, session: SessionDep):
    if session.get(ListSource, source_id) is None:
        raise HTTPException(status_code=404, detail="source not found")
    return await asyncio.to_thread(lists_engine.refresh_source, source_id)


@router.get("/sources/{source_id}/events", response_model=list[ListEventRead])
def source_events(source_id: int, user: GuestOrUser, session: SessionDep, limit: int = Query(default=30, ge=1, le=200)):
    guest_gate(session, user, "sources")
    rows = session.exec(
        select(ListEvent).where(ListEvent.source_id == source_id).order_by(ListEvent.at.desc()).limit(limit)
    ).all()
    if user.role != Role.guest:
        return rows
    out = [ListEventRead.model_validate(r) for r in rows]
    for r in out:
        if not r.ok:
            r.message = "Fetch failed"
    return out


# --------------------------------------------------------------------------- #
# Hand-added domains
# --------------------------------------------------------------------------- #
@router.get("/local", response_model=list[LocalEntryRead])
def list_local(_: CurrentUser, session: SessionDep, kind: FilterKind | None = Query(default=None)):
    stmt = select(LocalEntry).order_by(LocalEntry.domain)
    if kind is not None:
        stmt = stmt.where(LocalEntry.kind == kind)
    return session.exec(stmt).all()


@router.post("/local", response_model=LocalEntryRead, status_code=status.HTTP_201_CREATED)
def add_local(payload: LocalEntryCreate, _: RequireEditor, session: SessionDep):
    try:
        domain = validate_domain(payload.domain)
    except ValidationError as exc:
        raise _bad(exc)
    if session.exec(select(LocalEntry).where(LocalEntry.kind == payload.kind, LocalEntry.domain == domain)).first():
        raise HTTPException(status_code=409, detail=f"{domain} is already on this list")
    entry = LocalEntry(kind=payload.kind, domain=domain, note=payload.note.strip()[:200])
    session.add(entry)
    session.commit()
    session.refresh(entry)
    return entry


@router.delete("/local/{entry_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_local(entry_id: int, _: RequireEditor, session: SessionDep):
    entry = session.get(LocalEntry, entry_id)
    if entry is None:
        raise HTTPException(status_code=404, detail="entry not found")
    session.delete(entry)
    session.commit()


# --------------------------------------------------------------------------- #
# The published files (no login: AdGuard servers fetch these)
# --------------------------------------------------------------------------- #
def _serve(slug: str) -> StreamingResponse:
    def body():
        with Session(db_engine) as session:
            dl = session.exec(select(DomainList).where(DomainList.slug == slug)).first()
            if dl is None:
                return
            yield from lists_engine.render(session, dl)

    with Session(db_engine) as session:
        if session.exec(select(DomainList).where(DomainList.slug == slug)).first() is None:
            raise HTTPException(status_code=404, detail="no such list")
    return StreamingResponse(body(), media_type="text/plain; charset=utf-8", headers={
        # Built fresh on every request: tell browsers and any CDN in front not to keep a copy.
        "Cache-Control": "no-store, max-age=0",
        "CDN-Cache-Control": "no-store",
        "Cloudflare-CDN-Cache-Control": "no-store",
    })


@public_router.get("/api/public/lists", response_model=list[PublicListRead], include_in_schema=False)
def public_lists(session: SessionDep):
    """The lists an admin chose to show on the sign-in page. No login needed, so
    it carries nothing beyond what the list file itself already tells."""
    out = []
    for dl in _ordered(session.exec(select(DomainList).where(DomainList.show_on_login == True)).all()):  # noqa: E712
        info = _refresh_info(session, dl)
        out.append(PublicListRead(
            slug=dl.slug, name=dl.name, kind=dl.kind, url=lists_engine.public_url(dl.slug),
            domains=_count(session, dl), **info,
        ))
    return out


# --------------------------------------------------------------------------- #
# The guide table on the sign-in page (which list suits whom)
# --------------------------------------------------------------------------- #
GUIDE_KEY = "login_guide"
_H = "https://github.com/hagezi/dns-blocklists/blob/main/README.md"
DEFAULT_GUIDE = {
    "enabled": True,
    "columns": ["Version", "Rules", "Best for", "Risk of breakage"],
    "rows": [
        {"name": "Light", "url": f"{_H}#light",
         "best_for": "Anywhere Normal doesn't fit: an ad blocker that can't handle big lists, or a setting where even Normal's low risk is too much",
         "risk": "Minimal. Built to avoid restrictions almost entirely"},
        {"name": "Normal", "url": f"{_H}#normal",
         "best_for": "The default for unattended setups with no admin around to unblock things",
         "risk": "Low. Restrictions are rare and usually minor"},
        {"name": "Pro", "url": f"{_H}#pro",
         "best_for": "The go-to default: setups with an admin nearby who can unblock things if needed",
         "risk": "Low to moderate. Restrictions are uncommon and easy to work around"},
        {"name": "Pro++", "url": f"{_H}#proplus",
         "best_for": "Experienced users with an admin available",
         "risk": "Moderate. Might include some false positives that limit functionality"},
        {"name": "Ultimate", "url": f"{_H}#ultimate",
         "best_for": "Very experienced users with an admin available",
         "risk": "High. Deliberately blocks some popular trackers, which can limit app or website functionality"},
    ],
}


def _guide(session: Session) -> dict:
    row = session.get(AppSetting, GUIDE_KEY)
    g = row.value if row is not None and row.value else DEFAULT_GUIDE
    cols = list(g.get("columns", []))
    if len(cols) == 3:        # saved before the Rules column existed
        cols.insert(1, "Rules")
    g = {**g, "columns": cols}
    lists = {d.id: d for d in session.exec(select(DomainList)).all()}
    rows = []
    for r in g.get("rows", []):
        dl = lists.get(r.get("list_id"))
        rows.append({**r, "list_id": dl.id if dl else None,
                     "list_url": lists_engine.public_url(dl.slug) if dl else None, "list_name": dl.name if dl else None,
                     "list_domains": _count(session, dl) if dl else None})
    return {**g, "rows": rows}


def _clean_guide(payload: GuideWrite) -> dict:
    def one(v: str, n: int) -> str:
        return " ".join((v or "").split())[:n]

    rows = []
    for r in payload.rows[:20]:
        url = (r.url or "").strip()
        if url and not re.match(r"^https?://\S+$", url):
            raise HTTPException(status_code=400, detail=f"link for “{one(r.name, 60)}” must start with http:// or https://")
        if not one(r.name, 60):
            continue
        rows.append({"name": one(r.name, 60), "url": url[:400], "best_for": one(r.best_for, 500), "risk": one(r.risk, 400),
                     "list_id": r.list_id})
    cols = [one(c, 40) for c in payload.columns[:4]]
    cols += DEFAULT_GUIDE["columns"][len(cols):]
    return {"enabled": payload.enabled, "columns": [c or d for c, d in zip(cols, DEFAULT_GUIDE["columns"])], "rows": rows}


@router.get("/guide", response_model=GuideRead)
def get_guide(user: GuestOrUser, session: SessionDep):
    guest_gate(session, user, "lists")
    return _guide(session)


@router.put("/guide", response_model=GuideRead)
def put_guide(payload: GuideWrite, _: RequireEditor, session: SessionDep):
    value = _clean_guide(payload)
    row = session.get(AppSetting, GUIDE_KEY)
    if row is None:
        row = AppSetting(key=GUIDE_KEY, value=value)
    else:
        row.value = value
    session.add(row)
    session.commit()
    return _guide(session)


@public_router.get("/api/public/guide", response_model=GuideRead, include_in_schema=False)
def public_guide(session: SessionDep):
    """The table shown under the lists on the sign-in page; empty when switched off."""
    g = _guide(session)
    return g if g.get("enabled") else {**g, "rows": []}


@public_router.get("/lists/{slug}.txt", include_in_schema=False)
def published_list(slug: str):
    return _serve(slug)


@public_router.get("/fraude-{rest}.txt", include_in_schema=False)
def published_legacy(rest: str):
    """The old dashboard's addresses (/fraude-all.txt, ...), so servers that
    already subscribe keep working once this app answers on that address."""
    return _serve("fraude-" + rest)
