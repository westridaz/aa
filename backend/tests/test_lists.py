"""Lists: scrapers, storage, the engine and the /api/lists + published files."""
from __future__ import annotations

import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlmodel import select

from app.config import settings
from app.lists import custom, domains as list_domains, engine as lists_engine, store
from app.models import (
    ConfigScope, DomainList, FilterKind, FilterList, ListEvent, ListSource, LocalEntry, SourceKind, Zone,
)
from tests.conftest import auth_headers, make_user


@pytest.fixture(autouse=True)
def _lists_dir():
    root = Path(settings.resolved_lists_dir)
    shutil.rmtree(root, ignore_errors=True)
    from app.routers import lists as lists_router

    lists_router._count_cache.clear()
    yield
    shutil.rmtree(root, ignore_errors=True)


SAMPLE_SOURCES = {"politie": FilterKind.blocklist, "afm": FilterKind.blocklist, "fsma": FilterKind.blocklist,
                  "opgelicht": FilterKind.blocklist}
SAMPLE_LISTS = {
    "fraude-nl": ("Netherlands", FilterKind.blocklist, ["politie", "afm"]),
    "fraude-benelux": ("Benelux", FilterKind.blocklist, ["politie", "afm", "fsma"]),
    "fraude-all": ("All sources", FilterKind.blocklist, ["politie", "afm", "fsma", "opgelicht"]),
    "fraude-allowlist": ("Managed allowlist", FilterKind.allowlist, []),
}


@pytest.fixture
def seeded(session):
    """A few sources and lists, as a person would have set them up. A fresh
    install has none; the app only creates what it is asked to."""
    for key, role in SAMPLE_SOURCES.items():
        session.add(ListSource(key=key, name=key.title(), kind=SourceKind.custom, url=f"https://example.com/{key}.txt",
                               format="domains", role=role))
    session.commit()
    by_key = {s.key: s.id for s in session.exec(select(ListSource)).all()}
    for slug, (name, kind, keys) in SAMPLE_LISTS.items():
        session.add(DomainList(slug=slug, name=name, kind=kind, source_ids=[by_key[k] for k in keys],
                               include_local=(kind == FilterKind.allowlist)))
    session.commit()
    return session


@pytest.fixture
def editor_headers(client, session):
    make_user(session, "ed", password="pw-for-tests-123", role=__import__("app.models", fromlist=["Role"]).Role.editor)
    return auth_headers(client, "ed", "pw-for-tests-123")


# --------------------------------------------------------------------------- #
# Domains
# --------------------------------------------------------------------------- #
def test_exclusions_hold_back_big_sites():
    assert not list_domains.DOMAIN.fullmatch("not a domain")
    assert "google.com" in list_domains.EXCLUDE
    assert custom.parse_line("google.com", "domains") is None            # never published
    assert custom.parse_line("evil-shop.nl", "domains") == "evil-shop.nl"
    list_domains.set_extra_exclusions(["Shady-Example.NL "])
    assert custom.parse_line("shady-example.nl", "domains") is None
    list_domains.EXCLUDE.discard("shady-example.nl")


# --------------------------------------------------------------------------- #
# Imported lists
# --------------------------------------------------------------------------- #
def test_custom_parser_formats():
    text = "||ads.example.com^\n0.0.0.0 tracker.example.net\n# c\nplain.example.org\n/regex/\n"
    assert custom.parse_text(text, "auto", limit=10) == {"ads.example.com", "tracker.example.net", "plain.example.org"}
    assert custom.parse_text("||a.example.com^\nb.example.com\n", "adguard", limit=10) == {"a.example.com"}
    assert custom.parse_text("@@||ok.example.com^\n@@||*.cdn.example.com^\n", "allow-adguard", limit=10) == {
        "ok.example.com", "*.cdn.example.com"}


def test_custom_parser_enforces_the_domain_limit():
    with pytest.raises(custom.ImportError_, match="more than"):
        custom.parse_text("a.example.com\nb.example.com\nc.example.com\n", "domains", limit=2)


def test_download_refuses_plain_http_and_private_addresses(monkeypatch):
    with pytest.raises(custom.ImportError_, match="https"):
        custom.download("http://example.com/list.txt")
    monkeypatch.setattr(custom.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("10.0.0.5", 443))])
    with pytest.raises(custom.ImportError_, match="non-public"):
        custom.download("https://internal.example.com/list.txt")


# --------------------------------------------------------------------------- #
# Storage
# --------------------------------------------------------------------------- #
def test_store_write_reports_what_changed():
    assert store.write("t1", ["b.nl", "a.nl", "a.nl"]) == (2, 2, 0)
    assert store.write("t1", ["a.nl", "c.nl", "d.nl"]) == (3, 2, 1)
    assert list(store.read("t1")) == ["a.nl", "c.nl", "d.nl"]
    assert list(store.read("never-written")) == []


def test_store_merges_sorted_sources_without_duplicates():
    store.write("m1", ["a.nl", "c.nl"])
    store.write("m2", ["b.nl", "c.nl"])
    assert list(store.merged(["m1", "m2"], extra=["a.nl", "z.nl"])) == ["a.nl", "b.nl", "c.nl", "z.nl"]


def test_store_rejects_path_tricks():
    with pytest.raises(ValueError):
        store.write("../evil", ["a.nl"])


# --------------------------------------------------------------------------- #
# Engine
# --------------------------------------------------------------------------- #
def test_a_fresh_install_has_no_sources_and_no_lists(client, session, editor_headers):
    assert client.get("/api/lists", headers=editor_headers).json() == []
    assert client.get("/api/lists/sources", headers=editor_headers).json() == []
    assert session.exec(select(FilterList)).all() == []


def test_a_list_can_ask_for_its_own_address(client, session, editor_headers):
    r = client.post("/api/lists", json={"name": "Old address", "slug": "fraude-all"}, headers=editor_headers)
    assert r.status_code == 201 and r.json()["url"] == "http://testserver/lists/fraude-all.txt"
    assert client.post("/api/lists", json={"name": "Again", "slug": "fraude-all"}, headers=editor_headers).status_code == 409
    assert client.post("/api/lists", json={"name": "Bad", "slug": "Not Valid!"}, headers=editor_headers).status_code == 400


def test_refresh_stores_domains_and_logs_an_event(seeded, session, monkeypatch):
    monkeypatch.setattr(lists_engine, "_fetch_domains", lambda src: {"a.nl", "b.nl"})
    src = session.exec(select(ListSource).where(ListSource.key == "politie")).one()
    out = lists_engine.refresh_source(src.id)
    assert out["ok"] and out["total"] == 2 and out["added"] == 2
    session.expire_all()
    src = session.get(ListSource, src.id)
    assert src.domain_count == 2 and src.last_error is None and src.last_ok_at is not None
    assert list(store.read("politie")) == ["a.nl", "b.nl"]


def test_a_leftover_scraped_source_explains_itself(session):
    src = ListSource(key="politie", name="Old", kind=SourceKind.builtin, url="https://www.politie.nl/x")
    session.add(src)
    session.commit()
    out = lists_engine.refresh_source(src.id)
    assert not out["ok"] and "no longer supported" in out["message"]


def test_failed_refresh_keeps_the_previous_domains(seeded, session, monkeypatch):
    src = session.exec(select(ListSource).where(ListSource.key == "afm")).one()
    monkeypatch.setattr(lists_engine, "_fetch_domains", lambda s: {"keep.nl"})
    lists_engine.refresh_source(src.id)

    def boom(s):
        raise ValueError("AFM index unexpected")

    monkeypatch.setattr(lists_engine, "_fetch_domains", boom)
    out = lists_engine.refresh_source(src.id)
    assert not out["ok"]
    session.expire_all()
    assert session.get(ListSource, src.id).last_error == "AFM index unexpected"
    assert list(store.read("afm")) == ["keep.nl"]


def test_due_sources_follow_interval_and_retry(seeded, session):
    now = datetime.now(timezone.utc)
    src = session.exec(select(ListSource).where(ListSource.key == "politie")).one()
    assert src.id in lists_engine.due_sources(session, now)             # never tried
    src.last_attempt_at = now - timedelta(minutes=10)
    session.add(src)
    session.commit()
    assert src.id not in lists_engine.due_sources(session, now)         # fresh
    src.last_error = "boom"
    session.add(src)
    session.commit()
    assert src.id in lists_engine.due_sources(session, now)             # failed >5 min ago: retry
    src.last_error = None
    src.last_attempt_at = now - timedelta(hours=7)
    session.add(src)
    session.commit()
    assert src.id in lists_engine.due_sources(session, now)             # older than 6 h
    src.enabled = False
    session.add(src)
    session.commit()
    assert src.id not in lists_engine.due_sources(session, now)         # switched off


def test_render_block_and_allow_lists(seeded, session):
    store.write("politie", ["b.nl", "a.nl"])
    block = session.exec(select(DomainList).where(DomainList.slug == "fraude-nl")).one()
    text = "".join(lists_engine.render(session, block))
    assert text.startswith("! Title: Netherlands")
    assert "||a.nl^\n||b.nl^\n" in text

    allow = session.exec(select(DomainList).where(DomainList.slug == "fraude-allowlist")).one()
    session.add(LocalEntry(kind=FilterKind.allowlist, domain="safe.nl"))
    session.commit()
    assert "@@||safe.nl^\n" in "".join(lists_engine.render(session, allow))


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #
def test_viewers_cannot_change_lists(client, seeded, session, viewer_user):
    headers = auth_headers(client, viewer_user.username, "pw-for-tests-123")
    assert client.get("/api/lists", headers=headers).status_code == 200
    r = client.post("/api/lists", json={"name": "x"}, headers=headers)
    assert r.status_code == 403


def test_zone_choice_creates_and_updates_the_subscription(client, seeded, session, editor_headers):
    z1, z2 = Zone(name="IoT", slug="iot"), Zone(name="Home", slug="home")
    session.add(z1)
    session.add(z2)
    session.commit()
    session.refresh(z1)
    session.refresh(z2)
    dl = session.exec(select(DomainList).where(DomainList.slug == "fraude-nl")).one()

    r = client.patch(f"/api/lists/{dl.id}", json={"enabled": True, "scope": "zone", "zone_ids": [z1.id]},
                     headers=editor_headers)
    assert r.status_code == 200, r.text
    fl = session.exec(select(FilterList).where(FilterList.list_id == dl.id)).one()
    assert fl.url == "http://testserver/lists/fraude-nl.txt"
    assert fl.kind == FilterKind.blocklist and fl.scope == ConfigScope.zone and fl.zone_ids == [z1.id]

    client.patch(f"/api/lists/{dl.id}", json={"zone_ids": [z1.id, z2.id]}, headers=editor_headers)
    session.expire_all()
    assert sorted(session.exec(select(FilterList).where(FilterList.list_id == dl.id)).one().zone_ids) == sorted([z1.id, z2.id])

    client.patch(f"/api/lists/{dl.id}", json={"scope": "global"}, headers=editor_headers)
    session.expire_all()
    fl = session.exec(select(FilterList).where(FilterList.list_id == dl.id)).one()
    assert fl.scope == ConfigScope.global_ and fl.zone_ids == []

    client.patch(f"/api/lists/{dl.id}", json={"enabled": False}, headers=editor_headers)
    session.expire_all()
    assert session.exec(select(FilterList).where(FilterList.list_id == dl.id)).first() is None


def test_zone_scope_needs_a_zone(client, seeded, session, editor_headers):
    dl = session.exec(select(DomainList).where(DomainList.slug == "fraude-nl")).one()
    r = client.patch(f"/api/lists/{dl.id}", json={"enabled": True, "scope": "zone", "zone_ids": []}, headers=editor_headers)
    assert r.status_code == 400


def test_managed_subscription_cannot_be_edited_on_the_filtering_page(client, seeded, session, editor_headers):
    dl = session.exec(select(DomainList).where(DomainList.slug == "fraude-nl")).one()
    client.patch(f"/api/lists/{dl.id}", json={"enabled": True}, headers=editor_headers)
    fl = session.exec(select(FilterList).where(FilterList.list_id == dl.id)).one()
    assert client.patch(f"/api/filters/{fl.id}", json={"enabled": False}, headers=editor_headers).status_code == 409
    assert client.delete(f"/api/filters/{fl.id}", headers=editor_headers).status_code == 409


def test_create_and_delete_a_custom_list(client, seeded, session, editor_headers):
    src = client.post("/api/lists/sources", json={"name": "Mine", "url": "https://example.com/l.txt", "format": "domains"},
                      headers=editor_headers)
    assert src.status_code == 201, src.text
    r = client.post("/api/lists", json={"name": "My list", "source_ids": [src.json()["id"]], "enabled": True},
                    headers=editor_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["slug"] == "my-list" and body["url"] == "http://testserver/lists/my-list.txt"
    assert session.exec(select(FilterList).where(FilterList.list_id == body["id"])).one().enabled
    assert client.delete(f"/api/lists/{body['id']}", headers=editor_headers).status_code == 204
    session.expire_all()
    assert session.exec(select(FilterList).where(FilterList.list_id == body["id"])).first() is None


def test_a_list_cannot_mix_blocking_and_allowing_sources(client, seeded, session, editor_headers):
    allow_src = client.post("/api/lists/sources", json={"name": "Allow", "url": "https://example.com/a.txt",
                                                        "format": "allow-domains"}, headers=editor_headers).json()
    r = client.post("/api/lists", json={"name": "Bad mix", "kind": "blocklist", "source_ids": [allow_src["id"]]},
                    headers=editor_headers)
    assert r.status_code == 400 and "cannot mix" in r.json()["detail"]


def test_nothing_is_locked_in(client, seeded, session, editor_headers):
    dl = session.exec(select(DomainList).where(DomainList.slug == "fraude-all")).one()
    src = session.exec(select(ListSource).where(ListSource.key == "politie")).one()
    src_id = src.id
    assert client.patch(f"/api/lists/sources/{src.id}", json={"url": "https://x.example/list.txt"}, headers=editor_headers).status_code == 200
    assert client.patch(f"/api/lists/sources/{src.id}", json={"enabled": False}, headers=editor_headers).status_code == 200
    assert client.delete(f"/api/lists/{dl.id}", headers=editor_headers).status_code == 204
    assert client.delete(f"/api/lists/sources/{src.id}", headers=editor_headers).status_code == 204
    session.expire_all()
    for other in session.exec(select(DomainList)).all():
        assert src_id not in other.source_ids          # taken out of every list that used it


def test_source_validation(client, seeded, editor_headers):
    base = {"name": "S", "url": "https://example.com/l.txt"}
    assert client.post("/api/lists/sources", json={**base, "url": "http://example.com/l.txt"}, headers=editor_headers).status_code == 400
    assert client.post("/api/lists/sources", json={**base, "format": "nonsense"}, headers=editor_headers).status_code == 400
    assert client.post("/api/lists/sources", json={**base, "interval_hours": 0}, headers=editor_headers).status_code == 400


def test_local_entries(client, seeded, editor_headers):
    r = client.post("/api/lists/local", json={"kind": "allowlist", "domain": "Safe.Example.NL"}, headers=editor_headers)
    assert r.status_code == 201 and r.json()["domain"] == "safe.example.nl"
    assert client.post("/api/lists/local", json={"kind": "allowlist", "domain": "safe.example.nl"}, headers=editor_headers).status_code == 409
    assert client.post("/api/lists/local", json={"domain": "http://x.nl/path"}, headers=editor_headers).status_code == 400
    assert len(client.get("/api/lists/local", params={"kind": "allowlist"}, headers=editor_headers).json()) == 1
    assert client.delete(f"/api/lists/local/{r.json()['id']}", headers=editor_headers).status_code == 204


def test_published_files_need_no_login(client, seeded, session):
    store.write("politie", ["a.nl", "b.nl"])
    r = client.get("/lists/fraude-nl.txt")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    assert "||a.nl^" in r.text and "||b.nl^" in r.text
    body = lambda t: [ln for ln in t.splitlines() if not ln.startswith(("! Last modified", "! Version"))]  # noqa: E731
    assert body(client.get("/fraude-nl.txt").text) == body(r.text)      # the old dashboard's address
    assert client.get("/lists/nope.txt").status_code == 404
    assert client.get("/fraude-missing.txt").status_code == 404


def test_list_counts_are_exact_and_follow_the_sources(client, seeded, session, editor_headers):
    store.write("politie", ["a.nl", "b.nl"])
    store.write("afm", ["b.nl", "c.nl"])
    rows = {d["slug"]: d for d in client.get("/api/lists", headers=editor_headers).json()}
    assert rows["fraude-nl"]["domains"] == 3             # union, b.nl once
    store.write("afm", ["z.nl", "y.nl"])
    src = session.exec(select(ListSource).where(ListSource.key == "afm")).one()
    src.last_ok_at = datetime.now(timezone.utc)
    session.add(src)
    session.commit()
    rows = {d["slug"]: d for d in client.get("/api/lists", headers=editor_headers).json()}
    assert rows["fraude-nl"]["domains"] == 4            # a, b + y, z


def test_slug_can_be_changed_and_lists_sorted(client, editor_headers):
    mk = lambda n: client.post("/api/lists", json={"name": n, "kind": "blocklist"}, headers=editor_headers).json()  # noqa: E731
    b, a = mk("beta"), mk("Alpha")
    assert [x["name"] for x in client.get("/api/lists?kind=blocklist", headers=editor_headers).json()] == ["Alpha", "beta"]
    r = client.patch(f"/api/lists/{b['id']}", json={"slug": "bèta"}, headers=editor_headers)
    assert r.status_code == 400
    r = client.patch(f"/api/lists/{b['id']}", json={"slug": a["slug"]}, headers=editor_headers)
    assert r.status_code == 409
    r = client.patch(f"/api/lists/{b['id']}", json={"slug": "fixed-name"}, headers=editor_headers)
    assert r.status_code == 200 and r.json()["url"].endswith("/lists/fixed-name.txt")
    assert client.get("/lists/fixed-name.txt").status_code == 200
    # saving a list with its own address again is fine
    assert client.patch(f"/api/lists/{b['id']}", json={"slug": "fixed-name"}, headers=editor_headers).status_code == 200


def test_allow_auto_format():
    text = "@@||ok.example.com^\nplain.example.org\n# note\n||blocked.example.net^\n"
    assert custom.parse_text(text, "allow-auto", limit=10) == {"ok.example.com", "plain.example.org"}


def test_default_lists_come_first(client, editor_headers, session):
    from app.models import DomainList
    client.post("/api/lists", json={"name": "Aardvark", "kind": "blocklist"}, headers=editor_headers)
    session.add(DomainList(slug="zz-default", name="Zeta default", kind="blocklist", builtin=True))
    session.add(DomainList(slug="managed-blocklist", name="Managed Blocklist", kind="blocklist"))
    session.add(DomainList(slug="block-all", name="Block All", kind="blocklist"))
    session.commit()
    names = [x["name"] for x in client.get("/api/lists?kind=blocklist", headers=editor_headers).json()]
    assert names == ["Block All", "Managed Blocklist", "Zeta default", "Aardvark"]


def test_domain_lookup_browse_export(client, editor_headers, seeded):
    from app.lists import store
    srcs = {s["name"]: s for s in client.get("/api/lists/sources", headers=editor_headers).json()}
    first = next(iter(srcs.values()))
    store.write(first["key"] if "key" in first else _key_of(client, editor_headers, first["id"]), ["example.com", "other.org"])
    r = client.get("/api/lists/domains/lookup", params={"q": "https://www.Example.com/path"}, headers=editor_headers).json()
    assert r["domain"] == "www.example.com"
    assert [x["match"] for x in r["sources"]] == ["parent"] and r["sources"][0]["matched"] == "example.com"
    assert client.get("/api/lists/domains/lookup", params={"q": "nothing.invalid.test"}, headers=editor_headers).json()["sources"] == []
    b = client.get("/api/lists/domains/browse", params={"source_id": first["id"], "q": "other"}, headers=editor_headers).json()
    assert b["total"] == 1 and b["domains"] == ["other.org"]
    csv_text = client.get("/api/lists/domains/export", params={"source_id": first["id"]}, headers=editor_headers).text
    assert csv_text.splitlines()[0] == "domain,source" and "example.com" in csv_text
    assert client.get("/api/lists/domains/lookup", params={"q": "not a domain!"}, headers=editor_headers).status_code == 400


def _key_of(client, headers, source_id):
    from sqlmodel import Session
    from app.database import engine
    from app.models import ListSource
    with Session(engine) as s:
        return s.get(ListSource, source_id).key


def test_private_sources_only_when_allowed(monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "lists_allow_private_sources", False)
    assert "LISTS_ALLOW_PRIVATE_SOURCES" in custom.url_problem("http://10.0.30.205/x.txt")
    assert custom.url_problem("https://example.com/x.txt") is None
    with pytest.raises(custom.ImportError_):
        custom._check_public("10.0.30.205")
    monkeypatch.setattr(settings, "lists_allow_private_sources", True)
    assert custom.url_problem("http://10.0.30.205/x.txt") is None
    assert custom.url_problem("ftp://10.0.30.205/x.txt") is not None
    custom._check_public("10.0.30.205")
    with pytest.raises(custom.ImportError_):
        custom._check_public("127.0.0.1")
    with pytest.raises(custom.ImportError_):
        custom._check_public("169.254.169.254")


def test_starter_lists_only_on_a_first_start(session):
    lists_engine.ensure_starter_lists(session)
    rows = session.exec(select(DomainList).order_by(DomainList.id)).all()
    assert [d.slug for d in rows] == ["block-all", "managed-blocklist", "allow-all", "managed-allowlist"]
    assert not any(d.enabled or d.source_ids for d in rows)
    assert [d.include_local for d in rows] == [False, True, False, True]
    # a deleted starter list stays deleted
    session.delete(rows[0])
    session.commit()
    lists_engine.ensure_starter_lists(session)
    assert len(session.exec(select(DomainList)).all()) == 3


def test_sign_in_page_lists_only_the_ones_marked_and_needs_no_login(client, editor_headers):
    a = client.post("/api/lists", json={"name": "Shown", "kind": "blocklist"}, headers=editor_headers).json()
    b = client.post("/api/lists", json={"name": "Hidden", "kind": "allowlist"}, headers=editor_headers).json()
    assert client.get("/api/public/lists").json() == []  # nothing is shown until an editor says so
    r = client.patch(f"/api/lists/{a['id']}", json={"show_on_login": True}, headers=editor_headers)
    assert r.status_code == 200 and r.json()["show_on_login"] is True
    shown = client.get("/api/public/lists")  # no auth header
    assert shown.status_code == 200
    rows = shown.json()
    assert [x["slug"] for x in rows] == [a["slug"]]
    assert set(rows[0]) == {"slug", "name", "kind", "url", "domains", "last_refresh", "next_refresh", "refresh_pending", "added", "removed"}
    assert rows[0]["url"].endswith(f"/lists/{a['slug']}.txt")
    assert b["slug"] not in shown.text


def test_a_note_appears_in_the_file_header_on_one_line(seeded, session):
    store.write("politie", ["a.nl"])
    block = session.exec(select(DomainList).where(DomainList.slug == "fraude-nl")).one()
    assert "! Note:" not in "".join(lists_engine.render(session, block))
    block.note = "Line one\n  line two\n\n"
    session.add(block)
    session.commit()
    text = "".join(lists_engine.render(session, block))
    assert "! Note: Line one\n!       line two\n! Sources:" in text
    block.note = "word " * 40
    session.add(block)
    session.commit()
    head = "".join(lists_engine.render(session, block)).split("! Sources:")[0]
    assert all(len(ln) <= 90 for ln in head.splitlines() if ln.startswith("! Note") or ln.startswith("!       "))
    assert head.count("\n!       word") >= 2


def test_important_warning_and_caution_headers_only_when_filled(seeded, session):
    store.write("politie", ["a.nl"])
    block = session.exec(select(DomainList).where(DomainList.slug == "fraude-nl")).one()
    block.warning = "Blocks a lot.\nCheck before use."
    block.important = "Read me"
    session.add(block)
    session.commit()
    text = "".join(lists_engine.render(session, block))
    assert "! Important: Read me\n! Warning: Blocks a lot.\n!          Check before use.\n! Sources:" in text
    assert "! Caution" not in text and "! Note" not in text


def test_insights_summarise_history_and_source_health(client, seeded, session, editor_headers):
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    srcs = session.exec(select(ListSource)).all()
    a, b = srcs[0], srcs[1]
    a.last_ok_at = now - timedelta(hours=1)
    a.last_attempt_at = a.last_ok_at
    a.domain_count = 100
    b.last_ok_at = now - timedelta(days=3)       # long overdue for a 6 h interval
    b.last_attempt_at = now - timedelta(minutes=2)
    b.domain_count = 50
    session.add(a)
    session.add(b)
    # `now`, not an hour ago: between 00:00 and 01:00 UTC an event from an hour ago belongs to
    # yesterday's bucket and `daily[-1]` (today) would be empty. The assertion is unchanged.
    session.add(ListEvent(source_id=a.id, at=now, ok=True, added=30, removed=5, total=100))
    session.add(ListEvent(source_id=b.id, at=now - timedelta(hours=2), ok=False, message="boom"))
    session.commit()
    r = client.get("/api/lists/insights?days=7", headers=editor_headers)
    assert r.status_code == 200
    data = r.json()
    assert data["totals"]["added_7d"] == 30 and data["totals"]["removed_7d"] == 5
    assert len(data["daily"]) == 7 and data["daily"][-1]["added"] == 30
    assert len(data["over_time"]) == 7 and data["over_time"][-1]["domains"] is not None
    states = {h["id"]: h for h in data["health"]}
    assert states[a.id]["state"] == "ok"
    assert states[b.id]["state"] == "stale" and states[b.id]["failures_7d"] == 1
    assert data["health"][0]["state"] in ("failing", "stale")          # trouble sorts first


def test_login_guide_has_defaults_and_can_be_edited(client, seeded, session, editor_headers):
    first = client.get("/api/public/guide").json()                      # no login needed
    assert [r["name"] for r in first["rows"]][:2] == ["Light", "Normal"]
    assert first["columns"] == ["Version", "Rules", "Best for", "Risk of breakage"]
    body = {"enabled": True, "columns": ["Edition", "", "", "Risk"], "rows": [
        {"name": "  Mine ", "url": "https://example.com/x", "best_for": "Me\n and you", "risk": "None"},
        {"name": "", "url": "", "best_for": "dropped", "risk": ""},
    ]}
    r = client.put("/api/lists/guide", json=body, headers=editor_headers)
    assert r.status_code == 200
    got = client.get("/api/public/guide").json()
    assert got["columns"] == ["Edition", "Rules", "Best for", "Risk"]
    assert got["rows"] == [{"name": "Mine", "url": "https://example.com/x", "best_for": "Me and you", "risk": "None",
                            "list_id": None, "list_url": None, "list_name": None, "list_domains": None}]
    bad = {**body, "rows": [{"name": "X", "url": "javascript:alert(1)", "best_for": "", "risk": ""}]}
    assert client.put("/api/lists/guide", json=bad, headers=editor_headers).status_code == 400
    block = session.exec(select(DomainList)).first()
    withlist = {**body, "rows": [{"name": "L", "url": "", "best_for": "", "risk": "", "list_id": block.id},
                                 {"name": "Gone", "url": "", "best_for": "", "risk": "", "list_id": 99999}]}
    got = client.put("/api/lists/guide", json=withlist, headers=editor_headers).json()
    assert got["rows"][0]["list_url"].endswith(f"/lists/{block.slug}.txt") and got["rows"][0]["list_name"] == block.name
    assert isinstance(got["rows"][0]["list_domains"], int)
    assert got["rows"][1]["list_id"] is None and got["rows"][1]["list_url"] is None      # a deleted list just drops off
    off = client.put("/api/lists/guide", json={**body, "enabled": False}, headers=editor_headers)
    assert off.status_code == 200 and client.get("/api/public/guide").json()["rows"] == []
    assert client.put("/api/lists/guide", json=body).status_code in (401, 403)
