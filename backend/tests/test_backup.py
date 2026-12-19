"""Backups: a consistent snapshot, a daily schedule, restore, and the guard rails around it."""
from __future__ import annotations

import gzip
from datetime import datetime, timezone

import pytest
from sqlmodel import Session, select

from app import alerts, backup, mailer
from app.database import engine
from app.models import Role, Server, User
from app.security import encrypt_secret
from tests.conftest import make_user
import hashlib as _hashlib
import sqlite3 as _sqlite3
from pathlib import Path as _Path


@pytest.fixture(autouse=True)
def _folder(tmp_path, monkeypatch):
    monkeypatch.setattr(backup.settings, "backup_dir", str(tmp_path / "backups"))


def _utc(y, m, d, h, mi):
    return datetime(y, m, d, h, mi, tzinfo=timezone.utc)


def test_a_backup_is_a_readable_private_snapshot(session):
    make_user(session, "keepme", Role.admin)
    made = backup.create_backup("manual")
    p = backup.path_of(made["name"])
    assert oct(p.stat().st_mode & 0o777) == "0o600"
    raw = p.with_suffix("")
    raw.write_bytes(gzip.decompress(p.read_bytes()))
    conn = backup._check_sqlite(raw)
    assert conn.execute('select count(*) from "user" where username = ?', ("keepme",)).fetchone()[0] == 1
    conn.close()


def test_scheduled_backup_runs_once_a_day_after_the_chosen_time(session):
    backup.save_settings(session, {"enabled": True, "time": "03:00", "timezone": "Europe/Amsterdam", "keep": 14})
    assert backup.run_scheduled(_utc(2026, 12, 12, 1, 59)) is None          # 02:59 in Amsterdam: not yet
    assert backup.run_scheduled(_utc(2026, 12, 12, 2, 0)) is not None       # 03:00 in Amsterdam
    assert backup.run_scheduled(_utc(2026, 12, 12, 9, 0)) is None           # done for today
    assert len(backup.list_backups()) == 1
    assert backup.run_scheduled(_utc(2026, 12, 13, 2, 30)) is not None      # tomorrow
    state = backup.get_state(session)
    assert state["last_day"] == "2026-12-13" and not state.get("last_error")


def test_a_missed_night_is_made_up_when_the_app_comes_back(session):
    backup.save_settings(session, {"enabled": True, "time": "03:00", "timezone": "UTC", "keep": 14})
    assert backup.run_scheduled(_utc(2026, 12, 12, 14, 0)) is not None


def test_switched_off_makes_nothing(session):
    backup.save_settings(session, {"enabled": False, "time": "03:00", "timezone": "UTC", "keep": 14})
    assert backup.run_scheduled(_utc(2026, 12, 12, 14, 0)) is None
    assert backup.list_backups() == []


def test_old_automatic_backups_are_pruned_but_manual_ones_stay():
    d = backup.backup_dir()
    for i in range(1, 6):
        (d / f"adguard-admin-2026010{i}-030000-auto.db.gz").write_bytes(b"x")
    (d / "adguard-admin-20250101-030000-manual.db.gz").write_bytes(b"x")
    backup.prune(2)
    names = [b["name"] for b in backup.list_backups()]
    assert [n for n in names if n.endswith("-auto.db.gz")] == ["adguard-admin-20260105-030000-auto.db.gz", "adguard-admin-20260104-030000-auto.db.gz"]
    assert "adguard-admin-20250101-030000-manual.db.gz" in names


def test_only_our_own_file_names_can_be_reached():
    for bad in ("../../etc/passwd", "x.db.gz", "adguard-admin-1-2-auto.db.gz", "..%2f"):
        with pytest.raises(backup.BackupError):
            backup.path_of(bad)


def test_restore_brings_back_what_was_deleted_and_keeps_a_safety_copy(session):
    make_user(session, "before", Role.admin)
    made = backup.create_backup("manual")
    session.add(User(username="after", role=Role.viewer, is_active=True))
    session.commit()
    result = backup.restore_from(backup.path_of(made["name"]))
    with Session(engine) as s:
        names = {u.username for u in s.exec(select(User)).all()}
    assert names == {"before"}
    kinds = [b["kind"] for b in backup.list_backups()]
    assert "pre-restore" in kinds and result["safety_copy"].endswith("-pre-restore.db.gz")


def test_restore_refuses_files_that_are_not_ours(tmp_path):
    junk = tmp_path / "junk.gz"
    junk.write_bytes(b"not a backup at all")
    with pytest.raises(backup.BackupError):
        backup.restore_from(junk)
    notdb = tmp_path / "text.gz"
    notdb.write_bytes(gzip.compress(b"hello world, definitely not sqlite"))
    with pytest.raises(backup.BackupError):
        backup.restore_from(notdb)
    import sqlite3
    other = tmp_path / "other.db"
    c = sqlite3.connect(other)
    c.execute("create table t(x)")
    c.commit()
    c.close()
    og = tmp_path / "other.gz"
    og.write_bytes(gzip.compress(other.read_bytes()))
    with pytest.raises(backup.BackupError):
        backup.restore_from(og)


def test_restore_refuses_a_backup_made_with_another_fernet_key(session, monkeypatch, tmp_path):
    from cryptography.fernet import Fernet
    session.add(Server(name="s", url="http://10.0.0.1:3000", password_enc=encrypt_secret("pw")))
    session.commit()
    made = backup.create_backup("manual")
    monkeypatch.setattr("app.security.settings.fernet_key", Fernet.generate_key().decode())
    with pytest.raises(backup.BackupError, match="FERNET_KEY"):
        backup.restore_from(backup.path_of(made["name"]))


def test_api_is_admin_only_and_round_trips(client, admin_headers, viewer_headers):
    assert client.get("/api/backups", headers=viewer_headers).status_code == 403
    assert client.post("/api/backups/run", headers=viewer_headers).status_code == 403
    r = client.get("/api/backups", headers=admin_headers).json()
    assert r["supported"] and r["enabled"] and r["time"] == "03:00" and r["backups"] == []
    r = client.post("/api/backups/run", headers=admin_headers).json()
    name = r["made"]
    assert [b["name"] for b in r["backups"]] == [name]
    dl = client.get(f"/api/backups/{name}/download", headers=admin_headers)
    assert dl.status_code == 200 and gzip.decompress(dl.content).startswith(b"SQLite format 3")
    assert client.get("/api/backups/..%2f..%2fetc%2fpasswd/download", headers=admin_headers).status_code in (400, 404)
    bad = {"enabled": True, "time": "25:00", "timezone": "UTC", "keep": 5}
    assert client.put("/api/backups/settings", json=bad, headers=admin_headers).status_code == 422
    assert client.put("/api/backups/settings", json=dict(bad, time="04:30", timezone="Mars/Base"), headers=admin_headers).status_code == 422
    ok = client.put("/api/backups/settings", json=dict(bad, time="04:30", timezone="Europe/Amsterdam"), headers=admin_headers)
    assert ok.status_code == 200 and ok.json()["time"] == "04:30" and ok.json()["next_run"]
    assert client.delete(f"/api/backups/{name}", headers=admin_headers).json()["backups"] == []


def test_restore_needs_the_word_and_signals_by_mail(client, admin_headers, session, monkeypatch):
    sent = []
    monkeypatch.setattr(mailer, "send_quietly", lambda cfg, to, subject, text, html=None: sent.append((to, subject, text)))
    name = client.post("/api/backups/run", headers=admin_headers).json()["made"]
    # the channel is made AFTER the backup, so the restored data has none: the notice must still go out
    ch = {"name": "Ops", "kind": "email", "enabled": True, "recipients": "ops@example.test", "urls": "", "events": {},
          "host": "smtp.example.test", "port": 587, "security": "starttls", "from_address": "a@example.test"}
    assert client.post("/api/notifications/channels", json=ch, headers=admin_headers).status_code == 200
    assert client.post(f"/api/backups/{name}/restore", json={"confirm": "nope"}, headers=admin_headers).status_code == 422
    r = client.post(f"/api/backups/{name}/restore", json={"confirm": "restore"}, headers=admin_headers)
    assert r.status_code == 200, r.text
    assert [x[0] for x in sent] == ["ops@example.test"] and "restored" in sent[0][2]


def test_failure_is_reported_once_and_retried_later(session, monkeypatch):
    mailed = []
    monkeypatch.setattr(alerts, "notify_backup_failed", lambda reason: mailed.append(reason))
    backup.save_settings(session, {"enabled": True, "time": "03:00", "timezone": "UTC", "keep": 14})
    def boom(kind):
        raise backup.BackupError("disk full")
    monkeypatch.setattr(backup, "create_backup", boom)
    assert backup.run_scheduled(_utc(2026, 12, 12, 4, 0)) is None
    assert backup.run_scheduled(_utc(2026, 12, 12, 4, 1)) is None           # inside the retry pause
    assert mailed == ["disk full"]
    st = backup.get_state(session)
    assert st["last_error"] == "disk full" and "last_day" not in st


def test_every_backup_carries_a_sha256_and_a_changed_one_is_not_restored(session):
    import hashlib
    made = backup.create_backup("manual")
    p = backup.path_of(made["name"])
    assert made["sha256"] == hashlib.sha256(p.read_bytes()).hexdigest()
    sidecar = backup.sum_path(p)
    assert sidecar.read_text() == f"{made['sha256']}  {p.name}\n"                 # `sha256sum -c` format
    assert [b for b in backup.list_backups() if b["name"] == made["name"]][0]["sha256"] == made["sha256"]
    assert backup.verify(p) is True
    data = bytearray(p.read_bytes())
    data[-5] ^= 0xFF
    p.write_bytes(bytes(data))
    assert backup.verify(p) is False
    with pytest.raises(backup.BackupError, match="SHA-256"):
        backup.restore_from(p)
    backup.delete_backup(made["name"])
    assert not sidecar.exists()


def test_the_status_reports_free_space(client, admin_headers):
    d = client.get("/api/backups", headers=admin_headers).json()["disk"]
    assert d["total"] > d["free"] > 0


def test_a_file_that_declares_a_virtual_table_is_refused_before_anything_touches_it(tmp_path):
    """The system SQLite has unfixed FTS5 and changeset flaws (R6.1 finding register): an uploaded file with a
    virtual table is never opened beyond reading its schema, and the refusal comes before the integrity check."""
    import sqlite3
    p = tmp_path / "evil.db"
    c = sqlite3.connect(p)
    try:
        c.execute("CREATE VIRTUAL TABLE docs USING fts5(body)")
    except sqlite3.OperationalError:
        c.execute("CREATE VIRTUAL TABLE docs USING fts4(body)")   # a build without FTS5
    c.commit()
    c.close()
    with pytest.raises(backup.BackupError, match="virtual table"):
        backup._check_sqlite(p)
    plain = tmp_path / "plain.db"
    c = sqlite3.connect(plain)
    c.execute("create table t(a)")
    c.commit()
    c.close()
    with pytest.raises(backup.BackupError, match="not a backup made by this app"):
        backup._check_sqlite(plain)


# ---------------------------------------------------------------------------------------------------------------------------
# C4-R1-S1: the stored schema is validated from its text before anything that could start a virtual-table module.
# ---------------------------------------------------------------------------------------------------------------------------
# The four spellings of a virtual-table declaration that the first guard (LIKE 'CREATE VIRTUAL TABLE%') did not catch, and that the
# SQLite library still loads as a live virtual table (measured with a benign table). Plus the exact spelling the first guard did catch.
_VIRTUAL_SPELLINGS = {
    "exact": "CREATE VIRTUAL TABLE docs USING fts5(body)",
    "double-space": "CREATE  VIRTUAL TABLE docs USING fts5(body)",
    "tab": "CREATE\tVIRTUAL TABLE docs USING fts5(body)",
    "newline": "CREATE\nVIRTUAL TABLE docs USING fts5(body)",
    "inline-comment": "CREATE /**/VIRTUAL TABLE docs USING fts5(body)",
    "lowercase": "create virtual table docs using fts5(body)",
    "leading-space": " CREATE VIRTUAL TABLE docs USING fts5(body)",
}


def _live_schema_copy(dest: _Path) -> None:
    """A real database written by this app: a snapshot of the live test database, schema and all."""
    src = _sqlite3.connect(str(backup._require_supported()))
    try:
        out = _sqlite3.connect(str(dest))
        try:
            src.backup(out)
        finally:
            out.close()
    finally:
        src.close()


def _with_replaced_schema_sql(path: _Path, name: str, new_sql: str, kind: str = "table") -> None:
    """Write one stored schema entry by hand, the way a hostile file would carry it."""
    c = _sqlite3.connect(str(path))
    c.execute("PRAGMA writable_schema=ON")
    c.execute("INSERT INTO sqlite_master(type, name, tbl_name, rootpage, sql) VALUES (?, ?, ?, ?, ?)",
              (kind, name, name, 0 if kind == "table" and "irtual" in new_sql.lower() else 2, new_sql))
    c.commit()
    c.close()


def _evil(tmp_path, spelling: str, name: str = "docs") -> _Path:
    """A working FTS5 table (benign: no payload) whose stored declaration text is then rewritten to the given spelling, so the library
    still loads it as a live virtual table. This is what a hostile file would look like."""
    p = tmp_path / f"evil-{abs(hash(spelling))}.db"
    _live_schema_copy(p)
    c = _sqlite3.connect(str(p))
    c.execute("CREATE VIRTUAL TABLE docs USING fts5(body)")
    c.execute("INSERT INTO docs(body) VALUES ('benign')")
    c.execute("PRAGMA writable_schema=ON")
    c.execute("UPDATE sqlite_master SET sql=? WHERE name='docs'", (spelling,))
    c.commit()
    c.close()
    return p


@pytest.mark.parametrize("label", sorted(_VIRTUAL_SPELLINGS))
def test_every_spelling_of_a_virtual_table_is_refused_before_the_integrity_check(label, session, tmp_path, monkeypatch):
    """Not only the exact text the first guard looked for: a double space, a tab, a newline, a comment and a lower-case spelling are
    refused too, and the refusal comes from the schema text alone, before PRAGMA integrity_check, table_list or any table query."""
    path = _evil(tmp_path, _VIRTUAL_SPELLINGS[label])
    statements: list[str] = []
    real_connect = _sqlite3.connect

    def spying_connect(*a, **kw):
        conn = real_connect(*a, **kw)
        conn.set_trace_callback(statements.append)
        return conn

    monkeypatch.setattr(backup.sqlite3, "connect", spying_connect)
    with pytest.raises(backup.BackupError):
        backup._check_sqlite(path)
    text = "\n".join(statements).lower()
    assert "integrity_check" not in text and "table_list" not in text and "table_info" not in text
    assert "from docs" not in text and 'from "docs"' not in text
    # the only statements that ran: the read-only settings and the one schema read
    assert all(("sqlite_master" in s.lower()) or s.lower().startswith("pragma trusted_schema") for s in statements), statements


def test_an_exactly_spelled_declaration_still_says_why(tmp_path, session):
    with pytest.raises(backup.BackupError, match="virtual table"):
        backup._check_sqlite(_evil(tmp_path, _VIRTUAL_SPELLINGS["exact"]))
    with pytest.raises(backup.BackupError, match="virtual table"):
        backup._check_sqlite(_evil(tmp_path, _VIRTUAL_SPELLINGS["tab"]))


@pytest.mark.parametrize("label,sql,kind", [
    ("view", "CREATE VIEW docs AS SELECT 1 AS x", "view"),
    ("trigger", "CREATE TRIGGER docs AFTER INSERT ON server BEGIN SELECT 1; END", "trigger"),
    ("second statement", "CREATE TABLE docs(a); CREATE TABLE other(b)", "table"),
    ("lower-case create table", "create table docs(a)", "table"),
    ("comment before create", "/* x */ CREATE TABLE docs(a)", "table"),
    ("nul byte", "CREATE TABLE docs(a)\x00", "table"),
    ("unknown kind", "CREATE TABLE docs(a)", "something"),
])
def test_anything_the_app_does_not_write_is_refused_whatever_it_is(label, sql, kind, session, tmp_path):
    p = tmp_path / "odd.db"
    _live_schema_copy(p)
    _with_replaced_schema_sql(p, "docs", sql, kind)
    with pytest.raises(backup.BackupError):
        backup._check_sqlite(p)


def test_a_refused_file_never_reaches_the_safety_copy_or_the_replacement(session, tmp_path, monkeypatch):
    """Through restore_from: the live database is byte-for-byte what it was, no safety copy is taken, and the database is never opened for
    writing, for every spelling."""
    make_user(session, "keep", Role.admin)
    live = backup._require_supported()
    before = _hashlib.sha256(_Path(live).read_bytes()).hexdigest()
    calls: list[str] = []
    monkeypatch.setattr(backup, "create_backup", lambda *a, **k: calls.append("create_backup") or {"name": "x"})
    monkeypatch.setattr(backup, "_same_key_check", lambda *a, **k: calls.append("same_key_check"))
    for label, sql in _VIRTUAL_SPELLINGS.items():
        gz = tmp_path / f"{label}.gz"
        gz.write_bytes(gzip.compress(_evil(tmp_path, sql).read_bytes()))
        with pytest.raises(backup.BackupError):
            backup.restore_from(gz)
    assert calls == []
    assert _hashlib.sha256(_Path(live).read_bytes()).hexdigest() == before
    with Session(engine) as s:
        assert {u.username for u in s.exec(select(User)).all()} == {"keep"}


def test_the_saved_and_the_uploaded_restore_paths_refuse_it_and_change_nothing(client, admin_headers, session, tmp_path):
    make_user(session, "keep2", Role.admin)
    live = backup._require_supported()
    before = _hashlib.sha256(_Path(live).read_bytes()).hexdigest()
    payload = gzip.compress(_evil(tmp_path, _VIRTUAL_SPELLINGS["double-space"]).read_bytes())
    # saved: a file that sits in the backups folder under one of our names
    name = "adguard-admin-20260101-000000-manual.db.gz"
    (backup.backup_dir() / name).write_bytes(payload)
    r = client.post(f"/api/backups/{name}/restore", json={"confirm": "restore"}, headers=admin_headers)
    assert 400 <= r.status_code < 500, r.text
    # uploaded
    r = client.post("/api/backups/restore-upload", data={"confirm": "restore"}, files={"file": ("x.db.gz", payload, "application/gzip")}, headers=admin_headers)
    assert 400 <= r.status_code < 500, r.text
    assert _hashlib.sha256(_Path(live).read_bytes()).hexdigest() == before
    assert not any("pre-restore" in b["kind"] for b in backup.list_backups())


def test_only_the_saved_and_the_uploaded_paths_restore_and_the_offsite_code_has_no_restore_path():
    """The set of ways untrusted database bytes reach SQLite is pinned: restore_from has two callers, _check_sqlite is used only inside
    backup.py, and the offsite module only writes backups out; it never reads one back."""
    app = _Path(backup.__file__).parent
    callers = sorted(str(p.relative_to(app)) for p in app.rglob("*.py") for line in p.read_text().splitlines()
                     if "restore_from(" in line and "def restore_from" not in line and p.name != "backup.py")
    assert callers == ["routers/backups.py", "routers/backups.py"]
    users = sorted(str(p.relative_to(app)) for p in app.rglob("*.py") if "_check_sqlite" in p.read_text())
    assert users == ["backup.py"]
    offsite = (app / "backup_offsite.py").read_text()
    assert "restore_from" not in offsite and "_unpack" not in offsite and "sqlite3" not in offsite and "gzip" not in offsite


def test_a_legitimate_current_and_a_historical_backup_still_restore(session, tmp_path):
    """The preflight must not turn away what this app really wrote: the current schema, and an older one (a column added since, AUTOINCREMENT's
    sqlite_sequence, ANALYZE's sqlite_stat1, a unique and a plain index, an extra table)."""
    make_user(session, "alpha", Role.admin)
    made = backup.create_backup("manual")
    with Session(engine) as s:
        s.add(User(username="beta", role=Role.viewer, is_active=True))
        s.commit()
    backup.restore_from(backup.path_of(made["name"]))
    with Session(engine) as s:
        assert {u.username for u in s.exec(select(User)).all()} == {"alpha"}

    old = tmp_path / "historical.db"
    _live_schema_copy(old)
    c = _sqlite3.connect(str(old))
    cols = [r for r in c.execute("PRAGMA table_info(server)")]
    droppable = [r[1] for r in cols if not r[5] and not r[3] and r[4] is None][-1]        # an optional column an older version did not have
    c.execute(f'ALTER TABLE server DROP COLUMN "{droppable}"')
    c.execute("CREATE TABLE legacy_note (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT)")
    c.execute("INSERT INTO legacy_note(body) VALUES ('x')")
    c.execute("CREATE INDEX ix_legacy_body ON legacy_note (body)")
    c.execute("CREATE UNIQUE INDEX ux_legacy_id ON legacy_note (id, body)")
    c.execute("ALTER TABLE legacy_note ADD COLUMN added TEXT")
    c.execute("ANALYZE")
    c.commit()
    names = {r[0] for r in c.execute("SELECT name FROM sqlite_master")}
    c.close()
    assert {"sqlite_sequence", "sqlite_stat1", "ix_legacy_body", "ux_legacy_id"} <= names
    gz = tmp_path / "historical.gz"
    gz.write_bytes(gzip.compress(old.read_bytes()))
    result = backup.restore_from(gz)
    assert result["safety_copy"].endswith("-pre-restore.db.gz")
    with Session(engine) as s:
        assert s.exec(select(User)).all() is not None
    live = _sqlite3.connect(str(backup._require_supported()))
    try:
        assert droppable in [r[1] for r in live.execute("PRAGMA table_info(server)")]      # init_db brought the column back
    finally:
        live.close()
