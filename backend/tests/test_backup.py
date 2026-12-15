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
