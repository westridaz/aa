from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app import alerts, backup
from app.models import AppSetting, NotificationChannel
from app.routers.auth import login_limiter


@pytest.fixture
def seen(session, monkeypatch):
    """A channel that wants every event; returns the list of event kinds it was sent."""
    hooks: list[str] = []
    monkeypatch.setattr(alerts, "send_webhooks", lambda urls, subject, items: hooks.extend(i[1] for i in items) or True)
    ch = NotificationChannel(name="All", kind="webhook", events={k: True for k in alerts.EVENTS})
    alerts.set_channel_urls(ch, ["ntfy://t"])
    session.add(ch)
    session.commit()
    return hooks


def test_every_event_is_in_a_group_and_has_a_sender():
    grouped = [k for _, ks in alerts.EVENT_GROUPS for k in ks]
    assert sorted(grouped) == sorted(alerts.EVENTS)
    assert alerts.EVENT_DEFAULT_OFF <= set(alerts.EVENTS)


def test_user_changes_and_password_and_two_step_alerts(client, admin_headers, session, seen):
    r = client.post("/api/users", json={"username": "newbie", "password": "Str0ng-Passw0rd-xyz", "role": "viewer"}, headers=admin_headers)
    uid = r.json()["id"]
    assert seen == ["user_changed"]
    client.patch(f"/api/users/{uid}", json={"role": "editor"}, headers=admin_headers)
    client.patch(f"/api/users/{uid}", json={"password": "An0ther-Str0ng-Pass"}, headers=admin_headers)
    client.post(f"/api/users/{uid}/totp-reset", headers=admin_headers)
    client.delete(f"/api/users/{uid}", headers=admin_headers)
    assert seen == ["user_changed", "user_changed", "password_set", "two_step_off", "user_changed"]


def test_security_switches_alert_only_when_something_changed(client, admin_headers, seen):
    client.put("/api/security-settings", json={"require_two_step": False}, headers=admin_headers)   # unchanged
    assert seen == []
    # turning it on locks the admin out of other pages until two-step is set up, so only the alert is checked
    client.put("/api/security-settings", json={"require_two_step": True}, headers=admin_headers)
    assert seen == ["security_changed"]


def test_a_lockout_alerts_once(client, seen):
    login_limiter.reset()
    for _ in range(40):
        r = client.post("/api/auth/token", data={"username": "nobody", "password": "x"})
        if r.status_code == 429:
            break
    assert r.status_code == 429
    import time
    for _ in range(40):
        if seen:
            break
        time.sleep(0.05)
    time.sleep(0.2)
    assert "login_locked" in seen and seen.count("login_locked") <= 2      # one for the address, one for the name
    login_limiter.reset()


def _long_ago(session, hours):
    when = (datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=hours)).isoformat(timespec="seconds")
    backup._set_state(session, last_ok_at=when)


def test_missing_backup_is_reported_once_and_resets(session, monkeypatch, tmp_path):
    monkeypatch.setattr(backup, "supported", lambda: True)
    monkeypatch.setattr(backup, "disk_space", lambda: {"free": 50 * 1024**3, "total": 100 * 1024**3})
    ev = {k: True for k in alerts.EVENTS}
    _long_ago(session, 10)
    st: dict = {}
    assert alerts._backup_checks(session, st, ev) == []
    _long_ago(session, 40)
    first = alerts._backup_checks(session, st, ev)
    assert [i[1] for i in first] == ["backup_missing"]
    assert alerts._backup_checks(session, st, ev) == []                  # not again while it stays missing
    _long_ago(session, 1)
    assert alerts._backup_checks(session, st, ev) == [] and st["backup_missing"] is False


def test_low_disk_is_reported_once(session, monkeypatch):
    monkeypatch.setattr(backup, "supported", lambda: True)
    ev = {k: True for k in alerts.EVENTS}
    monkeypatch.setattr(backup, "disk_space", lambda: {"free": 200 * 1024**2, "total": 100 * 1024**3})
    st: dict = {}
    assert [i[1] for i in alerts._backup_checks(session, st, ev)] == ["disk_low"]
    assert alerts._backup_checks(session, st, ev) == []
    monkeypatch.setattr(backup, "disk_space", lambda: {"free": 60 * 1024**3, "total": 100 * 1024**3})
    assert alerts._backup_checks(session, st, ev) == [] and st["disk_low"] is False


def test_recovered_backup_is_announced(session, monkeypatch, tmp_path):
    from app import backup as b
    said = []
    monkeypatch.setattr(alerts, "notify_backup_recovered", lambda name: said.append(name))
    monkeypatch.setattr(alerts, "notify_backup_done", lambda name: None)
    monkeypatch.setattr(b, "supported", lambda: True)
    monkeypatch.setattr(b, "create_backup", lambda kind: {"name": "x.db.gz"})
    monkeypatch.setattr(b, "prune", lambda *a: 0)
    monkeypatch.setattr(b, "offsite_copy", lambda *a, **k: [])
    session.add(AppSetting(key=b.SETTINGS_KEY, value={"enabled": True, "time": "00:00", "timezone": "UTC"}))
    session.commit()
    b._set_state(session, last_error="boom", last_error_at=b._now_iso(), last_attempt_at="2000-01-01T00:00:00")
    assert b.run_scheduled() == "x.db.gz"
    assert said == ["x.db.gz"]
