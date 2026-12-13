"""Mail alerts: debounced, reported once, grouped, and quiet when switched off."""
from __future__ import annotations

import pytest
from sqlmodel import select

from app import alerts, mailer
from app.models import AppSetting, ListEvent, ListSource, NotificationChannel, Role, Server, SourceKind, SyncStatus
from tests.conftest import make_user


def _settings(**over):
    base = {"enabled": True, "recipients": [], "events": {k: True for k in alerts.EVENTS}, "change_percent": 10}
    base.update(over)
    return base


def _server(session, name="dns-1", status=SyncStatus.online):
    s = Server(name=name, url="http://10.0.0.2:3000", status=status)
    session.add(s)
    session.commit()
    session.refresh(s)
    return s


def test_backend_down_is_reported_once_after_a_few_checks_then_recovery(session):
    s = _server(session, status=SyncStatus.offline)
    st = _settings()
    got = []
    for _ in range(alerts.DOWN_AFTER - 1):
        got += alerts.collect(session, st)
    assert got == []                                     # a short blip is not an alert
    got = alerts.collect(session, st)
    assert [k for _l, k, _t in got] == ["backend_down"] and "dns-1" in got[0][2]
    assert alerts.collect(session, st) == []             # and not again while it stays down
    s.status = SyncStatus.online
    session.add(s)
    session.commit()
    got = alerts.collect(session, st)
    assert [k for _l, k, _t in got] == ["backend_recovered"]
    assert alerts.collect(session, st) == []


def test_a_blip_that_recovers_before_the_threshold_says_nothing(session):
    s = _server(session, status=SyncStatus.offline)
    st = _settings()
    alerts.collect(session, st)
    alerts.collect(session, st)
    s.status = SyncStatus.online
    session.add(s)
    session.commit()
    assert alerts.collect(session, st) == []
    for _ in range(5):
        assert alerts.collect(session, st) == []


def test_provisioning_and_disabled_servers_are_ignored(session):
    _server(session, "new", SyncStatus.provisioning)
    off = _server(session, "off", SyncStatus.offline)
    off.enabled = False
    session.add(off)
    session.commit()
    for _ in range(alerts.DOWN_AFTER + 2):
        assert alerts.collect(session, _settings()) == []


def test_switched_off_events_are_silent(session):
    _server(session, status=SyncStatus.offline)
    st = _settings(events={k: (k != "backend_down") for k in alerts.EVENTS})
    for _ in range(alerts.DOWN_AFTER + 2):
        assert alerts.collect(session, st) == []


def test_failing_source_and_recovery(session):
    src = ListSource(key="k", name="Hagezi", kind=SourceKind.custom, url="https://example.com/a.txt", format="domains",
                     role="blocklist", last_error="boom")
    session.add(src)
    session.commit()
    st = _settings()
    got = []
    for _ in range(alerts.FAIL_AFTER):
        got += alerts.collect(session, st)
    assert [k for _l, k, _t in got] == ["source_failing"] and "Hagezi" in got[0][2]
    src.last_error = None
    session.add(src)
    session.commit()
    assert [k for _l, k, _t in alerts.collect(session, st)] == ["source_recovered"]


def test_big_list_change_is_reported_but_history_is_not(session):
    src = ListSource(key="k", name="Hagezi", kind=SourceKind.custom, url="https://example.com/a.txt", format="domains", role="blocklist")
    session.add(src)
    session.commit()
    session.add(ListEvent(source_id=src.id, ok=True, added=900, removed=0, total=1000))      # before alerts were looked at
    session.commit()
    st = _settings()
    assert alerts.collect(session, st) == []                                                 # first look: history is not news
    session.add(ListEvent(source_id=src.id, ok=True, added=5, removed=2, total=100000))       # tiny
    session.add(ListEvent(source_id=src.id, ok=True, added=20000, removed=500, total=100000))  # 20%
    session.commit()
    got = alerts.collect(session, st)
    assert len(got) == 1 and got[0][1] == "list_change" and "grew by 20%" in got[0][2]
    assert alerts.collect(session, st) == []
    session.add(ListEvent(source_id=src.id, ok=True, added=0, removed=30000, total=100000))   # a big drop counts too
    session.add(ListEvent(source_id=src.id, ok=True, added=7000, removed=6000, total=100000))  # 7% and 6%: neither direction is big on its own
    session.commit()
    got = alerts.collect(session, st)
    assert len(got) == 1 and "shrank by 30%" in got[0][2]


def test_recipients_fall_back_to_admins_with_an_email(session):
    a = make_user(session, "boss", Role.admin)
    a.email = "boss@example.test"
    v = make_user(session, "viewer", Role.viewer)
    v.email = "v@example.test"
    session.commit()
    assert alerts.admin_emails(session) == ["boss@example.test"]


def test_parse_recipients():
    assert alerts.parse_recipients("a@b.test, c@d.test;A@B.test\n e@f.test") == ["a@b.test", "c@d.test", "e@f.test"]
    with pytest.raises(ValueError):
        alerts.parse_recipients("not-an-address")
    with pytest.raises(ValueError):
        alerts.parse_recipients(",".join(f"u{i}@example.test" for i in range(25)))


def test_parse_urls():
    assert alerts.parse_urls("discord://123/abc\n\n# note\nntfy://my-topic") == ["discord://123/abc", "ntfy://my-topic"]
    for bad in ("", "nonsense", "bogus://x", "dbus://", "ftp"):
        with pytest.raises(ValueError):
            alerts.parse_urls(bad)


MAIL = {"host": "smtp.example.test", "port": 587, "security": "starttls", "username": "", "password": None,
        "from_address": "admin@example.test", "from_name": "AA", "link_base": "https://aa.example.test"}


def _email(**over):
    return {"name": "Ops", "kind": "email", "enabled": True, "recipients": "ops@example.test", "urls": "", "events": {}, **MAIL, **over}


def _hook(**over):
    return {"name": "Phone", "kind": "webhook", "enabled": True, "recipients": "", "urls": "ntfy://my-topic", "events": {}, **over}


def test_each_channel_gets_only_its_events_in_one_digest(client, admin_headers, session, monkeypatch):
    mails, hooks = [], []
    monkeypatch.setattr(mailer, "send_quietly", lambda cfg, to, subject, text, html=None: mails.append((to, text)))
    monkeypatch.setattr(alerts, "send_webhooks", lambda urls, subject, items: hooks.append((urls, [i[1] for i in items])) or True)
    for n in ("dns-1", "dns-2"):
        _server(session, n, SyncStatus.offline)
    for _ in range(alerts.DOWN_AFTER + 1):
        assert alerts.run_check() == 0                                     # no channel yet: nothing happens
    assert client.post("/api/notifications/channels", json=_email(), headers=admin_headers).status_code == 200
    only_recovery = {k: k == "backend_recovered" for k in alerts.EVENTS}
    assert client.post("/api/notifications/channels", json=_hook(events=only_recovery), headers=admin_headers).status_code == 200
    for _ in range(alerts.DOWN_AFTER):
        alerts.run_check()
    assert len(mails) == 1 and mails[0][0] == "ops@example.test"            # two servers, one email
    assert "dns-1" in mails[0][1] and "dns-2" in mails[0][1]
    assert hooks == []                                                      # the webhook only wanted recoveries
    for s in session.exec(select_servers()).all():
        s.status = SyncStatus.online
        session.add(s)
    session.commit()
    alerts.run_check()
    assert [h[1] for h in hooks] == [["backend_recovered", "backend_recovered"]]
    assert len(client.get("/api/notifications/channels", headers=admin_headers).json()["log"]) == 4


def select_servers():
    return select(Server)


def test_channel_api_validates_and_needs_an_admin(client, admin_headers, viewer_headers):
    assert client.get("/api/notifications/channels", headers=viewer_headers).status_code == 403
    assert client.post("/api/notifications/channels", json=_email(), headers=viewer_headers).status_code == 403
    for bad in (_email(name=" "), _email(recipients="nope"), _hook(urls=""), _hook(urls="bogus://x"), _hook(kind="pigeon")):
        assert client.post("/api/notifications/channels", json=bad, headers=admin_headers).status_code == 422, bad
    r = client.post("/api/notifications/channels", json=_hook(), headers=admin_headers).json()
    ch = r["channels"][0]
    assert ch["kind"] == "webhook" and ch["urls"] == "ntfy://my-topic" and ch["events"]["backup_done"] is False and ch["events"]["backend_down"] is True
    edited = client.put(f"/api/notifications/channels/{ch['id']}", json=_hook(name="Renamed", enabled=False), headers=admin_headers).json()
    assert edited["channels"][0]["name"] == "Renamed" and edited["channels"][0]["enabled"] is False
    assert client.put("/api/notifications/alert-settings", json={"change_percent": 0}, headers=admin_headers).status_code == 422
    assert client.put("/api/notifications/alert-settings", json={"change_percent": 25}, headers=admin_headers).json()["change_percent"] == 25
    assert client.delete(f"/api/notifications/channels/{ch['id']}", headers=admin_headers).json()["channels"] == []
    assert client.delete(f"/api/notifications/channels/{ch['id']}", headers=admin_headers).status_code == 404


def test_webhook_urls_are_stored_encrypted(client, admin_headers, session):
    client.post("/api/notifications/channels", json=_hook(urls="discord://1234567/secret-token-xyz"), headers=admin_headers)
    row = session.exec(select(NotificationChannel)).first()
    assert row.urls_enc and "secret-token-xyz" not in row.urls_enc


def test_test_buttons(client, admin_headers, monkeypatch):
    sent = []
    monkeypatch.setattr(alerts, "send_webhooks", lambda urls, subject, items: sent.append(urls) or True)
    monkeypatch.setattr(mailer, "send_quietly", lambda cfg, to, subject, text, html=None: sent.append(to))
    monkeypatch.setattr(mailer, "send", lambda cfg, to, subject, text, html=None: sent.append(to))
    assert client.post("/api/notifications/channels/test", json=_email(host=""), headers=admin_headers).status_code == 422   # no mail server
    assert client.post("/api/notifications/channels/test", json=_email(recipients="a@example.test, b@example.test"), headers=admin_headers).json()["ok"]
    assert sent == ["a@example.test", "b@example.test"]
    sent.clear()
    assert client.post("/api/notifications/channels/test", json=_hook(), headers=admin_headers).json()["ok"] and sent == [["ntfy://my-topic"]]
    cid = client.post("/api/notifications/channels", json=_hook(), headers=admin_headers).json()["channels"][0]["id"]
    sent.clear()
    assert client.post(f"/api/notifications/channels/{cid}/test", headers=admin_headers).json()["ok"] and sent == [["ntfy://my-topic"]]
    monkeypatch.setattr(alerts, "send_webhooks", lambda *a: False)
    assert client.post(f"/api/notifications/channels/{cid}/test", headers=admin_headers).status_code == 400


def test_signup_and_backup_notices_follow_the_channels(session, monkeypatch):
    hooks = []
    monkeypatch.setattr(alerts, "send_webhooks", lambda urls, subject, items: hooks.append([i[1] for i in items]) or True)
    ch = NotificationChannel(name="Phone", kind="webhook", events={"signup": True, "backup_failed": True})
    alerts.set_channel_urls(ch, ["ntfy://my-topic"])
    session.add(ch)
    session.commit()
    alerts.notify_signup("Pat", "pat@example.test")
    alerts.notify_backup_done("x.db.gz")                                   # not asked for
    alerts.notify_backup_failed("disk full")
    assert hooks == [["signup"], ["backup_failed"]]


def test_an_old_email_setup_becomes_a_channel_once(session):
    session.add(AppSetting(key="alerts", value={"enabled": True, "recipients": ["ops@example.test"], "events": {"signup": False}, "change_percent": 15}))
    session.commit()
    alerts.migrate_legacy(session)
    alerts.migrate_legacy(session)
    rows = alerts.channels(session)
    assert len(rows) == 1 and rows[0].recipients == ["ops@example.test"] and rows[0].events["signup"] is False
    assert alerts.get_threshold(session) == 15
