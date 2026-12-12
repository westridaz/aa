"""Mail alerts: debounced, reported once, grouped, and quiet when switched off."""
from __future__ import annotations

import pytest

from app import alerts, mailer
from app.models import ListEvent, ListSource, Role, Server, SourceKind, SyncStatus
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
    assert len(got) == 1 and got[0][1] == "list_change" and "20%" in got[0][2]
    assert alerts.collect(session, st) == []


def test_recipients_fall_back_to_admins_with_an_email(session):
    a = make_user(session, "boss", Role.admin)
    a.email = "boss@example.test"
    v = make_user(session, "viewer", Role.viewer)
    v.email = "v@example.test"
    session.commit()
    assert alerts.effective_recipients(session, _settings()) == ["boss@example.test"]
    assert alerts.effective_recipients(session, _settings(recipients=["ops@example.test"])) == ["ops@example.test"]


def test_parse_recipients():
    assert alerts.parse_recipients("a@b.test, c@d.test;A@B.test\n e@f.test") == ["a@b.test", "c@d.test", "e@f.test"]
    with pytest.raises(ValueError):
        alerts.parse_recipients("not-an-address")
    with pytest.raises(ValueError):
        alerts.parse_recipients(",".join(f"u{i}@example.test" for i in range(25)))


MAIL = {"host": "smtp.example.test", "port": 587, "security": "starttls", "username": "", "password": None,
        "from_address": "admin@example.test", "from_name": "AA", "link_base": "https://aa.example.test"}


def test_one_digest_per_round_and_nothing_when_off(client, admin_headers, session, monkeypatch):
    sent = []
    monkeypatch.setattr(mailer, "send_quietly", lambda cfg, to, subject, text, html=None: sent.append((to, subject, text)))
    client.put("/api/notifications/mail", json=MAIL, headers=admin_headers)
    for n in ("dns-1", "dns-2"):
        _server(session, n, SyncStatus.offline)
    # off by default: nothing happens however long it lasts
    for _ in range(alerts.DOWN_AFTER + 1):
        assert alerts.run_check() == 0
    assert sent == []
    r = client.put("/api/notifications/alerts", json={"enabled": True, "recipients": "ops@example.test", "events": {}, "change_percent": 10}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["effective_recipients"] == ["ops@example.test"]
    for _ in range(alerts.DOWN_AFTER):
        alerts.run_check()
    assert len(sent) == 1 and sent[0][0] == "ops@example.test"                     # two servers, one email
    assert "dns-1" in sent[0][2] and "dns-2" in sent[0][2]
    log = client.get("/api/notifications/alerts", headers=admin_headers).json()["log"]
    assert len(log) == 2


def test_alert_settings_need_mail_and_an_admin(client, admin_headers, viewer_headers):
    body = {"enabled": True, "recipients": "", "events": {}, "change_percent": 10}
    assert client.put("/api/notifications/alerts", json=body, headers=viewer_headers).status_code == 403
    assert client.put("/api/notifications/alerts", json=body, headers=admin_headers).status_code == 400   # no mail yet
    client.put("/api/notifications/mail", json=MAIL, headers=admin_headers)
    bad = dict(body, recipients="nope")
    assert client.put("/api/notifications/alerts", json=bad, headers=admin_headers).status_code == 422
    assert client.put("/api/notifications/alerts", json=dict(body, change_percent=0), headers=admin_headers).status_code == 422
    assert client.put("/api/notifications/alerts", json=body, headers=admin_headers).status_code == 200


def test_sample_alert_and_signup_notice(client, admin_headers, session, monkeypatch):
    sent = []
    monkeypatch.setattr(mailer, "send", lambda cfg, to, subject, text, html=None: sent.append((to, subject)))
    monkeypatch.setattr(mailer, "send_quietly", lambda cfg, to, subject, text, html=None: sent.append((to, subject)))
    assert client.post("/api/notifications/alerts/sample", headers=admin_headers).status_code == 400   # no mail
    client.put("/api/notifications/mail", json=MAIL, headers=admin_headers)
    assert client.post("/api/notifications/alerts/sample", headers=admin_headers).status_code == 400   # no recipients
    client.put("/api/notifications/alerts", json={"enabled": True, "recipients": "ops@example.test", "events": {}, "change_percent": 10}, headers=admin_headers)
    assert client.post("/api/notifications/alerts/sample", headers=admin_headers).json()["sent_to"] == ["ops@example.test"]
    sent.clear()
    alerts.notify_signup("Pat", "pat@example.test")
    assert sent and sent[0][0] == "ops@example.test"
