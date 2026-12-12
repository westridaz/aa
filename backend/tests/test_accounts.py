"""Sign-up with an emailed activation link, and password reset by email."""
from __future__ import annotations

import re

import pytest

from app import mailer
from app.routers import accounts
from tests.conftest import auth_headers, make_user
from app.models import Role

MAIL = {"host": "smtp.example.test", "port": 587, "security": "starttls", "username": "u", "password": "pw",
        "from_address": "admin@example.test", "from_name": "AdGuard Admin", "link_base": "https://aa.example.test"}
PW = "pw-for-tests-123"


@pytest.fixture(autouse=True)
def _reset_limits():
    for lim in (accounts.register_limiter, accounts.forgot_limiter, accounts.forgot_account_limiter):
        lim.reset()


@pytest.fixture
def outbox(monkeypatch):
    sent = []
    monkeypatch.setattr(mailer, "send_quietly", lambda cfg, to, subject, text, html=None: sent.append((to, subject, text, html)))
    monkeypatch.setattr(mailer, "send", lambda cfg, to, subject, text, html=None: sent.append((to, subject, text, html)))
    return sent


def _channel(**over):
    return {"name": "Mail", "kind": "email", "enabled": False, "recipients": "", "urls": "", "events": {},
            "account_mail": True, **MAIL, **over}


def _setup_mail(client, h):
    assert client.post("/api/notifications/channels", json=_channel(), headers=h).status_code == 200


def _open_signup(client, h):
    _setup_mail(client, h)
    assert client.put("/api/auth/registration-settings", json={"enabled": True}, headers=h).status_code == 200


def _link_token(text):
    return re.search(r"token=([\w-]+)", text).group(1)


def test_signup_is_closed_until_an_admin_opens_it(client, admin_headers):
    assert client.get("/api/auth/config").json()["signup_enabled"] is False
    body = {"username": "newbie", "email": "n@example.test", "password": PW}
    assert client.post("/api/auth/register", json=body).status_code == 404
    # cannot be opened without mail, because the activation link needs it
    assert client.put("/api/auth/registration-settings", json={"enabled": True}, headers=admin_headers).status_code == 400
    _open_signup(client, admin_headers)
    assert client.get("/api/auth/config").json()["signup_enabled"] is True
    client.put("/api/auth/registration-settings", json={"enabled": False}, headers=admin_headers)
    assert client.get("/api/auth/config").json()["signup_enabled"] is False
    assert client.post("/api/auth/register", json=body).status_code == 404


def test_only_admins_change_the_switches(client, viewer_headers):
    assert client.put("/api/auth/registration-settings", json={"enabled": True}, headers=viewer_headers).status_code == 403
    assert client.post("/api/notifications/channels", json=_channel(), headers=viewer_headers).status_code == 403
    assert client.post("/api/notifications/channels/test", json=_channel(), headers=viewer_headers).status_code == 403


def test_signup_activation_and_default_role(client, admin_headers, outbox):
    _open_signup(client, admin_headers)
    r = client.post("/api/auth/register", json={"username": "Newbie", "email": "n@example.test", "password": PW})
    assert r.status_code == 202
    assert len(outbox) == 1 and outbox[0][0] == "n@example.test"
    assert "https://aa.example.test/activate?token=" in outbox[0][2] and "<html" in outbox[0][3]
    # cannot sign in yet, and is told why
    r = client.post("/api/auth/token", data={"username": "newbie", "password": PW})
    assert r.status_code == 403 and "Activate" in r.json()["detail"]
    assert client.post("/api/auth/activate", json={"token": "wrong"}).status_code == 400
    token = _link_token(outbox[0][2])
    assert client.post("/api/auth/activate", json={"token": token}).status_code == 200
    assert client.post("/api/auth/activate", json={"token": token}).status_code == 400      # single use
    h = auth_headers(client, "newbie", PW)
    me = client.get("/api/auth/me", headers=h).json()
    assert me["role"] == "viewer" and me["email"] == "n@example.test"
    assert client.post("/api/zones", json={"name": "Z", "slug": "z"}, headers=h).status_code == 403


def test_signup_does_not_reveal_existing_addresses(client, admin_headers, session, outbox):
    _open_signup(client, admin_headers)
    make_user(session, "someone", Role.viewer, PW).email = "taken@example.test"
    session.commit()
    r = client.post("/api/auth/register", json={"username": "other", "email": "TAKEN@example.test", "password": PW})
    assert r.status_code == 202 and r.json() == accounts.GENERIC_SIGNUP
    assert outbox == []
    assert client.post("/api/auth/token", data={"username": "other", "password": PW}).status_code == 401
    # a taken username is reported
    r = client.post("/api/auth/register", json={"username": "SOMEONE", "email": "x@example.test", "password": PW})
    assert r.status_code == 409


@pytest.mark.parametrize("body", [
    {"username": "ab", "email": "a@example.test", "password": PW},
    {"username": "has space", "email": "a@example.test", "password": PW},
    {"username": "fine", "email": "not-an-email", "password": PW},
    {"username": "fine", "email": "a@example.test", "password": "short"},
])
def test_signup_validates(client, admin_headers, outbox, body):
    _open_signup(client, admin_headers)
    assert client.post("/api/auth/register", json=body).status_code == 422
    assert outbox == []


def test_honeypot_and_rate_limit(client, admin_headers, outbox):
    _open_signup(client, admin_headers)
    r = client.post("/api/auth/register", json={"username": "bot", "email": "b@example.test", "password": PW, "website": "x"})
    assert r.status_code == 202 and outbox == []
    codes = [client.post("/api/auth/register", json={"username": f"user{i}", "email": f"u{i}@example.test", "password": PW}).status_code for i in range(8)]
    assert 429 in codes


def test_forgot_and_reset_password(client, admin_headers, session, outbox):
    _setup_mail(client, admin_headers)
    user = make_user(session, "pat", Role.viewer, PW)
    user.email = "pat@example.test"
    session.commit()
    generic = {"message": accounts.GENERIC_FORGOT["message"]}
    assert client.post("/api/auth/forgot", json={"identifier": "nobody@example.test"}).json() == generic
    assert outbox == []                                         # unknown address: same answer, no mail
    assert client.post("/api/auth/forgot", json={"identifier": "PAT@example.test"}).json() == generic
    assert len(outbox) == 1 and outbox[0][0] == "pat@example.test"
    token = _link_token(outbox[0][2])
    assert client.post("/api/auth/reset", json={"token": token, "new_password": "short"}).status_code == 422
    assert client.post("/api/auth/reset", json={"token": token, "new_password": "a-brand-new-pass-1"}).status_code == 204
    assert client.post("/api/auth/reset", json={"token": token, "new_password": "another-pass-12"}).status_code == 400
    assert client.post("/api/auth/token", data={"username": "pat", "password": PW}).status_code == 401
    assert client.post("/api/auth/token", data={"username": "pat", "password": "a-brand-new-pass-1"}).status_code == 200


def test_forgot_needs_mail_and_skips_disabled_accounts(client, admin_headers, session, outbox):
    assert client.post("/api/auth/forgot", json={"identifier": "x"}).status_code == 404       # no mail set up
    _setup_mail(client, admin_headers)
    off = make_user(session, "off", Role.viewer, PW, is_active=False)
    off.email = "off@example.test"
    session.commit()
    assert client.post("/api/auth/forgot", json={"identifier": "off"}).status_code == 202
    assert outbox == []


def test_reset_cannot_activate_an_unactivated_account(client, admin_headers, session, outbox):
    _open_signup(client, admin_headers)
    client.post("/api/auth/register", json={"username": "newbie", "email": "n@example.test", "password": PW})
    from app.models import User
    from sqlmodel import select
    user = session.exec(select(User).where(User.username == "newbie")).one()
    raw = accounts._issue(session, user, "reset", accounts.timedelta(minutes=5))
    assert client.post("/api/auth/reset", json={"token": raw, "new_password": "a-brand-new-pass-1"}).status_code == 400
    assert user.is_active is False


def test_mail_settings_keep_the_password_and_hide_it(client, admin_headers):
    _setup_mail(client, admin_headers)
    cid = client.get("/api/notifications/channels", headers=admin_headers).json()["channels"][0]["id"]
    again = _channel(password=None, host="smtp2.example.test")
    ch = client.put(f"/api/notifications/channels/{cid}", json=again, headers=admin_headers).json()["channels"][0]
    assert ch["has_password"] is True and "password" not in ch and ch["host"] == "smtp2.example.test"


def test_only_one_channel_sends_account_mail(client, admin_headers):
    _setup_mail(client, admin_headers)
    r = client.post("/api/notifications/channels", json=_channel(name="Second", host="other.example.test"), headers=admin_headers).json()
    flags = {c["name"]: c["account_mail"] for c in r["channels"]}
    assert flags == {"Mail": False, "Second": True}
    assert client.post("/api/notifications/channels", json={"name": "Hook", "kind": "webhook", "urls": "ntfy://x", "account_mail": True}, headers=admin_headers).status_code == 422


def test_an_email_channel_needs_a_mail_server(client, admin_headers):
    assert client.post("/api/notifications/channels", json=_channel(host=""), headers=admin_headers).status_code == 422
    assert client.post("/api/notifications/channels", json=_channel(from_address="nope"), headers=admin_headers).status_code == 422
    assert client.post("/api/notifications/channels", json=_channel(port=70000), headers=admin_headers).status_code == 422


def test_test_mail_reports_errors(client, admin_headers, monkeypatch):
    def boom(*a, **k):
        raise mailer.MailError("The mail server refused the username or password")
    monkeypatch.setattr(mailer, "send", boom)
    r = client.post("/api/notifications/channels/test", json=_channel(recipients="a@example.test"), headers=admin_headers)
    assert r.status_code == 400 and "refused" in r.json()["detail"]
    assert client.post("/api/notifications/channels/test", json=_channel(recipients="a@b.test, nope"), headers=admin_headers).status_code == 422


def test_an_old_global_mail_setup_moves_onto_a_channel(session):
    from app import alerts
    from app.models import AppSetting
    from app.security import encrypt_secret
    session.add(AppSetting(key="mail", value={"host": "smtp.old.test", "port": 465, "security": "ssl", "username": "u", "password_enc": encrypt_secret("pw"),
                                                "from_address": "a@old.test", "from_name": "AA", "link_base": ""}))
    session.commit()
    assert mailer.load(session).host == "smtp.old.test"            # still works before it is moved
    alerts.migrate(session)
    alerts.migrate(session)
    rows = alerts.channels(session)
    assert len(rows) == 1 and rows[0].account_mail and rows[0].enabled is False
    cfg = mailer.load(session)
    assert cfg.host == "smtp.old.test" and cfg.password == "pw" and session.get(AppSetting, "mail") is None


def test_admin_can_send_the_activation_link_again(client, admin_headers, outbox):
    _open_signup(client, admin_headers)
    assert client.post("/api/auth/register", json={"username": "Lost", "email": "lost@example.test", "password": PW}).status_code == 202
    first = _link_token(outbox[0][2])
    users = client.get("/api/users", headers=admin_headers).json()
    uid = next(u["id"] for u in users if u["username"] == "Lost")
    assert next(u for u in users if u["id"] == uid)["pending_activation"] is True
    assert client.post(f"/api/users/{uid}/resend-activation", headers=admin_headers).json() == {"sent_to": "lost@example.test"}
    assert len(outbox) == 2 and outbox[1][0] == "lost@example.test"
    second = _link_token(outbox[1][2])
    assert second != first
    assert client.post("/api/auth/activate", json={"token": first}).status_code == 400          # the old link no longer works
    assert client.post("/api/auth/activate", json={"token": second}).status_code == 200
    assert client.post(f"/api/users/{uid}/resend-activation", headers=admin_headers).status_code == 400   # already active


def test_resend_needs_admin_mail_and_an_address(client, admin_headers, session, outbox):
    from app.models import User
    make_user(session, "plain", Role.viewer, PW)
    ed = auth_headers(client, "plain", PW)
    assert client.post("/api/users/1/resend-activation", headers=ed).status_code == 403
    u = User(username="noaddr", is_active=False, role=Role.viewer, hashed_password="x")
    session.add(u)
    session.commit()
    session.refresh(u)
    assert client.post(f"/api/users/{u.id}/resend-activation", headers=admin_headers).status_code == 400
    u.email = "x@example.test"
    session.add(u)
    session.commit()
    assert "email channel" in client.post(f"/api/users/{u.id}/resend-activation", headers=admin_headers).json()["detail"]   # no mail set up yet
    assert client.post("/api/users/99999/resend-activation", headers=admin_headers).status_code == 404
