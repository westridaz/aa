"""Optional two-step sign-in with an authenticator app."""
from __future__ import annotations

import time

from app import totp
from app.models import Role
from tests.conftest import auth_headers, make_user

PW = "pw-for-tests-123"


def _code(secret, offset=0):
    return totp._code(secret, int(time.time() // totp.STEP_SECONDS) + offset)


def test_rfc6238_vector():
    # RFC 6238 appendix B, SHA-1, secret "12345678901234567890", T=59 -> 94287082 (8 digits); last 6 are 287082
    import base64
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp._code(secret, 59 // 30) == "287082"


def _turn_on(client, h):
    s = client.post("/api/auth/totp/setup", json={"password": PW}, headers=h).json()
    assert s["secret"] and s["qr"].lstrip().startswith("<svg") and s["uri"].startswith("otpauth://totp/")
    r = client.post("/api/auth/totp/enable", json={"code": _code(s["secret"])}, headers=h)
    assert r.status_code == 200
    return s["secret"], r.json()["recovery_codes"]


def test_setup_needs_password_and_a_correct_code(client, session):
    make_user(session, "pat", Role.viewer, PW)
    h = auth_headers(client, "pat", PW)
    assert client.post("/api/auth/totp/setup", json={"password": "nope"}, headers=h).status_code == 400
    s = client.post("/api/auth/totp/setup", json={"password": PW}, headers=h).json()
    assert client.post("/api/auth/totp/enable", json={"code": "000000"}, headers=h).status_code == 400
    assert client.get("/api/auth/me", headers=h).json()["totp_enabled"] is False
    assert client.post("/api/auth/totp/enable", json={"code": _code(s["secret"])}, headers=h).status_code == 200
    assert client.get("/api/auth/me", headers=h).json()["totp_enabled"] is True


def test_sign_in_then_asks_for_the_code(client, session):
    make_user(session, "pat", Role.viewer, PW)
    secret, _ = _turn_on(client, auth_headers(client, "pat", PW))
    r = client.post("/api/auth/token", data={"username": "pat", "password": PW})
    assert r.status_code == 401 and r.headers.get("x-otp-required") == "true"
    assert client.post("/api/auth/token", data={"username": "pat", "password": "wrong"}).headers.get("x-otp-required") is None
    assert client.post("/api/auth/token", data={"username": "pat", "password": PW, "otp": "123456"}).status_code == 401
    # the code used to turn it on is spent; the next step's code works once
    ok = client.post("/api/auth/token", data={"username": "pat", "password": PW, "otp": _code(secret, 1)})
    assert ok.status_code == 200
    replay = client.post("/api/auth/token", data={"username": "pat", "password": PW, "otp": _code(secret, 1)})
    assert replay.status_code == 401


def test_recovery_code_works_once(client, session):
    make_user(session, "pat", Role.viewer, PW)
    _, codes = _turn_on(client, auth_headers(client, "pat", PW))
    assert len(codes) == 10
    form = {"username": "pat", "password": PW, "otp": codes[0]}
    assert client.post("/api/auth/token", data=form).status_code == 200
    assert client.post("/api/auth/token", data=form).status_code == 401


def test_wrong_codes_are_rate_limited(client, session):
    make_user(session, "pat", Role.viewer, PW)
    _turn_on(client, auth_headers(client, "pat", PW))
    last = None
    for _ in range(30):
        last = client.post("/api/auth/token", data={"username": "pat", "password": PW, "otp": "111111"})
        if last.status_code == 429:
            break
    assert last.status_code == 429


def test_turning_it_off_needs_password_and_code(client, session):
    make_user(session, "pat", Role.viewer, PW)
    h = auth_headers(client, "pat", PW)
    secret, _ = _turn_on(client, h)
    assert client.post("/api/auth/totp/disable", json={"password": PW, "code": "000000"}, headers=h).status_code == 400
    assert client.post("/api/auth/totp/disable", json={"password": "bad", "code": _code(secret, 1)}, headers=h).status_code == 400
    assert client.post("/api/auth/totp/disable", json={"password": PW, "code": _code(secret, 1)}, headers=h).status_code == 204
    assert client.post("/api/auth/token", data={"username": "pat", "password": PW}).status_code == 200


def test_admin_can_reset_someones_two_step(client, session, admin_headers):
    pat = make_user(session, "pat", Role.viewer, PW)
    _turn_on(client, auth_headers(client, "pat", PW))
    assert client.post(f"/api/users/{pat.id}/totp-reset", headers=admin_headers).status_code == 204
    assert client.post("/api/auth/token", data={"username": "pat", "password": PW}).status_code == 200
    h = auth_headers(client, "pat", PW)
    assert client.post(f"/api/users/{pat.id}/totp-reset", headers=h).status_code == 403


def test_the_secret_is_stored_encrypted(client, session):
    from app.models import User
    from sqlmodel import select
    make_user(session, "pat", Role.viewer, PW)
    secret, _ = _turn_on(client, auth_headers(client, "pat", PW))
    session.expire_all()
    row = session.exec(select(User).where(User.username == "pat")).one()
    assert row.totp_secret and secret not in row.totp_secret



def test_new_recovery_codes_replace_the_old_ones(client, session):
    make_user(session, "pat", Role.viewer, PW)
    h = auth_headers(client, "pat", PW)
    secret, old = _turn_on(client, h)
    assert client.get("/api/auth/me", headers=h).json()["recovery_codes_left"] == 10
    assert client.post("/api/auth/totp/recovery", json={"password": PW, "code": "000000"}, headers=h).status_code == 400
    r = client.post("/api/auth/totp/recovery", json={"password": PW, "code": _code(secret, 1)}, headers=h)
    assert r.status_code == 200 and len(r.json()["recovery_codes"]) == 10
    new = r.json()["recovery_codes"]
    assert client.post("/api/auth/token", data={"username": "pat", "password": PW, "otp": old[0]}).status_code == 401
    assert client.post("/api/auth/token", data={"username": "pat", "password": PW, "otp": new[0]}).status_code == 200
    assert client.get("/api/auth/me", headers=h).json()["recovery_codes_left"] == 9
