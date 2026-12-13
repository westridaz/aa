"""Per-role permissions and the "two-step for everyone" switch."""
from __future__ import annotations

import pytest

from app import permissions
from app.models import Role
from tests.conftest import auth_headers, make_user

PW = "pw-for-tests-123"


@pytest.fixture
def people(client, session):
    make_user(session, "eddie", Role.editor, PW)
    make_user(session, "vera", Role.viewer, PW)
    return auth_headers(client, "eddie", PW), auth_headers(client, "vera", PW)


def test_defaults_match_the_old_roles(client, admin_headers, people):
    ed, vi = people
    m = client.get("/api/permissions", headers=admin_headers).json()
    assert set(m["matrix"]["editor"]) == set(permissions.CAP_KEYS)
    assert m["matrix"]["viewer"] == ["querylog"]
    assert client.post("/api/zones", json={"name": "Z", "slug": "z"}, headers=ed).status_code == 201
    assert client.post("/api/zones", json={"name": "Y", "slug": "y"}, headers=vi).status_code == 403
    assert client.get("/api/auth/me", headers=vi).json()["permissions"] == ["querylog"]
    assert "zones" in client.get("/api/auth/me", headers=ed).json()["permissions"]


def test_admin_can_take_a_permission_from_editors_and_give_one_to_viewers(client, admin_headers, people):
    ed, vi = people
    both = {"editor": [k for k in permissions.CAP_KEYS if k != "zones"], "viewer": ["querylog", "zones"]}
    assert client.put("/api/permissions", json=both, headers=admin_headers).status_code == 200
    assert client.post("/api/zones", json={"name": "Z", "slug": "z"}, headers=ed).status_code == 403
    assert client.post("/api/zones", json={"name": "Y", "slug": "y"}, headers=vi).status_code == 201
    assert client.post("/api/records", json={"name": "a.example", "value": "1.2.3.4", "type": "A"}, headers=vi).status_code == 403   # not granted
    # reset
    client.delete("/api/permissions", headers=admin_headers)
    assert client.post("/api/zones", json={"name": "W", "slug": "w"}, headers=vi).status_code == 403


def test_unknown_keys_are_ignored_and_only_admins_change_it(client, admin_headers, people):
    ed, vi = people
    r = client.put("/api/permissions", json={"editor": ["zones", "nonsense"], "viewer": []}, headers=admin_headers)
    assert r.json()["matrix"] == {"editor": ["zones"], "viewer": []}
    assert client.put("/api/permissions", json={"editor": permissions.CAP_KEYS, "viewer": permissions.CAP_KEYS}, headers=ed).status_code == 403
    assert client.get("/api/permissions", headers=vi).status_code == 403


def test_the_query_log_can_be_closed_to_viewers(client, admin_headers, people):
    ed, vi = people
    assert client.get("/api/querylog", headers=vi).status_code != 403
    client.put("/api/permissions", json={"editor": permissions.CAP_KEYS, "viewer": []}, headers=admin_headers)
    assert client.get("/api/querylog", headers=vi).status_code == 403
    assert client.get("/api/querylog", headers=ed).status_code != 403


# ---- two-step for everyone ----
def test_requiring_two_step_blocks_everything_but_setup(client, admin_headers, session, people):
    ed, vi = people
    r = client.put("/api/security-settings", json={"require_two_step": True}, headers=admin_headers)
    assert r.status_code == 200 and "vera" in r.json()["without_two_step"]
    me = client.get("/api/auth/me", headers=vi)
    assert me.status_code == 200 and me.json()["two_step_required"] is True
    blocked = client.get("/api/zones", headers=vi)
    assert blocked.status_code == 403 and blocked.json()["detail"] == "two_step_required"
    assert client.get("/api/zones", headers=admin_headers).status_code == 403              # admins too
    # setting it up is allowed, and lifts the block
    setup = client.post("/api/auth/totp/setup", json={"password": PW}, headers=vi)
    assert setup.status_code == 200
    from tests.test_totp import _code
    assert client.post("/api/auth/totp/enable", json={"code": _code(setup.json()["secret"])}, headers=vi).status_code == 200
    assert client.get("/api/zones", headers=vi).status_code == 200
    assert client.get("/api/auth/me", headers=vi).json()["two_step_required"] is False


def test_sso_users_are_exempt_and_switching_off_frees_everyone(client, admin_headers, session):
    sso = make_user(session, "sso-sam", Role.viewer, PW)
    sso.oidc_sub = "abc"
    session.add(sso)
    session.commit()
    h = auth_headers(client, "sso-sam", PW)
    client.put("/api/security-settings", json={"require_two_step": True}, headers=admin_headers)
    assert client.get("/api/zones", headers=h).status_code == 200
    assert "sso-sam" not in client.get("/api/security-settings", headers=admin_headers).json()["without_two_step"]
    client.put("/api/security-settings", json={"require_two_step": False}, headers=admin_headers)
    assert client.get("/api/zones", headers=admin_headers).status_code == 200


def test_only_admins_see_the_security_setting(client, people):
    ed, vi = people
    assert client.get("/api/security-settings", headers=ed).status_code == 403
    assert client.put("/api/security-settings", json={"require_two_step": True}, headers=vi).status_code == 403
