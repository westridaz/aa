"""Guest access: off by default, read-only, and closed everywhere but a short allowlist."""
from __future__ import annotations

import pytest

from app.routers.auth import guest_limiter


@pytest.fixture(autouse=True)
def _reset():
    guest_limiter.reset()


def _enable(client, admin_headers, on=True):
    r = client.put("/api/auth/guest-settings", json={"enabled": on}, headers=admin_headers)
    assert r.status_code == 200
    return r


def _guest(client):
    r = client.post("/api/auth/guest")
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_guest_is_off_by_default(client):
    assert client.get("/api/auth/config").json()["guest_enabled"] is False
    assert client.post("/api/auth/guest").status_code == 403


def test_only_an_admin_can_switch_it(client, admin_headers, editor_headers, viewer_headers):
    for h in (editor_headers, viewer_headers):
        assert client.put("/api/auth/guest-settings", json={"enabled": True}, headers=h).status_code == 403
    assert client.put("/api/auth/guest-settings", json={"enabled": True}).status_code == 401
    _enable(client, admin_headers)
    assert client.get("/api/auth/config").json()["guest_enabled"] is True


def test_guest_reads_the_allowed_pages(client, admin_headers):
    _enable(client, admin_headers)
    h = _guest(client)
    me = client.get("/api/auth/me", headers=h).json()
    assert me["role"] == "guest"
    for path in ("/api/lists", "/api/lists/sources", "/api/lists/insights", "/api/lists/guide", "/api/guest/overview"):
        assert client.get(path, headers=h).status_code == 200, path


@pytest.mark.parametrize("path", [
    "/api/zones", "/api/servers", "/api/records", "/api/users", "/api/stats", "/api/agents",
    "/api/load-balancers", "/api/metrics/overview", "/api/metrics/attention", "/api/sync/status",
    "/api/upstreams", "/api/filters", "/api/lists/local", "/api/auth/guest-settings",
])
def test_guest_is_refused_elsewhere(client, admin_headers, path):
    _enable(client, admin_headers)
    assert client.get(path, headers=_guest(client)).status_code == 403, path


@pytest.mark.parametrize("method,path,body", [
    ("post", "/api/lists", {"name": "x", "kind": "blocklist"}),
    ("post", "/api/lists/sources", {"url": "https://example.com/a.txt"}),
    ("put", "/api/lists/guide", {"enabled": True, "columns": [], "rows": []}),
    ("post", "/api/zones", {"name": "Z", "slug": "z"}),
    ("post", "/api/sync/run", None),
])
def test_guest_cannot_write(client, admin_headers, method, path, body):
    _enable(client, admin_headers)
    assert getattr(client, method)(path, json=body, headers=_guest(client)).status_code in (403, 405)


def test_turning_it_off_ends_existing_guest_sessions(client, admin_headers):
    _enable(client, admin_headers)
    h = _guest(client)
    _enable(client, admin_headers, on=False)
    assert client.get("/api/lists", headers=h).status_code == 403
    assert client.post("/api/auth/guest").status_code == 403


def test_a_forged_guest_token_is_rejected(client, admin_headers):
    from app.security import create_access_token
    _enable(client, admin_headers)
    # role claim missing: not a guest token, and "guest" is not a user id
    bad = create_access_token("guest", {"username": "guest"})
    assert client.get("/api/lists", headers={"Authorization": f"Bearer {bad}"}).status_code in (401, 403)
    assert client.get("/api/zones", headers={"Authorization": f"Bearer {bad}"}).status_code in (401, 403)


def test_guest_lists_hide_where_they_apply_and_error_text(client, admin_headers, session):
    from app.models import ListSource, SourceKind
    session.add(ListSource(key="s1", name="S1", kind=SourceKind.custom, url="https://example.com/a.txt",
                           format="domains", role="blocklist", last_error="connect to 10.0.0.5 failed"))
    session.commit()
    _enable(client, admin_headers)
    body = client.get("/api/lists/sources", headers=_guest(client)).json()
    assert body and "10.0.0" not in str(body)


def test_admin_can_hide_parts_from_guests(client, admin_headers):
    _enable(client, admin_headers)
    r = client.put("/api/auth/guest-settings", json={"show": {"sources": False, "insights": False}}, headers=admin_headers)
    assert r.json()["show"] == {"backends": True, "lists": True, "sources": False, "insights": False}
    assert r.json()["enabled"] is True              # untouched by a partial update
    h = _guest(client)
    assert client.get("/api/lists/sources", headers=h).status_code == 403
    assert client.get("/api/lists/insights", headers=h).status_code == 403
    assert client.get("/api/lists", headers=h).status_code == 200
    ov = client.get("/api/guest/overview", headers=h).json()
    assert ov["sources"] is None and ov["backends"] is not None
    assert client.get("/api/auth/guest-access", headers=h).json()["sources"] is False
    # signed-in users are unaffected
    assert client.get("/api/lists/sources", headers=admin_headers).status_code == 200
