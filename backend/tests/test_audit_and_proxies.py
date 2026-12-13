from __future__ import annotations

from types import SimpleNamespace

import pytest

from app import audit, backup, backup_offsite
from app.clientip import _nets, client_ip
from app.config import settings
from app.models import AuditEntry


def _req(peer, headers=None):
    return SimpleNamespace(client=SimpleNamespace(host=peer), headers={k.lower(): v for k, v in (headers or {}).items()})


@pytest.fixture
def proxies(monkeypatch):
    def set_(value):
        _nets.cache_clear()
        monkeypatch.setattr(settings, "trusted_proxies", value)
    yield set_
    _nets.cache_clear()


def test_without_trusted_proxies_the_peer_is_the_client(proxies):
    proxies("")
    assert client_ip(_req("10.0.10.5", {"X-Forwarded-For": "1.2.3.4", "CF-Connecting-IP": "9.9.9.9"})) == "10.0.10.5"


def test_trusted_proxy_hands_over_the_real_address(proxies):
    proxies("10.0.10.0/24")
    assert client_ip(_req("10.0.10.5", {"CF-Connecting-IP": "203.0.113.7"})) == "203.0.113.7"
    assert client_ip(_req("10.0.10.5", {"X-Forwarded-For": "198.51.100.2, 10.0.10.9"})) == "198.51.100.2"
    assert client_ip(_req("10.0.10.5", {"X-Forwarded-For": "not-an-ip"})) == "10.0.10.5"


def test_headers_from_an_untrusted_peer_are_ignored(proxies):
    proxies("10.0.10.0/24")
    assert client_ip(_req("192.0.2.50", {"X-Forwarded-For": "1.2.3.4", "CF-Connecting-IP": "1.2.3.4"})) == "192.0.2.50"


def test_admin_actions_are_recorded_and_listed(client, admin_headers, session):
    r = client.post("/api/users", json={"username": "audited", "password": "Str0ng-Passw0rd-xyz", "role": "viewer"}, headers=admin_headers)
    uid = r.json()["id"]
    client.patch(f"/api/users/{uid}", json={"role": "editor"}, headers=admin_headers)
    client.delete(f"/api/users/{uid}", headers=admin_headers)
    got = client.get("/api/audit", headers=admin_headers).json()
    kinds = [i["action"] for i in got["items"]]
    assert kinds[:3] == ["user.delete", "user.update", "user.create"]       # newest first
    assert got["items"][2]["target"] == "audited" and got["items"][2]["actor"]
    assert got["total"] >= 3 and "user.create" in got["actions"]
    only = client.get("/api/audit?action=user.update", headers=admin_headers).json()
    assert [i["action"] for i in only["items"]] == ["user.update"]
    assert client.get("/api/audit?q=audited", headers=admin_headers).json()["total"] == 3


def test_audit_is_for_admins_only(client, editor_headers):
    assert client.get("/api/audit", headers=editor_headers).status_code == 403


def test_prune_drops_old_and_excess(session, monkeypatch):
    from datetime import timedelta

    from app.models import utcnow
    session.add(AuditEntry(actor="a", action="x", at=utcnow() - timedelta(days=400)))
    session.add(AuditEntry(actor="a", action="y"))
    session.commit()
    assert audit.prune(session) == 1
    monkeypatch.setattr(audit, "KEEP_MAX", 1)
    session.add(AuditEntry(actor="a", action="z"))
    session.commit()
    audit.prune(session)
    left = session.exec(__import__("sqlmodel").select(AuditEntry)).all()
    assert [e.action for e in left] == ["z"]


def test_session_length_is_set_and_used(client, admin_headers):
    from app.security import decode_access_token
    r = client.put("/api/security-settings", json={"session_hours": 4}, headers=admin_headers)
    assert r.json()["session_hours"] == 4 and 168 in r.json()["session_choices"]
    assert client.put("/api/security-settings", json={"session_hours": 5}, headers=admin_headers).status_code == 422
    tok = client.post("/api/auth/sessions/revoke", headers=admin_headers).json()["access_token"]
    claims = decode_access_token(tok)
    assert 3.9 * 3600 < claims["exp"] - claims["iat"] <= 4 * 3600 + 5
    fresh = {"Authorization": f"Bearer {tok}"}                  # revoking signed the old header out
    assert any(i["action"] == "security.session_length" for i in client.get("/api/audit", headers=fresh).json()["items"])


def test_folder_destination_cannot_be_the_local_backup_folder(tmp_path, monkeypatch):
    monkeypatch.setattr(backup, "backup_dir", lambda: tmp_path / "backups")
    (tmp_path / "backups").mkdir()
    for bad in ("/", str(tmp_path / "backups"), str(tmp_path / "backups" / "sub"), str(tmp_path)):
        with pytest.raises(backup_offsite.OffsiteError):
            backup_offsite._refuse_own_folders(bad)
    other = tmp_path.parent / (tmp_path.name + "-nas")
    other.mkdir()
    backup_offsite._refuse_own_folders(str(other))
