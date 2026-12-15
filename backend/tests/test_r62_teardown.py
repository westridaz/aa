"""R6.2 defect 3 and section 9: revocation, expiry and teardown.

Revoking an authorization and turning off the desired setting are different acts and are reported as
different things. Withdrawal starts at the directors; backend listeners and certificate dependencies
stay until every director that served the protocol confirmed the removal; a director that cannot be
reached cannot confirm, so the teardown is blocked on it and never silently complete. All of this is
derived from the database on every pass, so a manager restart changes nothing.
"""
from __future__ import annotations

from datetime import timedelta

import pytest
from sqlmodel import select

from app import encrypted as enc
from app.models import AuditEntry, EncryptedActivation, EncryptedZoneConfig, SyncStatus
from tests.test_r6_encrypted import prepared_zone
from tests.test_r61_activation_safety import backend_agent, kinds, serve

BASE = "/api/encrypted-dns"


def result(session, zone):
    return enc.evaluate(session.exec(select(EncryptedZoneConfig)).first(), enc.active_grants(session), enc.observe(session, zone))


# ---- the states are distinct
def test_authorization_states_are_none_active_revoked_expired(session, zone):
    prepared_zone(session, zone)
    row = session.exec(select(EncryptedActivation)).first()
    assert enc.authorization_state(None) == "none"
    assert enc.authorization_state(row) == "active"
    enc.revoke(session, "dot")
    session.refresh(row)
    assert enc.authorization_state(row) == "revoked"
    row.enabled, row.expires_at = True, enc._now() - timedelta(minutes=1)
    assert enc.authorization_state(row) == "expired"
    row.enabled = False
    assert enc.authorization_state(row) == "revoked", "a revoked grant stays revoked after its expiry date"


def test_disabling_the_desired_setting_does_not_revoke_the_authorization(session, zone):
    agent, lb = prepared_zone(session, zone)
    cfg = session.exec(select(EncryptedZoneConfig)).first()
    cfg.enabled = False
    session.add(cfg)
    session.commit()
    row = session.exec(select(EncryptedActivation)).first()
    assert enc.authorization_state(row) == "active", "desired off and authorization are independent"
    assert result(session, zone)["state"] == "off"


# ---- withdrawal progress
def test_desired_disable_with_a_serving_director_is_in_progress_then_complete(session, zone):
    agent, lb = prepared_zone(session, zone)
    serve(session, lb)
    cfg = session.exec(select(EncryptedZoneConfig)).first()
    cfg.enabled = False
    session.add(cfg)
    session.commit()
    w = result(session, zone)["withdrawal"]
    assert w["state"] == "in_progress" and w["waiting_on"] == [lb.name]
    serve(session, lb, ("dns-udp", "dns-tcp"))
    assert result(session, zone)["withdrawal"]["state"] == "complete"


def test_revocation_while_serving_is_in_progress_and_the_directors_stop_first(session, zone):
    agent, lb = prepared_zone(session, zone)
    serve(session, lb)
    enc.revoke(session, "dot")
    assert result(session, zone)["withdrawal"]["state"] == "in_progress"
    assert kinds(session, zone) is None


def test_revocation_during_provisioning_withdraws_nothing_and_removes_backend_roles(session, zone):
    agent, lb = prepared_zone(session, zone)       # authorized and configured, no director serves yet
    srv, _ = backend_agent(session)
    enc.revoke(session, "dot")
    assert kinds(session, zone) is None
    assert enc.backend_roles(session, zone, srv) == {}
    assert result(session, zone)["withdrawal"]["state"] == "complete"


def test_expiry_withdraws_like_revocation_and_never_keeps_serving_to_avoid_an_outage(session, zone):
    agent, lb = prepared_zone(session, zone)
    serve(session, lb)
    row = session.exec(select(EncryptedActivation)).first()
    row.expires_at = enc._now() - timedelta(seconds=1)
    session.add(row)
    session.commit()
    assert kinds(session, zone) is None, "an expired authorization must not keep the encrypted service in the spec"
    assert result(session, zone)["withdrawal"]["state"] == "in_progress"


def test_a_director_that_is_unavailable_blocks_the_teardown_and_never_completes_it(session, zone):
    agent, lb = prepared_zone(session, zone)
    serve(session, lb)
    agent.status = SyncStatus.offline
    session.add(agent)
    session.commit()
    enc.revoke(session, "dot")
    w = result(session, zone)["withdrawal"]
    assert w["state"] == "blocked" and w["unreachable"] == [lb.name] and "cannot be reached" in w["detail"]
    srv, _ = backend_agent(session)
    assert "adguard_tls" in enc.backend_roles(session, zone, srv), "backends wait for the confirmed removal"


def test_the_director_returning_lets_the_teardown_finish(session, zone):
    agent, lb = prepared_zone(session, zone)
    serve(session, lb)
    agent.status = SyncStatus.offline
    session.add(agent)
    session.commit()
    enc.revoke(session, "dot")
    assert result(session, zone)["withdrawal"]["state"] == "blocked"
    agent.status = SyncStatus.online
    session.add(agent)
    session.commit()
    assert result(session, zone)["withdrawal"]["state"] == "in_progress"       # reachable, still serving
    serve(session, lb, ("dns-udp", "dns-tcp"))                                    # confirms removal
    assert result(session, zone)["withdrawal"]["state"] == "complete"
    srv, _ = backend_agent(session)
    assert enc.backend_roles(session, zone, srv) == {}


def test_a_manager_restart_in_the_middle_of_a_teardown_changes_nothing(session, zone):
    agent, lb = prepared_zone(session, zone)
    serve(session, lb)
    enc.revoke(session, "dot")
    before = result(session, zone)["withdrawal"]
    session.expire_all()                      # nothing is held in memory: everything is read again
    assert result(session, zone)["withdrawal"] == before
    assert kinds(session, zone) is None


def test_an_agent_restart_in_the_middle_of_a_teardown_reports_no_service(session, zone):
    # The restarted agent reports no verified services until its runtime matches (R3); the manager
    # sees "not serving" and the teardown completes, rather than assuming the old state.
    agent, lb = prepared_zone(session, zone)
    serve(session, lb)
    enc.revoke(session, "dot")
    lb.keepalived_state = {"service_model": "explicit", "applied_services": [], "service_verification": {"state": "unverified", "reason": "restarting"}}
    session.add(lb)
    session.commit()
    assert result(session, zone)["withdrawal"]["state"] == "complete"


# ---- the API: permissions, audit, idempotence, honest response
def serve_and_auth(client, session, zone, admin_headers):
    agent, lb = prepared_zone(session, zone)
    serve(session, lb)
    return lb


@pytest.mark.parametrize("proto", ["dot", "doh", "doq"])
def test_an_administrator_can_revoke_each_protocol_and_it_is_audited(client, session, zone, admin_headers, proto):
    agent, lb = prepared_zone(session, zone, proto=proto)
    r = client.delete(f"{BASE}/authorization/{proto}", headers=admin_headers)
    assert r.status_code == 200
    j = r.json()
    assert j["authorized"] is False and j["state"] == "revoked" and j["was"] == "active"
    assert client.get(BASE, headers=admin_headers).json()["authorization"][["dot", "doh", "doq"].index(proto)]["state"] == "revoked"
    entry = [e for e in session.exec(select(AuditEntry)).all() if e.action == "encrypted.revoke"]
    assert entry and entry[-1].target == proto and entry[-1].detail == "was active"


def test_revoking_never_claims_the_teardown_is_complete_while_a_director_serves(client, session, zone, admin_headers):
    agent, lb = prepared_zone(session, zone)
    serve(session, lb)
    j = client.delete(f"{BASE}/authorization/dot", headers=admin_headers).json()
    assert j["teardown"] and all(t["state"] == "in_progress" for t in j["teardown"])


def test_revoke_and_disable_are_idempotent(client, session, zone, admin_headers):
    agent, lb = prepared_zone(session, zone)
    for _ in range(3):
        assert client.delete(f"{BASE}/authorization/dot", headers=admin_headers).status_code == 200
    assert enc.active_grants(session) == {}
    body = {"enabled": False, "service_hostname": "dns.example.net", "port": 0, "cert_warn_days": 14, "cert_critical_days": 5}
    for _ in range(2):
        assert client.put(f"{BASE}/zones/{zone.id}/dot", json=body, headers=admin_headers).status_code == 200


def test_only_administrators_revoke(client, zone, editor_headers, viewer_headers, session):
    prepared_zone(session, zone)
    assert client.delete(f"{BASE}/authorization/dot", headers=editor_headers).status_code == 403
    assert client.delete(f"{BASE}/authorization/dot", headers=viewer_headers).status_code == 403
    assert enc.active_grants(session).get("dot") is not None, "a refused revocation changes nothing"
    assert not [e for e in session.exec(select(AuditEntry)).all() if e.action == "encrypted.revoke"]


def test_an_unknown_protocol_is_refused(client, zone, admin_headers):
    r = client.delete(f"{BASE}/authorization/dotx", headers=admin_headers)
    assert r.status_code == 404 and "Unknown protocol" in r.json()["detail"]
