"""R6.3 L1: the minimum encrypted-DNS release lock.

Issuance is refused by every path; existing, restored, persisted or unconfirmed grants and any effective encrypted
state make the release ineligible; nothing is revoked silently; ordinary DNS, management TLS and the plain
loopback upstream are untouched. The suite default is lock ON (tests/conftest.py).
"""
from __future__ import annotations

from datetime import timedelta

import pytest
from sqlmodel import Session, select

from app import backup, encrypted, encrypted_lock, hosts
from app.config import get_settings
from app.database import engine
from app.models import (Agent, AuditEntry, EncryptedActivation, EncryptedZoneConfig, Server, SyncStatus,
                        UnboundConfig)
from tests.test_legacy_spec_golden import ipvs_lb, zone_with


def codes(report):
    return sorted({b["code"] for b in report["blockers"]})


@pytest.fixture
def unlocked(monkeypatch):
    """Lets a test create state the way an older or TEST deployment would have, then lock again."""
    monkeypatch.setattr(get_settings(), "encrypted_dns_release_lock", False)

    def lock():
        monkeypatch.setattr(get_settings(), "encrypted_dns_release_lock", True)
    return lock


@pytest.fixture(autouse=True)
def _backups(tmp_path, monkeypatch):
    monkeypatch.setattr(backup.settings, "backup_dir", str(tmp_path / "backups"))


# ------------------------------------------------------------------ issuance
@pytest.mark.parametrize("protocol", ["dot", "doh", "doq"])
@pytest.mark.parametrize("scope,days", [("test", 7), ("release", 30)])
def test_no_authorization_can_be_issued_through_the_api(client, admin_headers, session, protocol, scope, days):
    r = client.post(f"/api/encrypted-dns/authorization/{protocol}", json={"scope": scope, "days": days}, headers=admin_headers)
    assert r.status_code == 403 and "locked" in r.json()["detail"].lower()
    assert session.exec(select(EncryptedActivation)).all() == []
    assert encrypted.active_grants(session) == {}
    assert any(a.action == "encrypted.authorize_refused" for a in session.exec(select(AuditEntry)).all())


def test_the_function_that_creates_authorizations_refuses_too(session):
    with pytest.raises(encrypted_lock.Locked):
        encrypted.authorize(session, "dot", scope="test", days=1, by="op")
    assert session.exec(select(EncryptedActivation)).all() == []


def test_the_lock_is_not_reachable_through_the_api(client, admin_headers):
    # the only routes are the three below; none accepts a lock setting
    r = client.get("/api/encrypted-dns", headers=admin_headers)
    assert r.json()["release_lock"]["locked"] is True
    for path in ("/api/encrypted-dns/lock", "/api/encrypted-dns/release-lock", "/api/settings/encrypted_dns_release_lock"):
        assert client.put(path, json={"locked": False}, headers=admin_headers).status_code in (404, 405)


def test_an_administrator_cannot_issue_but_an_unauthenticated_caller_cannot_read(client, admin_headers):
    assert client.get("/api/encrypted-dns/release-eligibility").status_code in (401, 403)
    assert client.get("/api/encrypted-dns/release-eligibility", headers=admin_headers).status_code == 200


def test_with_the_lock_off_the_deferred_feature_still_works(session, unlocked):
    assert encrypted.authorize(session, "dot", scope="test", days=1, by="op").enabled is True


# ------------------------------------------------------------------ a clean deployment
def test_a_clean_locked_deployment_is_eligible(session):
    rep = encrypted_lock.release_eligibility(session)
    assert rep["locked"] is True and rep["eligible"] is True and rep["blockers"] == []


def test_a_deployment_with_the_lock_off_is_not_eligible(session, unlocked):
    rep = encrypted_lock.release_eligibility(session)
    assert rep["eligible"] is False and codes(rep) == ["lock_off"]


# ------------------------------------------------------------------ existing grants: reported, never revoked
def test_an_existing_live_grant_blocks_eligibility_and_is_not_revoked(session, unlocked):
    encrypted.authorize(session, "dot", scope="test", days=7, by="op")
    unlocked_state_grants = encrypted.agent_grants(session)
    unlocked()
    rep = encrypted_lock.release_eligibility(session)
    assert rep["eligible"] is False and codes(rep) == ["grant_live"]
    # no silent revocation: the grants the manager pushes to agents are exactly what they were
    assert encrypted.agent_grants(session) == unlocked_state_grants and "dot" in encrypted.active_grants(session)
    assert encrypted.activation_spec(session)["grants"] == unlocked_state_grants


def test_revoking_explicitly_is_still_possible_and_clears_the_blocker(client, admin_headers, session, unlocked):
    encrypted.authorize(session, "doh", scope="release", days=30, by="op")
    unlocked()
    assert client.delete("/api/encrypted-dns/authorization/doh", headers=admin_headers).status_code == 200
    rep = encrypted_lock.release_eligibility(session)
    assert rep["eligible"] is True and [i["code"] for i in rep["inert"]] == ["grant_revoked"]


def test_an_expired_grant_is_inert_and_an_unreadable_one_is_unconfirmed(session):
    now = encrypted._now()
    session.add(EncryptedActivation(protocol="dot", enabled=True, scope="test", grant_id="t-1", expires_at=now - timedelta(days=1)))
    session.commit()
    rep = encrypted_lock.release_eligibility(session)
    assert rep["eligible"] is True and [i["code"] for i in rep["inert"]] == ["grant_expired"]
    session.add(EncryptedActivation(protocol="doh", enabled=True, scope="test", grant_id="t-2", expires_at=None))
    session.add(EncryptedActivation(protocol="smtp", enabled=True, scope="test", grant_id="t-3", expires_at=now + timedelta(days=1)))
    session.commit()
    rep = encrypted_lock.release_eligibility(session)
    assert rep["eligible"] is False and codes(rep) == ["grant_unconfirmed"] and len(rep["blockers"]) == 2


# ------------------------------------------------------------------ restored database state
def test_a_restored_backup_brings_the_grant_back_and_it_is_seen(session, unlocked):
    encrypted.authorize(session, "dot", scope="release", days=30, by="op")
    made = backup.create_backup("manual")
    encrypted.revoke(session, "dot")
    with Session(engine) as s:
        for row in s.exec(select(EncryptedActivation)).all():
            s.delete(row)
        s.commit()
    unlocked()
    assert encrypted_lock.release_eligibility(session)["eligible"] is True
    backup.restore_from(backup.path_of(made["name"]))
    with Session(engine) as s:
        rep = encrypted_lock.release_eligibility(s)
    assert rep["eligible"] is False and codes(rep) == ["grant_live"]


def test_restored_encrypted_configuration_is_seen(session, zone):
    session.add(EncryptedZoneConfig(zone_id=zone.id, protocol="doh", enabled=True, service_hostname="dns.example.net"))
    session.commit()
    rep = encrypted_lock.release_eligibility(session)
    assert codes(rep) == ["config_enabled"] and rep["blockers"][0]["subject"].endswith("/doh")


# ------------------------------------------------------------------ what hosts hold and run
def host(session, name="a1", *, status=SyncStatus.online, info=None, enc=None, seen="now"):
    seen = encrypted._now() if seen == "now" else seen
    ag = Agent(name=name, url=f"https://{name}.invalid:8443", address="192.0.2.9", cert_pem="x", status=status, info=info, encrypted_state=enc,
               last_seen=seen)
    session.add(ag)
    session.commit()
    return ag


def test_a_grant_persisted_on_a_host_the_manager_does_not_know_blocks(session):
    host(session, info={"activation": [{"kind": "dot", "scope": "test"}], "desired_hashes": {}})
    rep = encrypted_lock.release_eligibility(session)
    assert codes(rep) == ["agent_grant_held"] and "dot" in rep["blockers"][0]["detail"]
    assert encrypted.active_grants(session) == {}   # and the check did not touch anything


def test_a_host_that_reports_no_grants_is_confirmed_clean(session):
    host(session, info={"activation": [], "desired_hashes": {}})
    assert encrypted_lock.release_eligibility(session)["eligible"] is True


@pytest.mark.parametrize("make", [
    lambda s: host(s, status=SyncStatus.offline, info={"activation": []}),                 # cannot be asked now
    lambda s: host(s, status=SyncStatus.online, info=None),                                 # never reported
    lambda s: host(s, status=SyncStatus.online, info={"desired_hashes": {}}),               # an agent that does not report its grants
    lambda s: host(s, status=SyncStatus.online, info={"activation": None, "desired_hashes": {}}),  # R6.3: JSON null = the agent cannot confirm its store (never read as "no grants")
])
def test_an_unconfirmed_host_blocks(session, make):
    make(session)
    rep = encrypted_lock.release_eligibility(session)
    assert rep["eligible"] is False and "agent_unconfirmed" in codes(rep)


def test_effective_encrypted_state_blocks_even_without_a_grant(session, zone):
    zone_with(session, zone, vip="192.0.2.53/24", vip6="2001:db8:0:1::53/64")
    ag, lb = ipvs_lb(session, zone, address6="2001:db8:0:1::11")
    ag.status, ag.info, ag.last_seen = SyncStatus.online, {"activation": [], "desired_hashes": {}}, encrypted._now()
    ag.encrypted_state = {"certificates": {"certificate": {"fingerprint": "ab:cd", "names": ["dns.example.net"]}}, "dohgateway": {"ready": True}}
    lb.keepalived_state = {"applied_services": ["dns-udp", "dns-tcp", "doq"]}
    srv = session.exec(select(Server)).first()
    srv.agent_state = {"tls_listeners": True}
    session.add_all([ag, lb, srv])
    session.commit()
    assert {"agent_certificate", "agent_doh_gateway", "director_serving", "backend_listeners"} <= set(codes(encrypted_lock.release_eligibility(session)))


def test_the_dot_wish_and_a_dot_upstream_block_but_the_plain_loopback_upstream_does_not(session, server_row):
    cfg = UnboundConfig(server_id=server_row.id, managed=True, upstream={"mode": "on", "transport": "plain"})
    session.add(cfg)
    session.commit()
    assert encrypted_lock.release_eligibility(session)["eligible"] is True      # C5 over plain loopback is in scope (D2)
    cfg.upstream = {"mode": "on", "transport": "dot"}
    cfg.dot = {"enabled": True, "tls_name": "dns.example.net"}
    session.add(cfg)
    session.commit()
    assert set(codes(encrypted_lock.release_eligibility(session))) == {"dot_upstream", "dot_wish_enabled", "dot_unconfirmed"}  # no host answer yet: unknown too


# ------------------------------------------------------------------ unaffected
def test_the_push_of_grants_to_agents_is_untouched_by_the_lock(session, unlocked):
    """No grant: nothing is pushed. A grant that exists is still pushed (a revoke is the only way it goes)."""
    assert encrypted.activation_spec(session) == {"grants": []}
    encrypted.authorize(session, "dot", scope="test", days=7, by="op")
    unlocked()
    assert [g["kind"] for g in encrypted.activation_spec(session)["grants"]] == ["dot"]


def test_the_plan_for_a_plain_host_is_the_same_locked_and_unlocked(session, zone, monkeypatch):
    zone_with(session, zone, vip="192.0.2.53/24")
    ag, lb = ipvs_lb(session, zone)
    ag.info = {"activation": [], "desired_hashes": {}}
    session.add(ag)
    session.commit()
    settings = get_settings()
    monkeypatch.setattr(settings, "encrypted_dns_release_lock", True)
    locked_plan = hosts._agent_plan(session, ag.id)
    monkeypatch.setattr(settings, "encrypted_dns_release_lock", False)
    unlocked_plan = hosts._agent_plan(session, ag.id)
    assert locked_plan == unlocked_plan


# ------------------------------------------------------------------ L1 correction: missing, erroneous or stale observations block
CLEAN = {"activation": [], "desired_hashes": {}}


def test_an_online_host_that_has_not_been_seen_recently_is_unconfirmed(session):
    host(session, info=CLEAN, seen=encrypted._now() - timedelta(minutes=30))
    rep = encrypted_lock.release_eligibility(session)
    assert rep["eligible"] is False and codes(rep) == ["agent_stale"]
    host(session, name="a2", info=CLEAN, seen=None)
    assert [b["subject"] for b in encrypted_lock.release_eligibility(session)["blockers"] if b["code"] == "agent_stale"] == ["a1", "a2"]


def test_a_recent_observation_is_confirmed(session):
    host(session, info=CLEAN, seen=encrypted._now() - timedelta(minutes=2))
    assert encrypted_lock.release_eligibility(session)["eligible"] is True


@pytest.mark.parametrize("enc,code", [
    ({"certificates": {"state": "error", "message": "connection refused"}}, "agent_role_error"),
    ({"activation": {"state": "error", "message": "x"}}, "agent_role_error"),
    ({"dohgateway": "garbage"}, "agent_role_unreadable"),
    ({"certificates": {"state": "off", "checked_at": "2020-01-01T00:00:00Z"}}, "agent_role_stale"),
])
def test_an_erroneous_stale_or_unreadable_role_observation_blocks(session, enc, code):
    host(session, info=CLEAN, enc=enc)
    rep = encrypted_lock.release_eligibility(session)
    assert rep["eligible"] is False and code in codes(rep)


def test_a_role_the_host_holds_but_nobody_observed_blocks(session):
    host(session, info={"activation": [], "desired_hashes": {"certificates": "abc"}}, enc=None)
    rep = encrypted_lock.release_eligibility(session)
    assert rep["eligible"] is False and codes(rep) == ["agent_role_unobserved"]
    host(session, name="a2", info={"activation": [], "desired_hashes": {"doh_gateway": "x"}}, enc={"dohgateway": {"state": "off"}})
    assert [b["subject"] for b in encrypted_lock.release_eligibility(session)["blockers"]] == ["a1/certificates"]


def dot_cfg(session, server_row, **doc):
    cfg = UnboundConfig(server_id=server_row.id, managed=True, upstream={"mode": "on", "transport": "plain"}, dot=doc)
    session.add(cfg)
    session.commit()
    return cfg


def fresh():
    return encrypted._now().isoformat() + "Z"


def test_a_dot_listener_that_the_host_reports_off_is_clear(session, server_row):
    dot_cfg(session, server_row, enabled=False, status={"state": "off", "listening": False, "enabled": False, "live": False}, status_at=fresh())
    assert encrypted_lock.release_eligibility(session)["eligible"] is True


@pytest.mark.parametrize("status,code", [
    ({"state": "ready", "listening": True, "enabled": True, "live": True}, "dot_listening"),
    ({"state": "off", "listening": True}, "dot_listening"),            # contradiction: the listener wins
    ({"state": "withdrawn", "enabled": True, "listening": False}, "dot_listening"),
    ({"state": "error", "message": "boom"}, "dot_error"),
    ({"state": ""}, "dot_listening"),                                  # no state is not "off"
])
def test_the_actual_local_dot_listener_state_blocks(session, server_row, status, code):
    dot_cfg(session, server_row, enabled=False, status=status, status_at=fresh())
    rep = encrypted_lock.release_eligibility(session)
    assert rep["eligible"] is False and code in codes(rep)


@pytest.mark.parametrize("doc", [
    {"enabled": False},                                                              # asked, never answered
    {"enabled": False, "status": {"state": "off"}, "status_at": "2020-01-01T00:00:00"},   # old answer
    {"enabled": False, "status": {"state": "off"}},                                  # answer without a time
    {"enabled": False, "status": {"state": "off"}, "status_at": "not a time"},
    {"enabled": False, "push_error": "connection refused"},                          # the host could not be asked
])
def test_a_missing_stale_or_failed_dot_observation_blocks(session, server_row, doc):
    if doc.get("status") is not None and "push_error" not in doc:
        doc = {**doc}
    dot_cfg(session, server_row, **doc)
    rep = encrypted_lock.release_eligibility(session)
    assert rep["eligible"] is False and "dot_unconfirmed" in codes(rep)


def test_a_host_holding_a_dot_spec_the_manager_does_not_know_is_unconfirmed(session, server_row):
    ag = host(session, info={"activation": [], "desired_hashes": {"unbound_dot": "abc"}})
    server_row.agent_id = ag.id
    session.add(server_row)
    session.commit()
    rep = encrypted_lock.release_eligibility(session)
    assert rep["eligible"] is False and codes(rep) == ["dot_unconfirmed"]


def test_the_correction_reads_and_reports_only_and_discloses_the_restore_behaviour(session, server_row, unlocked):
    encrypted.authorize(session, "dot", scope="test", days=7, by="op")
    unlocked()
    before = (encrypted.agent_grants(session), encrypted.activation_spec(session), encrypted.active_grants(session))
    host(session, info=CLEAN, enc={"certificates": {"state": "error", "message": "x"}}, seen=None)
    rep = encrypted_lock.release_eligibility(session)
    assert rep["eligible"] is False
    assert before == (encrypted.agent_grants(session), encrypted.activation_spec(session), encrypted.active_grants(session))
    assert "withdraws a grant a host still holds" in rep["restore_behaviour"]


def test_the_agents_real_report_of_a_confirmed_empty_store_clears_and_null_does_not(session):
    """The wire shape the agent sends: a fresh agent with a valid empty store reports [] (confirmed clean); an unconfirmed store reports null (blocks)."""
    import json
    clean = json.loads('{"activation": [], "desired_hashes": {}}')
    host(session, info=clean)
    assert encrypted_lock.release_eligibility(session)["eligible"] is True
    other = json.loads('{"activation": null, "desired_hashes": {}}')
    host(session, name="a-unknown", info=other)
    rep = encrypted_lock.release_eligibility(session)
    assert rep["eligible"] is False and "agent_unconfirmed" in codes(rep)
    assert [b["subject"] for b in rep["blockers"] if b["code"] == "agent_unconfirmed"] == ["a-unknown"]
