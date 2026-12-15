"""R6.1: activation safety. A working encrypted service is withdrawn only by an explicit act.

Temporary conditions (an unreachable backend, a failed status request, a readiness regression)
leave an applied service in place and report the zone as degraded. Expiry, revocation, disabling,
a scope that no longer covers the zone, and a director that lost the capability withdraw it, in
reverse provisioning order: the directors first, the backends only after every director confirmed.
Nothing here changes the VRRP eligibility gate.
"""
from __future__ import annotations

from datetime import timedelta

from sqlmodel import select

from app import encrypted as enc
from app import hosts
from app.capabilities import CAP_IPVS_DOT_PROBE
from app.models import Agent, EncryptedActivation, EncryptedZoneConfig, SyncStatus
from tests.test_r6_encrypted import HOST, NOW, cfg, ev, grant, host, prepared_zone  # noqa: F401


def serve(session, lb, services=("dns-udp", "dns-tcp", "dot")):
    lb.keepalived_state = {"service_model": "explicit", "applied_services": list(services),
                           "service_verification": {"state": "verified"}}
    session.add(lb)
    session.commit()


def kinds(session, zone):
    s = enc.director_services(session, zone)
    return None if s is None else [x["kind"] for x in s]


def backend_agent(session):
    srv = session.exec(select(hosts.Server)).first()
    return srv, session.get(Agent, srv.agent_id)


# ---- temporary conditions never remove an applied service
def test_a_backend_that_goes_offline_degrades_the_zone_but_keeps_the_applied_service(session, zone):
    agent, lb = prepared_zone(session, zone)
    serve(session, lb)
    srv, bagent = backend_agent(session)
    bagent.status = SyncStatus.offline
    session.add(bagent)
    session.commit()
    obs = enc.observe(session, zone)
    res = enc.evaluate(session.exec(select(EncryptedZoneConfig)).first(), enc.active_grants(session), obs)
    assert res["state"] == "degraded" and not enc.directors_may_serve(res)
    assert kinds(session, zone) == ["dns", "dns", "dot"], "one failed poll must not remove a working service"
    assert "adguard_tls" in enc.backend_roles(session, zone, srv)


def test_a_failed_status_request_for_the_backend_keeps_the_applied_service(session, zone):
    agent, lb = prepared_zone(session, zone)
    serve(session, lb)
    srv, _ = backend_agent(session)
    srv.agent_state = {"state": "error", "message": "timed out"}
    session.add(srv)
    session.commit()
    assert kinds(session, zone) == ["dns", "dns", "dot"]


def test_readiness_regression_and_a_critical_certificate_hold_what_is_applied_but_block_new_service(session, zone):
    agent, lb = prepared_zone(session, zone)
    srv, bagent = backend_agent(session)
    bagent.encrypted_state = {}
    session.add(bagent)
    session.commit()
    assert kinds(session, zone) is None, "a service that was never applied still has to pass the full gate"
    serve(session, lb)
    assert kinds(session, zone) == ["dns", "dns", "dot"], "an applied one is held, and reported degraded"


def test_a_capability_lost_on_a_reachable_director_withdraws_the_service_to_protect_plain_dns(session, zone):
    agent, lb = prepared_zone(session, zone)
    serve(session, lb)
    d = session.get(Agent, lb.agent_id)
    d.info = {**(d.info or {}), "capabilities": [c for c in d.info["capabilities"] if c != CAP_IPVS_DOT_PROBE]}
    session.add(d)
    session.commit()
    assert kinds(session, zone) is None


def test_a_director_that_is_unreachable_does_not_withdraw_the_service(session, zone):
    agent, lb = prepared_zone(session, zone)
    serve(session, lb)
    d = session.get(Agent, lb.agent_id)
    d.status = SyncStatus.offline
    session.add(d)
    session.commit()
    assert kinds(session, zone) == ["dns", "dns", "dot"]


# ---- explicit withdrawal, and teardown order
def test_revocation_withdraws_from_the_directors_first_and_the_backends_follow_the_confirmation(session, zone):
    agent, lb = prepared_zone(session, zone)
    serve(session, lb)
    srv, _ = backend_agent(session)
    enc.revoke(session, "dot")
    assert kinds(session, zone) is None, "the directors stop first"
    assert "adguard_tls" in enc.backend_roles(session, zone, srv), "the backend waits for the director's confirmation"
    serve(session, lb, ("dns-udp", "dns-tcp"))
    assert enc.backend_roles(session, zone, srv) == {}


def test_expiry_is_an_authorization_ending_and_withdraws_like_a_revocation(session, zone):
    agent, lb = prepared_zone(session, zone)
    serve(session, lb)
    row = session.exec(select(EncryptedActivation)).first()
    row.expires_at = enc._now() - timedelta(minutes=1)
    session.add(row)
    session.commit()
    assert enc.active_grants(session) == {} and kinds(session, zone) is None
    assert enc.agent_grants(session) == [], "the agent is told nothing is granted"


def test_with_one_director_offline_the_backends_stay_until_that_director_confirms_removal(session, zone):
    agent, lb = prepared_zone(session, zone)
    serve(session, lb)
    # a second director that was serving when it was last seen, and is now unreachable
    from app.models import LbMode
    from tests.test_hosts import make_agent, make_lb
    agent2 = make_agent(session, "host-b", "192.0.2.11", zone)
    agent2.status = SyncStatus.offline
    agent2.info = agent.info
    session.add(agent2)
    session.commit()
    lb2 = make_lb(session, "lb-b", zone, agent2, mode=LbMode.ipvs, vrrp_priority=100, vip_interface="eth0")
    serve(session, lb2)
    srv, _ = backend_agent(session)
    enc.revoke(session, "dot")
    serve(session, lb, ("dns-udp", "dns-tcp"))      # d1 confirmed removal
    assert "adguard_tls" in enc.backend_roles(session, zone, srv), "d2 cannot confirm, so the backend is not torn down"
    serve(session, lb2, ("dns-udp", "dns-tcp"))     # d2 comes back and confirms
    assert enc.backend_roles(session, zone, srv) == {}


def test_disabling_the_zone_service_is_an_explicit_withdrawal(session, zone):
    agent, lb = prepared_zone(session, zone)
    serve(session, lb)
    row = session.exec(select(EncryptedZoneConfig)).first()
    row.enabled = False
    session.add(row)
    session.commit()
    assert kinds(session, zone) is None


# ---- scope
def test_a_test_scope_authorization_never_activates_a_production_zone(session, zone):
    agent, lb = prepared_zone(session, zone)
    row = session.exec(select(EncryptedZoneConfig)).first()
    row.environment = "production"
    session.add(row)
    session.commit()
    assert kinds(session, zone) is None
    res = enc.evaluate(row, enc.active_grants(session), enc.observe(session, zone))
    assert res["state"] == "blocked" and any("TEST-scope" in b for b in res["blockers"])
    assert enc.backend_roles(session, zone, backend_agent(session)[0]) == {}, "no backend role either"
    # a release-scope authorization covers a production zone
    enc.authorize(session, "dot", scope="release", days=30, by="op")
    assert enc.grant_refusal(row, enc.active_grants(session)) is None


def test_moving_a_serving_zone_out_of_test_withdraws_the_service(session, zone):
    agent, lb = prepared_zone(session, zone)
    serve(session, lb)
    assert kinds(session, zone) == ["dns", "dns", "dot"]
    row = session.exec(select(EncryptedZoneConfig)).first()
    row.environment = "production"
    session.add(row)
    session.commit()
    assert kinds(session, zone) is None


def test_the_environment_defaults_to_production(session, zone):
    assert EncryptedZoneConfig(zone_id=1, protocol="dot").environment == "production"


def test_the_api_sets_and_validates_the_environment(client, admin_headers, session, zone):
    z = client.post("/api/zones", json={"name": "T", "slug": "t"}, headers=admin_headers).json()
    url = f"/api/encrypted-dns/zones/{z['id']}/dot"
    body = {"enabled": False, "service_hostname": HOST}
    assert client.put(url, json={**body, "environment": "lab"}, headers=admin_headers).status_code == 422
    r = client.put(url, json={**body, "environment": "test"}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["environment"] == "test"
    r = client.put(url, json=body, headers=admin_headers)
    assert r.json()["environment"] == "test", "omitted keeps what the zone has"
