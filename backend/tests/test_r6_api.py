"""R6.2: the encrypted DNS API: permissions, validation, status accuracy, and no secrets."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import pytest

from app import encrypted as enc
from app import hosts
from app.capabilities import CAP_IPVS_SERVICES
from app.models import SyncStatus
from tests.test_r6_encrypted import HOST, NOW, cert, prepared_zone

BASE = "/api/encrypted-dns"


def body(**kw):
    d = {"enabled": True, "service_hostname": HOST, "port": 0, "cert_warn_days": 14, "cert_critical_days": 5}
    d.update(kw)
    return d


def test_every_route_needs_a_login(client, zone):
    for method, path in (("get", BASE), ("get", f"{BASE}/zones/{zone.id}"), ("put", f"{BASE}/zones/{zone.id}/dot"),
                         ("post", f"{BASE}/authorization/dot"), ("delete", f"{BASE}/authorization/dot")):
        r = getattr(client, method)(path, **({"json": {}} if method in ("put", "post") else {}))
        assert r.status_code == 401, (method, path, r.status_code)


def test_viewers_may_look_but_not_change(client, zone, viewer_headers):
    assert client.get(BASE, headers=viewer_headers).status_code == 200
    assert client.put(f"{BASE}/zones/{zone.id}/dot", json=body(), headers=viewer_headers).status_code == 403
    assert client.post(f"{BASE}/authorization/dot", json={}, headers=viewer_headers).status_code == 403
    assert client.delete(f"{BASE}/authorization/dot", headers=viewer_headers).status_code == 403


def test_editors_configure_but_only_administrators_authorize(client, zone, editor_headers, admin_headers):
    assert client.put(f"{BASE}/zones/{zone.id}/dot", json=body(), headers=editor_headers).status_code == 200
    assert client.post(f"{BASE}/authorization/dot", json={"scope": "test", "days": 3}, headers=editor_headers).status_code == 403
    r = client.post(f"{BASE}/authorization/dot", json={"scope": "test", "days": 3}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["scope"] == "test"


@pytest.mark.parametrize("payload,status", [
    (body(service_hostname="192.0.2.1"), 422), (body(service_hostname=""), 422), (body(port=53), 422),
    (body(cert_warn_days=3, cert_critical_days=9), 422), (body(port=70000), 422), (body(cert_warn_days="x"), 422),
])
def test_invalid_input_is_refused(client, zone, admin_headers, payload, status):
    assert client.put(f"{BASE}/zones/{zone.id}/dot", json=payload, headers=admin_headers).status_code == status


def test_unknown_zone_protocol_and_authorization_inputs(client, zone, admin_headers):
    assert client.put(f"{BASE}/zones/999/dot", json=body(), headers=admin_headers).status_code == 404
    assert client.put(f"{BASE}/zones/{zone.id}/dnscrypt", json=body(), headers=admin_headers).status_code == 404
    for payload in ({"scope": "test", "days": 31}, {"scope": "release", "days": 0}, {"scope": "prod", "days": 1}):
        assert client.post(f"{BASE}/authorization/dot", json=payload, headers=admin_headers).status_code == 422
    assert client.post(f"{BASE}/authorization/nope", json={"scope": "test", "days": 1}, headers=admin_headers).status_code == 422
    assert client.delete(f"{BASE}/authorization/nope", headers=admin_headers).status_code == 404


def test_listener_conflicts_between_protocols_are_refused(client, zone, admin_headers):
    assert client.put(f"{BASE}/zones/{zone.id}/dot", json=body(), headers=admin_headers).status_code == 200
    r = client.put(f"{BASE}/zones/{zone.id}/doh", json=body(port=853), headers=admin_headers)
    assert r.status_code == 422 and "853" in r.json()["detail"]


def test_defaults_are_independent_and_off(client, zone, admin_headers):
    z = client.get(BASE, headers=admin_headers).json()["zones"][0]
    assert [p["protocol"] for p in z["protocols"]] == ["dot", "doh", "doq"]
    assert all(not p["enabled"] and p["status"]["state"] == "off" for p in z["protocols"])
    assert [(p["cert_warn_days"], p["cert_critical_days"]) for p in z["protocols"]] == [(14, 5)] * 3
    assert [a["authorized"] for a in client.get(BASE, headers=admin_headers).json()["authorization"]] == [False] * 3


def test_authorization_is_visible_revocable_and_audited(client, session, zone, admin_headers):
    client.post(f"{BASE}/authorization/doq", json={"scope": "test", "days": 2}, headers=admin_headers)
    authz = {a["protocol"]: a for a in client.get(BASE, headers=admin_headers).json()["authorization"]}
    assert authz["doq"]["authorized"] and authz["doq"]["scope"] == "test" and not authz["dot"]["authorized"]
    assert authz["doq"]["capability"] == "ipvs.doq.v1"
    client.delete(f"{BASE}/authorization/doq", headers=admin_headers)
    assert not client.get(BASE, headers=admin_headers).json()["authorization"][2]["authorized"]
    from app.models import AuditEntry
    from sqlmodel import select
    actions = [e.action for e in session.exec(select(AuditEntry)).all()]
    assert "encrypted.authorize" in actions and "encrypted.revoke" in actions


def test_status_reports_certificates_capabilities_gateway_and_upgrade_without_secrets(client, session, zone, admin_headers):
    agent, lb = prepared_zone(session, zone, proto="doh")
    # The fixture clock NOW is a fixed date (2026-12-15); the status API judges expiry against the real clock, so "10 days left" has to be counted from
    # today, otherwise this test turns "critical" as the calendar passes (it did on 2026-12-20 12:00 UTC). Modified historical assertion (disclosed in C7 §12).
    left = 10 + (datetime.now(timezone.utc).replace(tzinfo=None) - NOW).total_seconds() / 86400
    agent.encrypted_state = {**cert(days=left, renewal_failure={"reason": "validation failed"}),
                             "dohgateway": {"ready": True, "state": "ready", "listening": ["127.0.0.1:443"],
                                            "private_key": "-----BEGIN PRIVATE KEY-----SECRET", "api_token": "tok"},
                             "activation": {"state": "ready"}}
    agent.info = {**agent.info, "build": {"commit": "abc", "go_version": "go1.26.12"}, "artifact_capabilities": [CAP_IPVS_SERVICES],
                  "upgrade": {"phase": "installed", "from": "0.5.0", "to": "0.6.0", "token": "x"}}
    agent.version = "0.6.0"
    session.add(agent)
    session.commit()
    raw = client.get(f"{BASE}/zones/{zone.id}", headers=admin_headers)
    assert raw.status_code == 200
    text = raw.text
    for needle in ("BEGIN PRIVATE KEY", "SECRET", "tok", "private_key", "api_token", "password"):
        assert needle not in text, needle
    z = raw.json()
    doh = next(p for p in z["protocols"] if p["protocol"] == "doh")
    assert doh["status"]["certificates"][0]["class"] == "warning" and doh["status"]["certificates"][0]["lkg_retained"] is True
    assert doh["status"]["certificates"][0]["fingerprint"] == "ab:cd"
    back = z["backends"][0]
    assert back["gateway"]["ready"] is True and back["build_commit"] == "abc" and back["upgrade"]["phase"] == "installed"
    assert "token" not in back["upgrade"]
    assert z["zone"]["ipv4_ready"] and z["zone"]["ipv6_ready"]
    assert z["directors"][0]["supports_encrypted"] == {"dot": False, "doh": True, "doq": False}


def test_status_does_not_claim_convergence_it_has_not_seen(client, session, zone, admin_headers):
    agent, lb = prepared_zone(session, zone)
    z = client.get(f"{BASE}/zones/{zone.id}", headers=admin_headers).json()
    dot = next(p for p in z["protocols"] if p["protocol"] == "dot")
    assert dot["status"]["state"] == "provisioning" and not dot["status"]["verified"] and not dot["status"]["applied"]
    lb.keepalived_state = {"service_model": "explicit", "applied_services": ["dns-udp", "dns-tcp", "dot"],
                           "service_verification": {"state": "verified"}}
    session.add(lb)
    session.commit()
    # R6.2 (modified assertion): the agent's in-process verification alone no longer makes a zone Verified.
    dot = next(p for p in client.get(f"{BASE}/zones/{zone.id}", headers=admin_headers).json()["protocols"] if p["protocol"] == "dot")
    assert dot["status"]["state"] != "verified" and dot["status"]["applied"] and not dot["status"]["verified"]
    # ... it needs fresh runtime evidence from the standalone gate, VRRP state and VIP ownership.
    now = enc._now().isoformat() + "Z"
    healthy = {"checked_at": now, "keepalived_active": True, "vrrp_state": "master", "vrrp_state_source": "derived",
               "vip": {"ipv4": {"configured": True, "owner": True}, "ipv6": {"configured": True, "owner": True}},
               "eligibility": {"state": "eligible", "reason": "", "source": "standalone-process"}}
    lb.keepalived_state = {**lb.keepalived_state, "runtime": healthy}
    session.add(lb)
    session.commit()
    dot = next(p for p in client.get(f"{BASE}/zones/{zone.id}", headers=admin_headers).json()["protocols"] if p["protocol"] == "dot")
    assert dot["status"]["state"] == "verified" and dot["status"]["applied"]
    lb.keepalived_state = {"service_model": "explicit", "applied_services": [], "service_verification": {"state": "unverified", "reason": "x"},
                           "runtime": {**healthy, "vrrp_state": "fault", "eligibility": {"state": "ineligible", "reason": "x"},
                                       "vip": {"ipv4": {"configured": True, "owner": False}, "ipv6": {"configured": True, "owner": False}}}}
    session.add(lb)
    session.commit()
    z = client.get(f"{BASE}/zones/{zone.id}", headers=admin_headers).json()
    dot = next(p for p in z["protocols"] if p["protocol"] == "dot")
    assert not dot["status"]["verified"] and z["directors"][0]["eligible"] is False
    assert z["plain_dns"]["plain_dns_at_risk"] is True and "plain DNS" in z["plain_dns"]["note"]


def test_existing_interfaces_are_unchanged(client, zone, admin_headers):
    for path in ("/api/load-balancers", "/api/zones", "/api/servers", "/api/agents"):
        assert client.get(path, headers=admin_headers).status_code == 200, path


# ---------------------------------------------------------------- reconcile of a host
class Host:
    puts: list = []
    world: dict = {}

    def __init__(self, url, **kw):
        self.url = url

    async def aclose(self):
        pass

    async def put_role(self, role, spec):
        Host.puts.append((role, spec))
        return {"accepted": True}

    async def get_role(self, role):
        return Host.world.get(role, {"state": "ready"})


def test_activation_certificates_and_gateway_are_sent_in_order_and_only_to_agents_that_have_them(session, zone):
    agent, lb = prepared_zone(session, zone, proto="doh")
    plan = hosts._agent_plan(session, agent.id)
    out = hosts.AgentOutcome(agent_id=agent.id, name="a", status=SyncStatus.unknown,
                             info={"desired_hashes": {"activation": None, "certificates": None, "doh_gateway": None}})
    Host.puts, Host.world = [], {}
    asyncio.run(hosts._provision_encrypted(Host("u"), plan, out, {}))
    assert [p[0] for p in Host.puts] == ["activation", "certificates", "doh-gateway"]
    assert set(out.encrypted_status) == {"activation", "certificates", "dohgateway"}
    # An older agent that has none of these roles receives none of them.
    Host.puts = []
    old = hosts.AgentOutcome(agent_id=agent.id, name="a", status=SyncStatus.unknown, info={"desired_hashes": {"adguard": None}})
    asyncio.run(hosts._provision_encrypted(Host("u"), plan, old, {}))
    assert Host.puts == []


def test_revoking_stands_the_roles_down_and_removes_the_grants(session, zone):
    agent, lb = prepared_zone(session, zone, proto="doh")
    enc.revoke(session, "doh")
    session.exec(__import__("sqlmodel").select(hosts.Server)).first()
    plan = hosts._agent_plan(session, agent.id)
    assert plan.activation == {"grants": []}           # the agent still holds one: the empty set revokes it
    out = hosts.AgentOutcome(agent_id=agent.id, name="a", status=SyncStatus.unknown,
                             info={"desired_hashes": {"activation": "h", "certificates": "h", "doh_gateway": "h"}})
    Host.puts, Host.world = [], {}
    asyncio.run(hosts._provision_encrypted(Host("u"), plan, out, {"activation": "h", "certificates": "h", "doh_gateway": "h"}))
    sent = dict(Host.puts)
    assert sent["activation"] == {"grants": []}
    assert sent["certificates"]["enabled"] is False and sent["doh-gateway"]["enabled"] is False


# ---------------------------------------------------------------- upgrades
@pytest.mark.parametrize("reported,shipped,down", [
    ("0.6.0", "0.5.9", True), ("0.6.0-rc1", "0.6.0", False), ("0.6.0", "0.6.0-rc1", False), ("0.6.0-dev.abc", "0.6.0-dev.def", False),
    ("1.0.0", "0.9.9", True), ("0.5.0", "0.6.0", False),
    ("75afe80ee67622bc1145441a16df097392b25683", "0.6.0", False),     # a legacy commit-hash version is not ordered
    ("0.6.0", "75afe80ee67622bc1145441a16df097392b25683", False), ("", "0.6.0", False),
])
def test_downgrades_are_recognised(reported, shipped, down):
    assert hosts.is_downgrade(reported, shipped) is down


def test_an_automatic_update_never_downgrades_but_a_forced_one_may(monkeypatch):
    monkeypatch.setattr(hosts.agent_bin, "shipped_version", lambda: "0.5.0")
    assert hosts.update_due("0.6.0", "0.6.0", None) is False
    assert hosts.update_due("0.6.0", "0.6.0", None, force=True) is True
    assert hosts.update_due("0.4.0", "0.4.0", None) is True


def test_a_director_upgrade_waits_for_the_other_directors(monkeypatch):
    plan = hosts.AgentPlan(agent_id=1, name="d1", url="u", cert_pem="x", cert_not_after=None, version="0.5.0")
    monkeypatch.setattr(hosts.agent_bin, "shipped_version", lambda: "0.6.0")
    out = hosts.AgentOutcome(agent_id=1, name="d1", status=SyncStatus.unknown, info={"agent_version": "0.5.0"})
    for peers in ([("d2", False, None)], [("d2", True, "installed")], [("d2", True, "prepared")]):
        plan.peer_directors = peers
        out.update_error = None
        assert asyncio.run(hosts._self_update_if_due(None, plan, out)) is False
        assert "upgrade waits" in out.update_error
    plan.peer_directors = [("d2", True, "confirmed"), ("d3", True, None)]
    assert hosts.upgrade_peer_blockers(plan) == []


def test_the_same_version_with_a_different_artifact_is_not_identical(monkeypatch):
    """A documentation-only commit keeps the version string and changes every binary (the commit is
    linked in). The version alone must not make the updater treat two different binaries as one."""
    monkeypatch.setattr(hosts.agent_bin, "shipped_version", lambda: "0.6.0-rc1-dev.aaaaaaaaaaaa")
    monkeypatch.setattr(hosts.agent_bin, "release_commit", lambda: "b" * 40)
    v = "0.6.0-rc1-dev.aaaaaaaaaaaa"
    assert hosts.update_due(v, v, None, reported_commit="a" * 40) is True   # same version, older build commit
    assert hosts.update_due(v, v, None, reported_commit="b" * 40) is False  # same version, same artifact
    assert hosts.update_due(v, v, None, reported_commit="") is True         # identity unproven is not identical
    # the retry window still applies, and a forced update is still allowed
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)
    assert hosts.update_due(v, v, now, reported_commit="a" * 40, now=now) is False


def test_without_a_release_manifest_the_plain_version_rule_stays(monkeypatch):
    monkeypatch.setattr(hosts.agent_bin, "shipped_version", lambda: "0.5.0")
    monkeypatch.setattr(hosts.agent_bin, "release_commit", lambda: None)
    assert hosts.update_due("0.5.0", "0.5.0", None, reported_commit="") is False
    assert hosts.update_due("0.4.0", "0.4.0", None, reported_commit="") is True


def test_an_upgrade_is_not_confirmed_for_the_wrong_artifact(monkeypatch):
    import asyncio
    monkeypatch.setattr(hosts.agent_bin, "shipped_version", lambda: "0.6.0")
    monkeypatch.setattr(hosts.agent_bin, "release_commit", lambda: "b" * 40)
    calls = []

    class C:
        async def get_role(self, r): return {"state": "ready"}
        async def confirm_upgrade(self): calls.append(1)

    def run(commit):
        calls.clear()
        plan = hosts.AgentPlan(agent_id=1, name="d1", url="u", cert_pem="x", cert_not_after=None, version="0.6.0")
        out = hosts.AgentOutcome(agent_id=1, name="d1", status=hosts.SyncStatus.online)
        out.health = True
        out.info = {"agent_version": "0.6.0", "upgrade": {"phase": "installed", "to": "0.6.0"}, "roles": ["adguard"],
                    "build": {"commit": commit}}
        asyncio.run(hosts._confirm_upgrade_if_verified(C(), plan, out))
        return len(calls)

    assert run("a" * 40) == 0
    assert run("b" * 40) == 1
