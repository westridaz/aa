"""R6.2.3: the manager's own director-spec path, end to end.

R6.2.2 was proven against real AdGuard Home binaries, but nothing exercised the manager building a director
specification that includes DoH: ``validate_services`` rejected every DoH and DoQ ``tls_name`` ("tls_name only applies
to dot, doh and doq services"), the exception aborted the whole load balancer reconcile and the director's healthy runtime
evidence went stale. These tests drive the production code (``director_services``, ``_lb_plan``,
``reconcile_load_balancer``, ``reconcile_balancers``) and, through ``MANAGER_SPEC_EXPORT``, hand the generated
specifications to the real agent decoder (see .github/scripts/agent_decode_check.sh).
"""
from __future__ import annotations

import asyncio
import json
import os
from datetime import datetime, timedelta

import pytest
from sqlmodel import Session, select

from app import encrypted as enc
from app import hosts, operations
from app.agent_client import AgentError
from app.capabilities import (CAP_IPVS_DOH, CAP_IPVS_DOQ, CAP_IPVS_DOT_PROBE, CAP_IPVS_SERVICES, KIND_CAPABILITY,
                              validate_services)
from app.database import engine
from app.models import EncryptedZoneConfig, LoadBalancer, SyncStatus
from tests.test_legacy_spec_golden import ipvs_lb, zone_with

HOST = "dns-test.example.net"
PLAIN = [{"id": "dns-udp", "kind": "dns", "proto": "udp", "port": 53},
         {"id": "dns-tcp", "kind": "dns", "proto": "tcp", "port": 53}]
ENC = {"dot": {"id": "dot", "kind": "dot", "proto": "tcp", "port": 853},
       "doh": {"id": "doh", "kind": "doh", "proto": "tcp", "port": 443},
       "doq": {"id": "doq", "kind": "doq", "proto": "udp", "port": 853}}


def svc(kind, **over):
    return {**ENC[kind], "tls_name": HOST, **over}


def fresh_cert(names=(HOST,)):
    return {"certificates": {"certificate": {"not_after": (datetime.utcnow() + timedelta(days=60)).isoformat() + "Z",
                                             "fingerprint": "ab:cd", "names": list(names)}}}


# ------------------------------------------------------------------ the validator, per protocol contract
@pytest.mark.parametrize("kind", ["dot", "doh", "doq"])
def test_a_valid_tls_name_is_accepted_and_normalised_for_every_encrypted_kind(kind):
    out = validate_services(PLAIN + [svc(kind, tls_name="DNS-Test.Example.NET")], frozenset({"dot", "doh", "doq"}))
    assert out[-1]["tls_name"] == "dns-test.example.net"


@pytest.mark.parametrize("kind", ["dot", "doh", "doq"])
@pytest.mark.parametrize("bad", ["not a name", "bad_host.example.net", "-lead.example.net", "a..b.example.net", "x" * 300, "10.0.0.1"])
def test_an_invalid_tls_name_is_refused_for_every_encrypted_kind(kind, bad):
    with pytest.raises(ValueError, match=r"tls_name"):
        validate_services(PLAIN + [svc(kind, tls_name=bad)], frozenset({"dot", "doh", "doq"}))


def test_dot_requires_a_name_while_doh_and_doq_may_omit_it_exactly_as_the_agent_decodes_them():
    allow = frozenset({"dot", "doh", "doq"})
    with pytest.raises(ValueError, match="tls_name"):
        validate_services(PLAIN + [{**ENC["dot"]}], allow)
    for kind in ("doh", "doq"):
        out = validate_services(PLAIN + [{**ENC[kind]}], allow)       # fails closed on the agent, not here
        assert "tls_name" not in out[-1]


def test_a_tls_name_on_a_plain_dns_service_is_still_refused():
    with pytest.raises(ValueError, match="tls_name only applies to dot, doh and doq services"):
        validate_services([{**PLAIN[0], "tls_name": HOST}, PLAIN[1]], frozenset())


def test_every_other_service_rule_is_unchanged():
    allow = frozenset({"dot", "doh", "doq"})
    with pytest.raises(ValueError, match="DoQ stays on UDP port 853"):
        validate_services(PLAIN + [svc("doq", port=443)], allow)
    with pytest.raises(ValueError, match="runs over"):
        validate_services(PLAIN + [svc("doq", proto="tcp")], allow)
    with pytest.raises(ValueError, match="already used"):
        validate_services(PLAIN + [svc("dot"), svc("doh", id="doh2", port=853)], allow)
    with pytest.raises(ValueError, match="plain DNS enabled"):
        validate_services([svc("dot")], allow)
    with pytest.raises(ValueError, match="plain DNS stays on port 53"):
        validate_services([{**PLAIN[0], "port": 5353}, PLAIN[1], svc("dot")], allow)


@pytest.mark.parametrize("kind", ["doh", "doq"])
def test_doh_and_doq_stay_refused_unless_the_caller_proved_authorisation(kind):
    with pytest.raises(ValueError, match="services are not available"):
        validate_services(PLAIN + [svc(kind)], frozenset())
    with pytest.raises(ValueError, match="services are not available"):
        validate_services(PLAIN + [svc(kind)], frozenset({"dot"}))


def test_validation_does_not_mutate_the_callers_list():
    original = PLAIN + [svc("doh", tls_name="DNS-Test.Example.NET")]
    snapshot = json.dumps(original)
    validate_services(original, frozenset({"doh"}))
    assert json.dumps(original) == snapshot


# ------------------------------------------------------------------ the production configuration path
def configured_zone(session, zone, protos, *, authorize=None, hostname=HOST, serving=()):
    """A zone whose backend is ready and whose protocols are configured, as a real zone would be."""
    zone_with(session, zone, vip="192.0.2.53/24", vip6="2001:db8:0:1::53/64")
    agent, lb = ipvs_lb(session, zone, address6="2001:db8:0:1::11")
    agent.status = SyncStatus.online
    agent.info = {"ipv6_addresses": ["2001:db8:0:1::11"],
                  "capabilities": [CAP_IPVS_SERVICES] + sorted({KIND_CAPABILITY[p] for p in protos}),
                  "activation": [{"kind": p} for p in protos], "desired_hashes": {}}
    agent.encrypted_state = {**fresh_cert(), "dohgateway": {"ready": True, "state": "ready"}}
    session.add(agent)
    srv = session.exec(select(hosts.Server)).first()
    srv.agent_state = {"state": "ready", "tls_listeners": True, "doh_backend": True}
    session.add(srv)
    for p in protos:
        session.add(EncryptedZoneConfig(zone_id=zone.id, protocol=p, enabled=True, service_hostname=hostname,
                                        cert_warn_days=14, cert_critical_days=5, environment="test"))
        if authorize is None or p in authorize:
            enc.authorize(session, p, scope="test", days=7, by="op")
    session.commit()
    return agent, lb


def export(name, spec):
    """Hand a manager-built spec to the real agent decoder (CI only; see MANAGER_SPEC_EXPORT)."""
    d = os.environ.get("MANAGER_SPEC_EXPORT")
    if d:
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, f"{name}.json"), "w") as fh:
            json.dump(spec, fh, sort_keys=True)


COMBOS = [
    ("dot", ["dot"], 6, {CAP_IPVS_SERVICES, CAP_IPVS_DOT_PROBE}),
    ("doh", ["doh"], 6, {CAP_IPVS_SERVICES, CAP_IPVS_DOH}),
    ("doq", ["doq"], 6, {CAP_IPVS_SERVICES, CAP_IPVS_DOQ}),
    ("dns-dot-doh", ["dot", "doh"], 8, {CAP_IPVS_SERVICES, CAP_IPVS_DOT_PROBE, CAP_IPVS_DOH}),
    ("dns-dot-doh-doq", ["dot", "doh", "doq"], 10, {CAP_IPVS_SERVICES, CAP_IPVS_DOT_PROBE, CAP_IPVS_DOH, CAP_IPVS_DOQ}),
]


@pytest.mark.parametrize("name,protos,virtual,requires", COMBOS, ids=[c[0] for c in COMBOS])
def test_the_manager_builds_the_full_director_spec_for_authorised_ready_protocols(session, zone, name, protos, virtual, requires):
    agent, lb = configured_zone(session, zone, protos)
    plan = hosts._lb_plan(session, lb.id)
    assert plan.spec_error is None, plan.spec_error
    spec = plan.keepalived
    services = spec["ipvs"]["services"]
    assert [s["id"] for s in services] == ["dns-udp", "dns-tcp"] + [p for p in ("dot", "doh", "doq") if p in protos]
    for s in services:
        if s["kind"] == "dns":
            assert "tls_name" not in s
        else:
            assert s["tls_name"] == HOST
    assert set(spec["requires"]) == requires, "capabilities stay independent: each kind asks only for its own"
    assert len(services) * 2 == virtual            # dual stack: every service on the IPv4 and the IPv6 VIP
    export(f"ok-{name}", spec)


def test_unauthorised_protocols_stay_out_of_the_spec_while_authorised_ones_go_in(session, zone):
    agent, lb = configured_zone(session, zone, ["dot", "doh"], authorize=["dot"])
    spec = hosts._lb_plan(session, lb.id).keepalived
    assert [s["id"] for s in spec["ipvs"]["services"]] == ["dns-udp", "dns-tcp", "dot"]
    assert CAP_IPVS_DOH not in spec["requires"]
    export("ok-doh-unauthorised-left-out", spec)


def test_nothing_is_built_for_a_zone_where_nothing_is_authorised(session, zone):
    agent, lb = configured_zone(session, zone, ["doh"], authorize=[])
    assert enc.director_services(session, zone) is None
    assert "services" not in hosts._lb_plan(session, lb.id).keepalived["ipvs"]


# ------------------------------------------------------------------ reconciliation: delivery and failure isolation
class FakeClient:
    world: dict = {}
    puts: list = []
    fail_get = False

    def __init__(self, url, **kw):
        self.url = url

    async def aclose(self):
        pass

    async def info(self):
        return FakeClient.world[self.url]["info"]

    async def put_role(self, role, spec):
        FakeClient.puts.append((self.url, role, spec))
        return {"accepted": True}

    async def get_role(self, role):
        if FakeClient.fail_get:
            raise AgentError("connection refused")
        return FakeClient.world[self.url]["roles"][role]


@pytest.fixture
def agents(monkeypatch):
    FakeClient.world, FakeClient.puts, FakeClient.fail_get = {}, [], False
    monkeypatch.setattr(hosts, "AgentClient", FakeClient)
    return FakeClient


def director_reports(agent, *, checked_at, applied=("dns-udp", "dns-tcp", "dot"), applied_hash=None):
    FakeClient.world[agent.url] = {
        "info": agent.info,
        "roles": {"keepalived": {
            "state": "ready", "applied_hash": applied_hash, "service_model": "explicit",
            "applied_services": list(applied), "service_verification": {"state": "verified"},
            "runtime": {"checked_at": checked_at, "keepalived_active": True,
                        "vip": {"ipv4": {"configured": True, "owner": True}, "ipv6": {"configured": True, "owner": True}},
                        "eligibility": {"state": "eligible", "reason": "", "source": "standalone-process"},
                        "vrrp_state": "master", "vrrp_state_source": "derived"}}}}


def stored(lb_id):
    with Session(engine) as s:
        return s.get(LoadBalancer, lb_id)


def test_reconciliation_delivers_the_generated_spec_to_the_agent(session, zone, agents):
    agent, lb = configured_zone(session, zone, ["dot", "doh"])
    director_reports(agent, checked_at="2026-12-15T17:07:04Z")
    out = asyncio.run(hosts.reconcile_load_balancer(lb.id))
    puts = [p for p in agents.puts if p[1] == "keepalived"]
    assert len(puts) == 1 and out.error is None or "not applied" in (out.error or "")
    sent = puts[0][2]
    assert [s["id"] for s in sent["ipvs"]["services"]] == ["dns-udp", "dns-tcp", "dot", "doh"]
    assert sent["ipvs"]["services"][-1]["tls_name"] == HOST
    assert hosts.spec_hash(sent) == stored(lb.id).desired_hash


def break_hostname(session, zone, proto="doh", value="bad_host!.example.net"):
    c = session.exec(select(EncryptedZoneConfig).where(EncryptedZoneConfig.zone_id == zone.id, EncryptedZoneConfig.protocol == proto)).first()
    c.service_hostname = value
    session.add(c)
    # the certificate covers whatever name is configured, so the gate passes and the spec really is built
    ag = session.exec(select(hosts.Agent)).first()
    ag.encrypted_state = {**(ag.encrypted_state or {}), **fresh_cert((value, HOST))}
    session.add(ag)
    session.commit()


def test_an_invalid_desired_spec_does_not_blind_the_manager_to_the_director(session, zone, agents):
    agent, lb = configured_zone(session, zone, ["dot", "doh"])
    # An earlier successful pass left the director in sync with a DoT-only spec and a stale observation.
    with Session(engine) as s:
        row = s.get(LoadBalancer, lb.id)
        row.in_sync, row.desired_hash, row.applied_hash = True, "old", "old"
        row.keepalived_state = {"runtime": {"checked_at": "2026-12-15T16:55:59Z"}, "applied_services": ["dns-udp", "dns-tcp", "dot"]}
        s.add(row)
        s.commit()
    break_hostname(session, zone)
    director_reports(agent, checked_at="2026-12-15T17:07:04Z")
    out = asyncio.run(hosts.reconcile_load_balancer(lb.id))      # must not raise
    assert out.status == SyncStatus.error and out.in_sync is False
    assert agents.puts == [], "the invalid spec is not submitted, and the director is not told to stand down either"
    row = stored(lb.id)
    assert row.keepalived_state["runtime"]["checked_at"] == "2026-12-15T17:07:04Z", "the fresh observation was persisted"
    assert row.in_sync is False and row.desired_hash is None
    assert row.last_error.startswith(enc.DESIRED_INVALID) and "tls_name" in row.last_error and "services[3] (doh)" in row.last_error


def test_a_failed_read_does_not_invent_freshness(session, zone, agents):
    agent, lb = configured_zone(session, zone, ["dot", "doh"])
    with Session(engine) as s:
        row = s.get(LoadBalancer, lb.id)
        row.keepalived_state = {"runtime": {"checked_at": "2026-12-15T16:55:59Z"}}
        row.in_sync = True
        s.add(row)
        s.commit()
    break_hostname(session, zone)
    director_reports(agent, checked_at="2026-12-15T17:07:04Z")
    agents.fail_get = True
    out = asyncio.run(hosts.reconcile_load_balancer(lb.id))
    row = stored(lb.id)
    assert row.keepalived_state["runtime"]["checked_at"] == "2026-12-15T16:55:59Z"      # untouched
    assert row.in_sync is False and "could not be read" in out.error and "tls_name" in out.error


def test_the_blocked_doh_operation_is_distinct_from_the_healthy_dot_deployment(session, zone, agents):
    agent, lb = configured_zone(session, zone, ["dot", "doh"])
    director_reports(agent, checked_at=datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"))
    # DoT is applied and verified on the director, DoH is the new operation
    with Session(engine) as s:
        row = s.get(LoadBalancer, lb.id)
        row.keepalived_state = FakeClient.world[agent.url]["roles"]["keepalived"]
        s.add(row)
        s.commit()
    break_hostname(session, zone)
    asyncio.run(hosts.reconcile_load_balancer(lb.id))
    session.expire_all()
    obs = enc.observe(session, zone)
    grants = enc.active_grants(session)
    cfgs = {c.protocol: c for c in session.exec(select(EncryptedZoneConfig)).all()}
    doh = enc.evaluate(cfgs["doh"], grants, obs)
    dot = enc.evaluate(cfgs["dot"], grants, obs)
    assert doh["verified"] is False and doh["state"] == "failed" and doh["progress"]["done"] == 4
    f = next(x for x in doh["failures"] if x["component"] == "director_spec")
    assert f["server"] == "lb-a" and "tls_name" in f["reason"] and f["retryable"] is False
    assert any("lb-a: The manager rejected the desired director configuration" in b for b in doh["blockers"])
    assert not [x for x in dot["failures"] if x["component"] == "director_spec"], "the healthy DoT deployment is not reported as failed"
    assert dot["verified"] is True and dot["state"] == "verified"
    state, reason = operations.provisioning_state(cfgs["doh"], doh, obs, datetime.utcnow())
    assert state == "blocked" and "tls_name" in reason and reason.startswith("lb-a: ")


def test_other_zones_keep_reconciling_and_the_broken_one_recovers(session, zone, agents):
    agent, lb = configured_zone(session, zone, ["dot", "doh"])
    director_reports(agent, checked_at="2026-12-15T17:07:04Z")
    # a second, untouched legacy zone with its own director
    from tests.test_hosts import make_agent, make_lb, make_server    # noqa: PLC0415
    other = hosts.Zone(name="other", slug="other", vip="198.51.100.53/24")
    session.add(other)
    session.commit()
    zone_with(session, other, vip="198.51.100.53/24")
    a2 = make_agent(session, "host-z", "198.51.100.10", other)
    a2.status = SyncStatus.online
    a2.info = {}
    session.add(a2)
    session.commit()
    make_server(session, "dns-z", other, a2)
    lb2 = make_lb(session, "lb-z", other, a2, mode=hosts.LbMode.ipvs, vrrp_priority=150, vip_interface="eth0")
    FakeClient.world[a2.url] = {"info": {}, "roles": {"keepalived": {"state": "ready"}}}

    break_hostname(session, zone)
    outs = asyncio.run(hosts.reconcile_balancers(limit=4))
    by = {o.lb_id: o for o in outs}
    assert set(by) == {lb.id, lb2.id}, "neither director was dropped from the pass"
    assert by[lb.id].in_sync is False and by[lb.id].error.startswith(enc.DESIRED_INVALID)
    assert any(p[0] == a2.url and p[1] == "keepalived" for p in agents.puts), "the other zone still received its spec"
    assert not any(p[0] == agent.url for p in agents.puts)

    break_hostname(session, zone, value=HOST)                 # the operator corrects the hostname
    agents.puts.clear()
    outs = asyncio.run(hosts.reconcile_balancers(limit=4))
    assert not stored(lb.id).last_error or not stored(lb.id).last_error.startswith(enc.DESIRED_INVALID)
    sent = [p for p in agents.puts if p[0] == agent.url and p[1] == "keepalived"]
    assert sent and [s["id"] for s in sent[0][2]["ipvs"]["services"]][-1] == "doh"
    export("recovered-dot-doh", sent[0][2])


def test_the_provisioning_api_shows_the_exact_reason_and_the_overview_lists_it(client, admin_headers, session, zone, agents):
    agent, lb = configured_zone(session, zone, ["doh"])
    director_reports(agent, checked_at=datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"), applied=("dns-udp", "dns-tcp"))
    with Session(engine) as s:
        row = s.get(LoadBalancer, lb.id)
        row.keepalived_state = FakeClient.world[agent.url]["roles"]["keepalived"]
        s.add(row)
        s.commit()
    break_hostname(session, zone)
    asyncio.run(hosts.reconcile_load_balancer(lb.id))
    ops = client.get("/api/encrypted-dns/operations", headers=admin_headers).json()["operations"]
    op = next(o for o in ops if o["zone_id"] == zone.id and o["protocol"] == "doh")
    assert op["state"] == "blocked" and "tls_name" in op["reason"] and op["progress"]["done"] == 4
    z = next(x for x in client.get("/api/encrypted-dns", headers=admin_headers).json()["zones"] if x["zone"]["id"] == zone.id)
    p = next(x for x in z["protocols"] if x["protocol"] == "doh")
    assert p["status"]["verified"] is False and p["status"]["state"] == "failed"
    assert any(f["component"] == "director_spec" and "tls_name" in f["reason"] for f in p["status"]["failures"])
    # the retry control must not be offered for something the operator fixes by editing, and the server agrees
    r = client.post(f"/api/encrypted-dns/zones/{zone.id}/doh/retry", headers=admin_headers)
    assert r.status_code == 409
