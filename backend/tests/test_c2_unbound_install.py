"""R6.3 C2: the manager side of the native Unbound installation.

The agent side (preflight, unpack-then-configure, rollback, verification) is exercised in agent/internal/roles/unbound and, with real
packages and daemons, by the live workflow. These tests pin the contract between the two and the safety rules of the manager:
default off, approval bound to a plan hash, no spec to an older agent, never a load balancer, and no 'ready' without the agent's proof.
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone

import pytest
from sqlmodel import select

from app import unbound_install as ui
from app.agent_client import AgentError
from app.pki import spec_hash
from app.models import Server, UnboundConfig
from tests.test_hosts import make_agent, make_lb, make_server

GOLDEN_DEFAULT_HASH = "dbef1691e51b7c9d252e78784a2da60626c35dfcb7bf201de71034194f12ca58"   # the agent's PlanHash for the defaults
CAPS = ["resolver.unbound.install.v1"]


class FakeAgent:
    status: dict = {}
    puts: list = []
    gets = 0
    fail: Exception | None = None

    def __init__(self, url, **kw):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return None

    async def get_role(self, role):
        assert role == "unbound"
        FakeAgent.gets += 1
        if FakeAgent.fail:
            raise FakeAgent.fail
        return copy.deepcopy(FakeAgent.status)

    async def put_role(self, role, spec):
        """What the REAL agent does (agent/internal/server putRole + roles.Manager.Put): HTTP 202 {"accepted": true, "hash": ...} and
        nothing about the role's state. The status is read with GET. (The first version of this fake returned a full status from PUT,
        a contract the agent never had, which hid the live C2 reconciliation defect.)"""
        FakeAgent.puts.append(copy.deepcopy(spec))
        h = spec_hash(spec)
        st = FakeAgent.status
        st["desired_hash"] = h
        if st.pop("_applies", False):       # the agent converged the spec it was sent
            st["applied_hash"] = h
            st.setdefault("install", {})["plan_hash"] = spec["approval"]["plan_hash"]
            st["report"] = fresh_report()
        return {"accepted": True, "hash": h}

    async def retry(self, role):
        FakeAgent.puts.append("retry")
        return {}


def fresh_report(ready=True, **extra):
    rep = {"ready": ready, "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "dns_checked": True, "checks": []}
    rep.update(extra)
    return rep


def agent_status(state="installing", phase=None, message="", mem=4096, cpus=2, **extra):
    st = {"state": state, "message": message, "host": {"mem_total_mib": mem, "cpus": cpus}}
    if phase:
        st["install"] = {"phase": phase}
    st.update(extra)
    return st


@pytest.fixture(autouse=True)
def fake(monkeypatch):
    monkeypatch.setattr(ui, "AgentClient", FakeAgent)
    FakeAgent.status, FakeAgent.puts, FakeAgent.gets, FakeAgent.fail = agent_status(), [], 0, None


@pytest.fixture
def host(session, zone):
    agent = make_agent(session, zone=zone)
    agent.info = {"agent_version": "0.6.0-rc1", "capabilities": CAPS}
    session.add(agent)
    session.commit()
    return make_server(session, "fresh-dns", zone, agent=agent)


def url(server, tail=""):
    return f"/api/servers/{server.id}/unbound/install{tail}"


# ------------------------------------------------------------------ the plan hash is the agent's
def test_plan_hash_matches_the_agent_golden_vector():
    s = ui.normalize(None, 4096)
    assert s == {"threads": 2, "port": 5335, "ipv6": "auto", "msg_cache_mib": 128, "rrset_cache_mib": 256}
    assert ui.plan_hash(s) == GOLDEN_DEFAULT_HASH


@pytest.mark.parametrize("mem,expect", [(512, (16, 32)), (1024, (32, 64)), (2048, (64, 128)), (4096, (128, 256)), (65536, (128, 256))])
def test_caches_are_memory_aware_and_never_the_reference_profile_unconditionally(mem, expect):
    assert ui.default_caches(mem) == expect


@pytest.mark.parametrize("bad", [{"threads": -1}, {"threads": 99}, {"port": 53}, {"port": 8953}, {"port": 80}, {"port": 100}, {"ipv6": "maybe"},
                                 {"msg_cache_mib": 128}, {"msg_cache_mib": 1, "rrset_cache_mib": 1}, {"evil": 1}, {"port": "5335"}])
def test_unsafe_or_unknown_settings_are_refused(bad):
    with pytest.raises(ui.Invalid):
        ui.validate_intent(bad)


def test_caches_that_do_not_fit_the_host_are_refused():
    with pytest.raises(ui.Invalid):
        ui.validate(ui.normalize({"msg_cache_mib": 512, "rrset_cache_mib": 1024}, 2048), 2048, 2)
    with pytest.raises(ui.Invalid):
        ui.validate(ui.normalize({"threads": 16}, 4096), 4096, 2)


# ------------------------------------------------------------------ default off, approval handshake
def test_default_is_off_and_nothing_is_ever_sent(client, admin_headers, session, host):
    body = client.get(url(host), headers=admin_headers).json()
    assert body["enabled"] is False and body["phase"] == "off" and body["approval"] is None
    import asyncio
    asyncio.run(ui.drive_agent(session, host.agent_id))
    assert FakeAgent.puts == [] and FakeAgent.gets == 0


def test_request_alone_is_not_an_approval_and_sends_no_spec(client, admin_headers, session, host):
    r = client.put(url(host), json={}, headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["phase"] == "awaiting_approval" and body["approval"] is None
    assert body["plan"]["plan_hash"] == GOLDEN_DEFAULT_HASH, "the plan shown is computed from the host's reported memory"
    assert FakeAgent.puts == []
    assert session.exec(select(UnboundConfig)).one().managed is False


def test_approval_binds_to_the_plan_hash_and_then_the_spec_is_sent(client, admin_headers, session, host):
    client.put(url(host), json={}, headers=admin_headers)
    bad = client.post(url(host, "/approve"), json={"plan_hash": "0" * 64}, headers=admin_headers)
    assert bad.status_code == 409 and FakeAgent.puts == []
    ok = client.post(url(host, "/approve"), json={"plan_hash": GOLDEN_DEFAULT_HASH}, headers=admin_headers)
    assert ok.status_code == 200, ok.text
    assert ok.json()["approval"]["approved_by"] and ok.json()["approval"]["plan_hash"] == GOLDEN_DEFAULT_HASH
    spec = FakeAgent.puts[0]
    assert spec["enabled"] is True and spec["requires"] == CAPS
    assert spec["approval"]["plan_hash"] == GOLDEN_DEFAULT_HASH
    assert spec["settings"] == {"threads": 2, "port": 5335, "ipv6": "auto", "msg_cache_mib": 128, "rrset_cache_mib": 256}
    assert ui.plan_hash(spec["settings"], spec["verify"]) == spec["approval"]["plan_hash"]


def test_approval_goes_stale_when_the_host_changes(client, admin_headers, session, host):
    client.put(url(host), json={}, headers=admin_headers)
    client.post(url(host, "/approve"), json={"plan_hash": GOLDEN_DEFAULT_HASH}, headers=admin_headers)
    FakeAgent.puts.clear()
    FakeAgent.status = agent_status(mem=1024)     # a different machine answers: the approved caches no longer match the plan
    import asyncio
    session.expire_all()
    assert asyncio.run(ui.drive_server(session, session.get(Server, host.id))) == "approval_stale"
    assert FakeAgent.puts == [], "a spec was sent for a plan the operator did not approve"


def test_a_changed_request_clears_the_old_approval(client, admin_headers, session, host):
    client.put(url(host), json={}, headers=admin_headers)
    client.post(url(host, "/approve"), json={"plan_hash": GOLDEN_DEFAULT_HASH}, headers=admin_headers)
    session.expire_all()
    session.get(UnboundConfig, session.exec(select(UnboundConfig)).one().id)
    r = client.put(url(host), json={"threads": 1}, headers=admin_headers)
    assert r.json()["approval"] is None and r.json()["phase"] == "awaiting_approval"


# ------------------------------------------------------------------ refusals
def test_load_balancer_is_refused(client, admin_headers, session, zone):
    agent = make_agent(session, name="lb", address="10.0.0.9", zone=zone)
    agent.info = {"capabilities": CAPS}
    session.add(agent)
    session.commit()
    srv = make_server(session, "lb-server", zone, agent=agent)
    make_lb(session, "lb", zone, agent)
    r = client.put(url(srv), json={}, headers=admin_headers)
    assert r.status_code == 409 and "load balancer" in r.json()["detail"]
    assert FakeAgent.puts == [] and FakeAgent.gets == 0


def test_server_without_an_agent_is_refused(client, admin_headers, session, zone):
    srv = make_server(session, "plain", zone)
    assert client.put(url(srv), json={}, headers=admin_headers).status_code == 409


def test_older_agent_never_receives_a_spec_or_a_route(client, admin_headers, session, host):
    from app.models import Agent
    ag = session.get(Agent, host.agent_id)
    ag.info = {"agent_version": "0.5.0", "capabilities": []}
    session.add(ag)
    session.commit()
    body = client.put(url(host), json={}, headers=admin_headers).json()
    assert body["phase"] == "awaiting_capability" and body["capability"]["listed"] is False
    client.post(url(host, "/approve"), json={"plan_hash": GOLDEN_DEFAULT_HASH}, headers=admin_headers)
    assert FakeAgent.puts == [] and FakeAgent.gets == 0


# ------------------------------------------------------------------ ready is the agent's word
@pytest.mark.parametrize("status,phase", [
    (agent_status("installing", "unpacked"), "installing"),
    (agent_status("error", "started", "Unbound is installed and running on loopback but not verified yet: no outbound DNS"), "not_verified"),
    (agent_status("error", None, "installation failed and was rolled back", retry={"blocked": True}), "failed"),
    (agent_status("error", None, "dpkg lock busy"), "retrying"),
    (agent_status("ready", "started"), "installing"),     # 'ready' without the agent's own ready phase is not ready
])
def test_phases_never_say_ready_without_the_agents_proof(client, admin_headers, session, host, status, phase):
    client.put(url(host), json={}, headers=admin_headers)
    FakeAgent.status = status
    client.post(url(host, "/approve"), json={"plan_hash": GOLDEN_DEFAULT_HASH}, headers=admin_headers)
    body = client.get(url(host), headers=admin_headers).json()
    assert body["phase"] == phase and body["managed"] is False


def test_ready_marks_the_server_managed_and_stops_resending(client, admin_headers, session, host):
    client.put(url(host), json={}, headers=admin_headers)
    FakeAgent.status = agent_status("ready", "ready", _applies=True)
    client.post(url(host, "/approve"), json={"plan_hash": GOLDEN_DEFAULT_HASH}, headers=admin_headers)
    body = client.get(url(host), headers=admin_headers).json()
    assert body["phase"] == "ready" and body["managed"] is True
    n = len(FakeAgent.puts)
    import asyncio
    session.expire_all()
    assert asyncio.run(ui.drive_server(session, session.get(Server, host.id))) == "ready"
    assert len(FakeAgent.puts) == n, "steady state must not re-send"
    assert client.put(url(host), json={}, headers=admin_headers).status_code == 409, "no editing after installation in C2"
    assert session.exec(select(UnboundConfig)).one().state == "managed"


def test_unreachable_agent_keeps_the_phase(client, admin_headers, session, host):
    client.put(url(host), json={}, headers=admin_headers)
    FakeAgent.fail = AgentError("connection refused")
    import asyncio
    session.expire_all()
    asyncio.run(ui.drive_server(session, session.get(Server, host.id)))
    assert client.get(url(host), headers=admin_headers).json()["phase"] == "awaiting_approval"


# ------------------------------------------------------------------ authorization
def test_only_administrators_change_anything(client, admin_headers, editor_headers, viewer_headers, host):
    for h in (editor_headers, viewer_headers):
        assert client.put(url(host), json={}, headers=h).status_code == 403
        assert client.post(url(host, "/approve"), json={"plan_hash": GOLDEN_DEFAULT_HASH}, headers=h).status_code == 403
        assert client.delete(url(host), headers=h).status_code == 403
        assert client.post(url(host, "/retry"), headers=h).status_code == 403
    assert client.get(url(host), headers=viewer_headers).status_code == 200
    assert client.get(url(host)).status_code in (401, 403)


def test_zones_are_isolated(client, admin_headers, session, zone, host):
    from app.models import Zone
    z2 = Zone(name="other", slug="other")
    session.add(z2)
    session.commit()
    session.refresh(z2)
    other_agent = make_agent(session, name="o", address="10.0.0.12", zone=z2)
    other_agent.info = {"capabilities": CAPS}
    session.add(other_agent)
    session.commit()
    other = make_server(session, "other-dns", z2, agent=other_agent)
    client.put(url(host), json={}, headers=admin_headers)
    assert client.get(url(other), headers=admin_headers).json()["enabled"] is False
    assert session.exec(select(UnboundConfig).where(UnboundConfig.server_id == other.id)).first() is None


def test_cancel_before_the_host_is_touched(client, admin_headers, host):
    client.put(url(host), json={}, headers=admin_headers)
    assert client.delete(url(host), headers=admin_headers).json()["enabled"] is False


# ------------------------------------------------------------------ provisioning and operations
def test_provisioning_default_off_and_load_balancer_or_missing_adguard_refused(client, admin_headers):
    base = {"name": "n1", "roles": ["adguard"]}
    t = client.post("/api/provision/tokens", json=base, headers=admin_headers).json()
    assert t["unbound"] is None
    assert client.post("/api/provision/tokens", json={**base, "unbound": {"enabled": False, "port": 53}}, headers=admin_headers).json()["unbound"] is None
    assert client.post("/api/provision/tokens", json={"name": "n2", "roles": ["dnsdist"], "zone_id": None, "unbound": {"enabled": True}}, headers=admin_headers).status_code == 400
    assert client.post("/api/provision/tokens", json={**base, "unbound": {"enabled": True, "port": 53}}, headers=admin_headers).status_code == 400
    ok = client.post("/api/provision/tokens", json={**base, "unbound": {"enabled": True, "threads": 1}}, headers=admin_headers)
    assert ok.status_code == 200 and ok.json()["unbound"] == {"enabled": True, "settings": {"threads": 1}}


def test_active_operations_show_the_installation_without_inventing_progress(client, admin_headers, session, host):
    client.put(url(host), json={}, headers=admin_headers)
    ops = client.get("/api/encrypted-dns/operations", headers=admin_headers).json()["operations"]
    op = [o for o in ops if o["type"] == "unbound_install"][0]
    assert op["state"] == "waiting" and op["progress"]["done"] == 1 and op["server"] == "fresh-dns"
    FakeAgent.status = agent_status("installing", "unpacked")
    client.post(url(host, "/approve"), json={"plan_hash": GOLDEN_DEFAULT_HASH}, headers=admin_headers)
    op = [o for o in client.get("/api/encrypted-dns/operations", headers=admin_headers).json()["operations"] if o["type"] == "unbound_install"][0]
    assert op["state"] == "provisioning" and op["progress"]["current"] == "configured"
    FakeAgent.status = agent_status("ready", "ready", _applies=True)
    import asyncio
    session.expire_all()
    asyncio.run(ui.drive_server(session, session.get(Server, host.id)))
    assert not [o for o in client.get("/api/encrypted-dns/operations", headers=admin_headers).json()["operations"] if o["type"] == "unbound_install"]


def test_discovery_of_our_own_installation_stays_managed(session, host):
    from app import unbound
    cfg = UnboundConfig(server_id=host.id, managed=True, state="managed")
    session.add(cfg)
    session.commit()
    unbound._record(session, host, ok=True, state="discovered_unmanaged", reason="x", actor="t", payload={"discovery_hash": "h"})
    assert session.exec(select(UnboundConfig)).one().state == "managed"


# ------------------------------------------------------------------ upgrade path: databases created before C2
def test_columns_are_added_to_a_database_from_before_c2(tmp_path, monkeypatch):
    from sqlalchemy import create_engine, inspect, text
    from app import database
    eng = create_engine(f"sqlite:///{tmp_path}/old.db")
    with eng.begin() as c:
        c.execute(text("CREATE TABLE provisioningtoken (id INTEGER PRIMARY KEY, token TEXT)"))
        c.execute(text("CREATE TABLE unboundconfig (id INTEGER PRIMARY KEY, server_id INTEGER)"))
    monkeypatch.setattr(database, "engine", eng)
    database._ensure_columns()
    insp = inspect(eng)
    assert "unbound" in {c["name"] for c in insp.get_columns("provisioningtoken")}
    assert "install" in {c["name"] for c in insp.get_columns("unboundconfig")}


def test_an_unqualified_platform_cannot_be_approved(client, admin_headers, session, host):
    client.put(url(host), json={}, headers=admin_headers)
    FakeAgent.status = agent_status(platform={"id": "debian", "version": "11", "arch": "amd64", "pretty": "Debian 11", "managed_install_supported": False})
    session.expire_all()
    import asyncio
    asyncio.run(ui.drive_server(session, session.get(Server, host.id)))
    r = client.post(url(host, "/approve"), json={"plan_hash": GOLDEN_DEFAULT_HASH}, headers=admin_headers)
    assert r.status_code == 409 and "not qualified" in r.json()["detail"]
    assert FakeAgent.puts == []

def test_c4_r1_installed_drift_is_not_a_retry_and_does_not_weaken_readiness():
    report = fresh_report(False, checks=[
        {"id": "config_valid", "status": "passed"},
        {"id": "configuration_ownership", "status": "failed"},
    ])
    st = agent_status("error", "ready", desired_hash="spec", applied_hash="spec", report=report)
    st["install"]["plan_hash"] = "plan"
    approval = {"plan_hash": "plan"}
    assert ui.phase_of(st, approval, "spec")[0] == "configuration_drift"
    assert ui.phase_of(st, {"plan_hash": "other"}, "spec")[0] != "configuration_drift"
    assert ui.phase_of(st, approval, "other")[0] != "configuration_drift"
    assert ui.phase_of({**st, "report": {**report, "unsafe": "unexpected socket"}}, approval, "spec")[0] != "configuration_drift"
    mixed = {**report, "checks": [*report["checks"], {"id": "config_valid", "status": "failed"}]}
    assert ui.phase_of({**st, "report": mixed}, approval, "spec")[0] != "configuration_drift"
    assert ui.phase_of({**st, "report": {**report, "checked_at": "2000-01-01T00:00:00Z"}}, approval, "spec")[0] != "configuration_drift"
