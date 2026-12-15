"""R6.2.4: AdGuard Home administration access (direct per backend, and through the VIP).

These drive the production code: validation, the per-host ``admin_access`` specification (``agent_spec``), the
state the page shows from what agents report (``server_view`` / ``zone_view``), the reconcile step
(``_provision_admin_access``) and the HTTP API. The manager-built specifications are also exported
(``MANAGER_SPEC_EXPORT``) so CI can hand them to the REAL agent decoder (.github/scripts/agent_decode_check.sh).
"""
from __future__ import annotations

import asyncio
import json
import os
from datetime import datetime, timedelta, timezone

import pytest
from sqlmodel import select

from app import hosts, management
from app.agent_client import AgentError
from app.database import engine
from app.models import Agent, EncryptedZoneConfig, Server, SyncStatus
from sqlmodel import Session
from tests.test_hosts import make_agent, make_lb, make_server
from tests.test_legacy_spec_golden import zone_with

CAPS = ["ipvs.services.v1", "admin-access.v1"]


def export(name, spec):
    d = os.environ.get("MANAGER_SPEC_EXPORT")
    if d and spec is not None:
        # a subdirectory: the R6.2.3 keepalived decode test reads every *.json directly inside the export directory
        d = os.path.join(d, "admin")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, f"{name}.json"), "w") as fh:
            json.dump(spec, fh, sort_keys=True)


def topology(session, zone, *, backends=1):
    """TEST-like zone: one director (192.0.2.10), `backends` backends (192.0.2.20, .21), dual-stack VIPs."""
    zone_with(session, zone, vip="192.0.2.53/24", vip6="2001:db8:0:1::53/64")
    d_agent = make_agent(session, "lb-host", "192.0.2.10", zone)
    d_agent.status = SyncStatus.online
    d_agent.info = {"capabilities": CAPS, "desired_hashes": {"admin_access": None}}
    session.add(d_agent)
    lb = make_lb(session, "lb-a", zone, d_agent, mode=hosts.LbMode.ipvs, vrrp_priority=150, vip_interface="eth0")
    servers = []
    for i in range(backends):
        a = make_agent(session, f"dns-host-{i}", f"192.0.2.{20 + i}", zone)
        a.status = SyncStatus.online
        a.info = {"capabilities": CAPS, "desired_hashes": {"admin_access": None}, "ipv6_addresses": [f"2001:db8:0:1::{11 + i}"]}
        session.add(a)
        s = make_server(session, f"dns-{i}", zone, a)
        servers.append((a, s))
    session.commit()
    return d_agent, lb, servers


def set_lan(session, s, *, port=8088, scheme="http", trusted=("192.0.2.0/24", "2001:db8:0:1::/64"), enabled=True):
    s.mgmt_lan_enabled, s.mgmt_lan_port, s.mgmt_lan_scheme, s.mgmt_lan_trusted = enabled, port, scheme, list(trusted)
    session.add(s)
    session.commit()


def set_vip(session, zone, sel, *, port=8099, hop=8098, trusted=("192.0.2.0/24", "2001:db8:0:1::/64"), failover=False, enabled=True):
    zone.mgmt_vip_enabled, zone.mgmt_vip_port, zone.mgmt_hop_port = enabled, port, hop
    zone.mgmt_vip_server_id, zone.mgmt_vip_failover, zone.mgmt_vip_trusted = sel.id, failover, list(trusted)
    session.add(zone)
    session.commit()


def names(spec):
    return {x["name"]: x for x in (spec or {}).get("listeners", [])}


# ------------------------------------------------------------------ defaults and upgrade preservation
def test_nothing_is_exposed_by_default_and_the_legacy_setting_is_untouched(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    assert management.agent_spec(session, a) is None and management.agent_spec(session, d_agent) is None
    assert s.mgmt_lan_enabled is False and zone.mgmt_vip_enabled is False
    assert management.server_view(session, s)["state"] == "off"
    assert management.zone_view(session, zone)["state"] == "off"
    s.expose_web_ui, s.web_port = True, 3000          # an existing, working "publish the web UI" setting
    session.add(s)
    session.commit()
    set_lan(session, s, enabled=False)
    assert s.expose_web_ui is True, "turning the new feature off must not alter the existing one"
    assert hosts.adguard_spec(s, colocated=False, password="x", ipvs=False)["web_bind"] == "0.0.0.0"


def test_new_columns_exist_on_an_upgraded_database_and_default_to_off(session, zone):
    from sqlalchemy import inspect
    insp = inspect(engine)
    for table, cols in {"server": {"mgmt_lan_enabled", "mgmt_lan_port", "mgmt_lan_scheme", "mgmt_lan_trusted"},
                        "zone": {"mgmt_vip_enabled", "mgmt_vip_port", "mgmt_hop_port", "mgmt_vip_server_id", "mgmt_vip_failover", "mgmt_vip_trusted"},
                        "agent": {"admin_state"}}.items():
        assert cols <= {c["name"] for c in insp.get_columns(table)}, table


# ------------------------------------------------------------------ the four combinations
def test_direct_off_vip_off(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    set_lan(session, s, enabled=False)
    set_vip(session, zone, s, enabled=False)
    assert management.agent_spec(session, a) is None and management.agent_spec(session, d_agent) is None


def test_direct_on_vip_off_gives_lan_listeners_on_the_backend_only(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    set_lan(session, s)
    b = management.agent_spec(session, a)
    export("direct-only-backend", b)
    assert set(names(b)) == {"lan-v4", "lan-v6"}
    v4, v6 = names(b)["lan-v4"], names(b)["lan-v6"]
    assert (v4["bind"], v4["port"], v4["kind"], v4["scheme"]) == ("192.0.2.20", 8088, "direct", "http")
    assert v4["trusted"] == ["192.0.2.0/24"] and v4["upstream"] == "127.0.0.1:3000"
    assert (v6["bind"], v6["trusted"]) == ("2001:db8:0:1::11", ["2001:db8:0:1::/64"])
    assert management.agent_spec(session, d_agent) is None, "no VIP listener when VIP management is off"


def test_direct_off_vip_on_exposes_no_operator_listener_on_the_backend(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    set_vip(session, zone, s)
    b, d = management.agent_spec(session, a), management.agent_spec(session, d_agent)
    export("vip-only-backend", b)
    export("vip-only-director", d)
    assert set(names(b)) == {"hop-v4"}, "the backend serves only the internal hop, no operator-facing listener"
    hop = names(b)["hop-v4"]
    assert hop["trusted"] == ["192.0.2.10/32"], "the hop trusts the director's own address and nothing else"
    assert hop["port"] == 8098 and hop["bind"] == "192.0.2.20" and hop["upstream"] == "127.0.0.1:3000"
    assert set(names(d)) == {"vip-v4", "vip-v6"}
    for n, vip in (("vip-v4", "192.0.2.53"), ("vip-v6", "2001:db8:0:1::53")):
        lis = names(d)[n]
        assert (lis["kind"], lis["bind"], lis["port"], lis["scheme"]) == ("vip", vip, 8099, "http")
        assert lis["upstream"] == "192.0.2.20:8098" and lis["upstream_source"] == "192.0.2.10"


def test_both_on_keeps_the_two_backend_listeners_apart(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    set_lan(session, s)
    set_vip(session, zone, s)
    b = names(management.agent_spec(session, a))
    export("both-backend", management.agent_spec(session, a))
    assert set(b) == {"lan-v4", "lan-v6", "hop-v4"}
    assert b["lan-v4"]["port"] != b["hop-v4"]["port"]
    assert b["lan-v4"]["trusted"] != b["hop-v4"]["trusted"], "a director is never trusted as an operator network, nor the reverse"
    export("both-director", management.agent_spec(session, d_agent))
    # independence: turning the VIP off leaves direct working, and the reverse
    set_vip(session, zone, s, enabled=False)
    assert set(names(management.agent_spec(session, a))) == {"lan-v4", "lan-v6"} and management.agent_spec(session, d_agent) is None
    set_vip(session, zone, s)
    set_lan(session, s, enabled=False)
    assert set(names(management.agent_spec(session, a))) == {"hop-v4"} and "vip-v4" in names(management.agent_spec(session, d_agent))


def test_a_trusted_family_without_networks_gets_no_listener(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    set_lan(session, s, trusted=("192.0.2.0/24",))
    assert set(names(management.agent_spec(session, a))) == {"lan-v4"}, "no IPv6 network trusted: no IPv6 listener at all"
    set_vip(session, zone, s, trusted=("2001:db8:0:1::/64",))
    export("v6-only-director", management.agent_spec(session, d_agent))
    d = names(management.agent_spec(session, d_agent))
    assert set(d) == {"vip-v6"}


def test_a_disabled_server_or_a_stopped_director_publishes_nothing(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    set_lan(session, s)
    s.enabled = False
    session.add(s)
    session.commit()
    assert management.agent_spec(session, a) is None
    set_vip(session, zone, s)
    lb.enabled = False
    session.add(lb)
    session.commit()
    assert management.agent_spec(session, d_agent) is None


# ------------------------------------------------------------------ validation
@pytest.mark.parametrize("port,why", [(53, "reserved"), (443, "reserved"), (853, "reserved"), (3000, "reserved"), (8443, "reserved"), (22, "reserved"),
                                      (80, "reserved"), (81, "between"), (65536, "between"), (0, "between"), (None, "between")])
def test_reserved_and_out_of_range_ports_are_refused(session, zone, port, why):
    d_agent, lb, [(a, s)] = topology(session, zone)
    with pytest.raises(management.ManagementError, match=why):
        management.validate_server(session, s, enabled=True, port=port, scheme="http", trusted=["192.0.2.0/24"])


def test_trusted_networks_are_mandatory_and_never_everyone(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    for bad in ([], ["0.0.0.0/0"], ["::/0"], ["nonsense"], ["192.0.2.1/33"]):
        with pytest.raises(management.ManagementError):
            management.validate_server(session, s, enabled=True, port=8088, scheme="http", trusted=bad)
    assert management.parse_trusted(["192.0.2.5/24", " 192.0.2.0/24 ", "2001:db8::/32"]) == ["192.0.2.0/24", "2001:db8::/32"]


def test_scheme_must_be_http_or_https(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    with pytest.raises(management.ManagementError, match="scheme"):
        management.validate_server(session, s, enabled=True, port=8088, scheme="ftp", trusted=["192.0.2.0/24"])
    assert management.validate_server(session, s, enabled=True, port=8088, scheme="HTTPS", trusted=["192.0.2.0/24"])[1] == "https"


def test_port_conflicts_with_the_host_are_named(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone, backends=1)
    other = make_server(session, "dns-extra", zone, a)
    other.web_port = 8123
    session.add(other)
    session.commit()
    with pytest.raises(management.ManagementError, match="web port of dns-extra"):
        management.validate_server(session, s, enabled=True, port=8123, scheme="http", trusted=["192.0.2.0/24"])
    s.expose_web_ui, s.web_port = True, 3000
    session.add(s)
    session.commit()
    s.web_port = 9100     # the legacy published UI listens here
    with pytest.raises(management.ManagementError, match="publish the web UI"):
        management.validate_server(session, s, enabled=True, port=9100, scheme="http", trusted=["192.0.2.0/24"])
    session.add(EncryptedZoneConfig(zone_id=zone.id, protocol="dot", enabled=True, service_hostname="dns.example.net", port=9300))
    session.commit()
    with pytest.raises(management.ManagementError, match="DOT of this zone"):
        management.validate_server(session, s, enabled=True, port=9300, scheme="http", trusted=["192.0.2.0/24"])


def test_two_servers_on_one_host_cannot_share_a_management_port(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    other = make_server(session, "dns-extra", zone, a)
    set_lan(session, other, port=8088)
    with pytest.raises(management.ManagementError, match="management port of dns-extra"):
        management.validate_server(session, s, enabled=True, port=8088, scheme="http", trusted=["192.0.2.0/24"])


def test_zone_validation(session, zone):
    d_agent, lb, [(a, s), _second] = topology(session, zone, backends=2)
    ok = dict(enabled=True, port=8099, hop_port=8098, server_id=s.id, trusted=["192.0.2.0/24"])
    assert management.validate_zone(session, zone, **ok)[2] == s.id
    for over, why in ((dict(port=443), "reserved"), (dict(hop_port=3000), "reserved"), (dict(hop_port=8099), "must differ"),
                      (dict(server_id=None), "Select the backend"), (dict(server_id=99999), "Select the backend"),
                      (dict(trusted=[]), "trusted network"), (dict(trusted=["0.0.0.0/0"]), "every address")):
        with pytest.raises(management.ManagementError, match=why):
            management.validate_zone(session, zone, **{**ok, **over})
    zone.vip = zone.vip6 = None
    with pytest.raises(management.ManagementError, match="no VIP"):
        management.validate_zone(session, zone, **ok)


def test_a_zone_port_clash_with_an_encrypted_protocol_is_refused(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    session.add(EncryptedZoneConfig(zone_id=zone.id, protocol="doh", enabled=True, service_hostname="dns.example.net", port=8099))
    session.commit()
    with pytest.raises(management.ManagementError, match="DOH of this zone"):
        management.validate_zone(session, zone, enabled=True, port=8099, hop_port=8098, server_id=s.id, trusted=["192.0.2.0/24"])


# ------------------------------------------------------------------ backend selection and controlled failover
def test_the_vip_targets_the_selected_backend_and_does_not_round_robin(session, zone):
    d_agent, lb, [(a0, s0), (a1, s1)] = topology(session, zone, backends=2)
    set_vip(session, zone, s1)
    assert management.effective_backend(session, zone) == (s1, "selected")
    d = names(management.agent_spec(session, d_agent))
    assert d["vip-v4"]["upstream"] == "192.0.2.21:8098"
    assert management.agent_spec(session, a0) is None, "the non-selected backend gets no internal listener"
    assert set(names(management.agent_spec(session, a1))) == {"hop-v4"}


def test_without_failover_an_offline_target_stays_the_target_and_is_reported(session, zone):
    d_agent, lb, [(a0, s0), (a1, s1)] = topology(session, zone, backends=2)
    set_vip(session, zone, s0, failover=False)
    a0.status = SyncStatus.offline
    session.add(a0)
    session.commit()
    assert management.effective_backend(session, zone)[0].id == s0.id
    assert "no other backend" in management.effective_backend(session, zone)[1] or management.effective_backend(session, zone)[1] == "selected"
    assert names(management.agent_spec(session, d_agent))["vip-v4"]["upstream"].startswith("192.0.2.20:")


def test_controlled_failover_moves_the_target_and_back(session, zone):
    d_agent, lb, [(a0, s0), (a1, s1)] = topology(session, zone, backends=2)
    set_vip(session, zone, s0, failover=True)
    a0.status = SyncStatus.offline
    session.add(a0)
    session.commit()
    eff, why = management.effective_backend(session, zone)
    assert eff.id == s1.id and "failed over from dns-0" in why
    assert names(management.agent_spec(session, d_agent))["vip-v4"]["upstream"] == "192.0.2.21:8098"
    assert set(names(management.agent_spec(session, a1))) == {"hop-v4"} and management.agent_spec(session, a0) is None
    zv = management.zone_view(session, zone)
    assert zv["target"]["name"] == "dns-1" and "failed over" in zv["target"]["why"]
    a0.status = SyncStatus.online
    session.add(a0)
    session.commit()
    assert management.effective_backend(session, zone)[0].id == s0.id, "back to the operator's selection once it is available again"


def test_failover_needs_the_operator_to_have_asked_for_it(session, zone):
    d_agent, lb, [(a0, s0), (a1, s1)] = topology(session, zone, backends=2)
    set_vip(session, zone, s0, failover=False)
    a0.status = SyncStatus.offline
    session.add(a0)
    session.commit()
    assert management.effective_backend(session, zone)[0].id == s0.id


# ------------------------------------------------------------------ what the page shows: reported state only
def report(agent, listeners, *, state="ready", age=5, message=None, caps=True):
    agent.admin_state = {"status": {"state": state, "message": message, "listeners": listeners},
                         "collected_at": (datetime.now(timezone.utc) - timedelta(seconds=age)).isoformat()}
    if not caps:
        agent.info = {"capabilities": ["ipvs.services.v1"], "desired_hashes": {}}


def lst(name, **kw):
    return {"name": name, "state": "listening", "upstream_reachable": True, **kw}


def test_ready_only_when_the_agent_reports_the_listeners_listening(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    set_lan(session, s)
    assert management.server_view(session, s)["state"] == "unknown", "never reported: unknown, not ready"
    report(a, [lst("lan-v4"), lst("lan-v6")])
    session.add(a)
    session.commit()
    v = management.server_view(session, s)
    assert v["state"] == "ready" and v["reason"] is None
    assert {(e["family"], e["url"], e["listening"]) for e in v["endpoints"]} == {
        (4, "http://192.0.2.20:8088", True), (6, "http://[2001:db8:0:1::11]:8088", True)}


def test_stale_reports_are_unknown_never_ready(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    set_lan(session, s)
    report(a, [lst("lan-v4"), lst("lan-v6")], age=management.MAX_AGE_SECONDS + 60)
    session.add(a)
    session.commit()
    v = management.server_view(session, s)
    assert v["state"] == "unknown" and v["observed"]["stale"] is True
    assert all(e["listening"] is False for e in v["endpoints"]), "a stale 'listening' is not shown as listening"


def test_failures_carry_the_agents_exact_reason(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    set_lan(session, s)
    report(a, [{"name": "lan-v4", "state": "failed", "error": "cannot listen on 192.0.2.20:8088: address already in use"}, lst("lan-v6")], state="error")
    session.add(a)
    session.commit()
    v = management.server_view(session, s)
    assert v["state"] == "failed" and "address already in use" in v["reason"]
    report(a, [lst("lan-v4", upstream_reachable=False), lst("lan-v6")])
    session.add(a)
    session.commit()
    assert "does not answer" in management.server_view(session, s)["reason"]


def test_an_agent_that_cannot_do_it_is_blocked_with_the_instruction(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    set_lan(session, s)
    a.info = {"capabilities": ["ipvs.services.v1"], "desired_hashes": {}}
    session.add(a)
    session.commit()
    v = management.server_view(session, s)
    assert v["state"] == "blocked" and "update it first" in v["reason"] and v["agent_capable"] is False


def test_vip_state_combines_directors_and_the_target_backend(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    set_vip(session, zone, s)
    zv = management.zone_view(session, zone)
    assert zv["state"] == "unknown" and zv["enabled"] is True
    report(d_agent, [lst("vip-v4"), lst("vip-v6")])
    session.add(d_agent)
    session.commit()
    assert management.zone_view(session, zone)["state"] == "unknown", "the backend hop has not reported yet"
    report(a, [lst("hop-v4")])
    session.add(a)
    session.commit()
    zv = management.zone_view(session, zone)
    assert zv["state"] == "ready"
    assert {e["url"] for e in zv["endpoints"]} == {"http://192.0.2.53:8099", "http://[2001:db8:0:1::53]:8099"}
    assert zv["target"]["name"] == "dns-0" and zv["scheme"] == "http"
    assert any("sign in again" in n for n in zv["notes"]) and any("target backend only" in n for n in zv["notes"])
    report(a, [{"name": "hop-v4", "state": "failed", "error": "boom"}], state="error")
    session.add(a)
    session.commit()
    assert management.zone_view(session, zone)["state"] == "failed"


# ------------------------------------------------------------------ the reconcile step
class Fake:
    puts: list = []
    roles: dict = {}
    fail_put = None

    def __init__(self, url, **kw):
        pass

    async def put_role(self, role, spec):
        if role == "admin-access" and Fake.fail_put:
            raise Fake.fail_put
        Fake.puts.append((role, spec))
        return {"accepted": True}

    async def get_role(self, role):
        if role not in Fake.roles:
            raise AgentError("404", status_code=404)
        return Fake.roles[role]


def outcome(info):
    return hosts.AgentOutcome(agent_id=1, name="x", status=SyncStatus.unknown, info=info)


def plan(spec):
    return hosts.AgentPlan(agent_id=1, name="x", url="https://x", cert_pem="x", cert_not_after=None, admin_access=spec)


def run(spec, info, desired):
    Fake.puts, Fake.roles, Fake.fail_put = [], {"admin-access": {"state": "ready", "listeners": []}}, None
    out = outcome(info)
    asyncio.run(hosts._provision_admin_access(Fake("u"), plan(spec), out, desired))
    return out


SPEC = {"enabled": True, "listeners": [{"name": "lan-v4"}]}
INFO = {"capabilities": CAPS, "desired_hashes": {"admin_access": None}}


def test_the_spec_is_sent_once_and_the_reported_status_recorded():
    out = run(SPEC, INFO, {})
    assert Fake.puts == [("admin-access", SPEC)] and out.admin_status["state"] == "ready"
    out = run(SPEC, INFO, {"admin_access": hosts.spec_hash(SPEC)})
    assert Fake.puts == [] and out.admin_status is not None, "an unchanged spec is not re-sent, the status is still read"


def test_nothing_is_sent_to_an_agent_without_the_capability_or_when_nothing_is_wanted():
    assert run(SPEC, {"capabilities": ["ipvs.services.v1"], "desired_hashes": {}}, {}).admin_status is None and Fake.puts == []
    assert run(None, INFO, {}).admin_status is None and Fake.puts == []


def test_a_spec_no_longer_wanted_is_stood_down_on_a_host_that_holds_one():
    run(None, INFO, {"admin_access": "abc"})
    assert Fake.puts == [("admin-access", management.DISABLED)]


def test_a_refused_spec_is_recorded_and_never_raises():
    Fake.puts, Fake.roles = [], {}
    Fake.fail_put = AgentError("PUT /v1/admin-access -> HTTP 422: lan-v4: port 53 is reserved for DNS", status_code=422)
    out = outcome(INFO)
    asyncio.run(hosts._provision_admin_access(Fake("u"), plan(SPEC), out, {}))
    assert out.admin_status["state"] == "error" and "reserved for DNS" in out.admin_status["message"]
    assert out.status == SyncStatus.unknown, "a management failure does not mark the host failed"


def test_the_agent_plan_carries_the_spec_and_the_admin_state_is_recorded(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    set_lan(session, s)
    p = hosts._agent_plan(session, a.id)
    assert set(names(p.admin_access)) == {"lan-v4", "lan-v6"}
    assert hosts._agent_plan(session, d_agent.id).admin_access is None
    out = hosts.AgentOutcome(agent_id=a.id, name=a.name, status=SyncStatus.online, info=a.info, admin_status={"state": "ready", "listeners": [lst("lan-v4")]})
    hosts._record_agent(out)
    with Session(engine) as fresh:
        got = fresh.get(Agent, a.id)
        assert got.admin_state["status"]["listeners"][0]["name"] == "lan-v4" and got.admin_state["collected_at"]


# ------------------------------------------------------------------ the API
BASE = "/api/management"


def test_api_permissions(client, session, zone, viewer_headers, editor_headers):
    d_agent, lb, [(a, s)] = topology(session, zone)
    assert client.get(f"{BASE}/zones/{zone.id}").status_code == 401
    assert client.put(f"{BASE}/servers/{s.id}", json={}).status_code == 401
    assert client.get(f"{BASE}/zones/{zone.id}", headers=viewer_headers).status_code == 200
    body = {"enabled": True, "port": 8088, "scheme": "http", "trusted": ["192.0.2.0/24"]}
    assert client.put(f"{BASE}/servers/{s.id}", json=body, headers=viewer_headers).status_code == 403
    zbody = {"enabled": True, "port": 8099, "hop_port": 8098, "server_id": s.id, "trusted": ["192.0.2.0/24"]}
    assert client.put(f"{BASE}/zones/{zone.id}", json=zbody, headers=viewer_headers).status_code == 403
    assert client.put(f"{BASE}/servers/{s.id}", json=body, headers=editor_headers).status_code == 200


def test_api_roundtrip_defaults_and_validation(client, session, zone, admin_headers):
    d_agent, lb, [(a, s)] = topology(session, zone)
    v = client.get(f"{BASE}/zones/{zone.id}", headers=admin_headers).json()
    assert v["servers"][0]["enabled"] is False and v["vip"]["enabled"] is False
    r = client.put(f"{BASE}/servers/{s.id}", json={"enabled": True, "port": 53, "scheme": "http", "trusted": ["192.0.2.0/24"]}, headers=admin_headers)
    assert r.status_code == 422 and "reserved" in r.json()["detail"]
    r = client.put(f"{BASE}/servers/{s.id}", json={"enabled": True, "port": 8088, "scheme": "http", "trusted": []}, headers=admin_headers)
    assert r.status_code == 422 and "trusted network" in r.json()["detail"]
    r = client.put(f"{BASE}/servers/{s.id}", json={"enabled": True, "port": 8088, "scheme": "http", "trusted": ["192.0.2.0/24"]}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["enabled"] is True and r.json()["endpoints"][0]["url"] == "http://192.0.2.20:8088"
    assert r.json()["state"] == "unknown", "saved, not yet reported by the agent: never 'ready'"
    session.expire_all()
    assert session.get(Server, s.id).mgmt_lan_port == 8088
    r = client.put(f"{BASE}/zones/{zone.id}", json={"enabled": True, "port": 8099, "hop_port": 8098, "server_id": s.id, "failover": True, "trusted": ["192.0.2.0/24"]}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["target"]["name"] == "dns-0" and r.json()["failover"] is True
    r = client.put(f"{BASE}/zones/{zone.id}", json={"enabled": False}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["state"] == "off"
    assert client.get(f"{BASE}/zones/99999", headers=admin_headers).status_code == 404
    assert client.put(f"{BASE}/servers/99999", json={}, headers=admin_headers).status_code == 404


def test_the_encrypted_dns_status_carries_the_management_view_and_no_secrets(client, session, zone, admin_headers):
    d_agent, lb, [(a, s)] = topology(session, zone)
    set_lan(session, s)
    st = client.get(f"/api/encrypted-dns/zones/{zone.id}", headers=admin_headers).json()
    assert st["management"]["enabled"] is False and st["backends"][0]["management"]["enabled"] is True
    assert st["backends"][0]["management"]["endpoints"][0]["url"] == "http://192.0.2.20:8088"
    text = json.dumps(st).lower()
    assert "password" not in text and "private" not in text


def test_changes_are_audited(client, session, zone, admin_headers):
    from app.models import AuditEntry
    d_agent, lb, [(a, s)] = topology(session, zone)
    client.put(f"{BASE}/servers/{s.id}", json={"enabled": True, "port": 8088, "scheme": "http", "trusted": ["192.0.2.0/24"]}, headers=admin_headers)
    with Session(engine) as fresh:
        assert any(e.action == "management.server" and "port=8088" in e.detail for e in fresh.exec(select(AuditEntry)).all())


# ---- upgrade from a database that predates R6.2.4 --------------------------------------------------------------

def test_upgrade_from_an_old_schema_adds_the_columns_off_and_keeps_existing_exposure(tmp_path, monkeypatch):
    """A real old-shaped SQLite database (no management columns) is opened by the new code: the columns appear, the
    existing rows and their legacy web-UI exposure are untouched, and nothing new is switched on."""
    import sqlalchemy as sa
    from app import database

    eng = sa.create_engine(f"sqlite:///{tmp_path}/old.db")
    with eng.begin() as c:
        c.execute(sa.text('CREATE TABLE "zone" (id INTEGER PRIMARY KEY, name TEXT, slug TEXT)'))
        c.execute(sa.text('CREATE TABLE "server" (id INTEGER PRIMARY KEY, name TEXT, expose_web_ui BOOLEAN, web_port INTEGER)'))
        c.execute(sa.text('CREATE TABLE "agent" (id INTEGER PRIMARY KEY, name TEXT)'))
        c.execute(sa.text("INSERT INTO zone (id, name, slug) VALUES (1, 'old', 'old')"))
        c.execute(sa.text("INSERT INTO server (id, name, expose_web_ui, web_port) VALUES (1, 'old-dns', 1, 8080)"))
        c.execute(sa.text("INSERT INTO agent (id, name) VALUES (1, 'old-host')"))
    monkeypatch.setattr(database, "engine", eng)

    database._ensure_columns()
    database._ensure_columns()          # a second start is a no-op, never an error

    insp = sa.inspect(eng)
    assert {"mgmt_lan_enabled", "mgmt_lan_port", "mgmt_lan_scheme", "mgmt_lan_trusted"} <= {c["name"] for c in insp.get_columns("server")}
    assert {"mgmt_vip_enabled", "mgmt_vip_port", "mgmt_hop_port", "mgmt_vip_server_id", "mgmt_vip_failover", "mgmt_vip_trusted"} <= {c["name"] for c in insp.get_columns("zone")}
    assert "admin_state" in {c["name"] for c in insp.get_columns("agent")}
    with eng.connect() as c:
        s = c.execute(sa.text("SELECT name, expose_web_ui, web_port, mgmt_lan_enabled, mgmt_lan_port, mgmt_lan_scheme, mgmt_lan_trusted FROM server")).one()
        z = c.execute(sa.text("SELECT name, mgmt_vip_enabled, mgmt_vip_port, mgmt_vip_failover FROM zone")).one()
        a = c.execute(sa.text("SELECT name, admin_state FROM agent")).one()
    assert (s[0], s[1], s[2]) == ("old-dns", 1, 8080), "the existing web-UI publication is preserved exactly"
    assert not s[3] and s[4] is None and s[5] == "http" and s[6] is None, "new direct management is off"
    assert z[0] == "old" and not z[1] and z[2] is None and not z[3], "new VIP management is off"
    assert a[0] == "old-host" and a[1] is None
