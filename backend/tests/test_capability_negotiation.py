"""Capability negotiation between the control plane and the agents.

The explicit service model must only ever reach an agent that says it can apply
it, and an accepted spec must never be mistaken for an applied one. Nothing in
the product can enable the model yet; these tests drive it through the same
reconcile code the product uses.
"""
from __future__ import annotations

import asyncio

import pytest

from app import capabilities as caps
from app import hosts
from app.models import SyncStatus
from tests.test_hosts import make_agent, make_lb
from tests.test_legacy_spec_golden import ipvs_lb, zone_with

DNS_ONLY = [
    {"id": "dns-udp", "kind": "dns", "proto": "udp", "port": 53},
    {"id": "dns-tcp", "kind": "dns", "proto": "tcp", "port": 53},
]
NEW = {"agent_version": "9.9.9", "capabilities": [caps.CAP_IPVS_SERVICES]}
OLD = {"agent_version": "0.4.0"}                 # no capabilities key at all
OLD_BUT_NEWER_VERSION = {"agent_version": "99.0.0"}  # version is never proof


# ----------------------------------------------------------------- pure rules
def test_requirements_are_declared_or_derived():
    assert caps.spec_requirements(None) == set()
    assert caps.spec_requirements({"ipvs": {"ports": [53]}}) == set()
    assert caps.spec_requirements({"ipvs": {"services": []}}) == {caps.CAP_IPVS_SERVICES}
    assert caps.spec_requirements({"requires": ["x.v1"]}) == {"x.v1"}


@pytest.mark.parametrize("info", [None, {}, OLD, OLD_BUT_NEWER_VERSION, {"capabilities": None}, {"capabilities": "ipvs.services.v1"}])
def test_missing_or_malformed_capabilities_mean_unsupported(info):
    assert caps.agent_capabilities(info) == set()
    assert caps.missing_capabilities({"ipvs": {"services": []}}, info) == [caps.CAP_IPVS_SERVICES]


def test_legacy_spec_needs_nothing_from_any_agent():
    spec = {"ipvs": {"ports": [53], "protocols": ["udp", "tcp"]}}
    assert caps.missing_capabilities(spec, None) == []
    assert caps.zone_blockers(spec, [caps.PeerAgent("b", False, None)]) == []
    assert caps.services_applied(spec, {"state": "ready"}) == (True, None)


def test_zone_blockers_treat_unreachable_and_unknown_as_incapable():
    spec = {"ipvs": {"services": []}}
    peers = [caps.PeerAgent("ok", True, NEW), caps.PeerAgent("down", False, NEW),
             caps.PeerAgent("old", True, OLD), caps.PeerAgent("never-seen", True, None)]
    out = caps.zone_blockers(spec, peers)
    assert len(out) == 3 and not any(o.startswith("ok:") for o in out)


def test_services_applied_needs_the_echo():
    spec = {"ipvs": {"services": DNS_ONLY + [{"id": "off", "kind": "dns", "proto": "udp", "port": 53, "enabled": False}]}}
    assert caps.expected_service_ids(spec) == ["dns-tcp", "dns-udp"]
    ok = {"service_model": "explicit", "applied_services": ["dns-udp", "dns-tcp"]}
    assert caps.services_applied(spec, ok)[0] is True
    assert caps.services_applied(spec, {"state": "ready"})[0] is False                         # old agent
    assert caps.services_applied(spec, {"service_model": "explicit", "applied_services": []})[0] is False
    assert caps.services_applied(spec, {"service_model": "explicit", "applied_services": ["dns-udp"]})[0] is False
    assert caps.services_applied({"ipvs": {"services": []}}, {"service_model": "explicit", "applied_services": []})[0] is True


# ------------------------------------------------------------ reconcile paths
class Agent:
    """AgentClient stand-in; `world` holds what each URL reports."""

    world: dict = {}
    puts: list = []

    def __init__(self, url, **kw):
        self.url = url

    async def aclose(self):
        pass

    async def info(self):
        return Agent.world[self.url]["info"]

    async def put_role(self, role, spec):
        Agent.puts.append((self.url, role, spec))
        return {"accepted": True}

    async def get_role(self, role):
        return Agent.world[self.url]["roles"][role]


@pytest.fixture
def world(monkeypatch):
    Agent.world, Agent.puts = {}, []
    monkeypatch.setattr(hosts, "AgentClient", Agent)
    return Agent


def two_directors(session, zone, *, peer_info, peer_online=True):
    zone_with(session, zone, vip="192.0.2.53/24", vip6="2001:db8:0:1::53/64")
    agent, lb = ipvs_lb(session, zone, address6="2001:db8:0:1::11")
    peer = make_agent(session, "host-b", "192.0.2.20", zone)
    peer.status = SyncStatus.online if peer_online else SyncStatus.offline
    peer.info = peer_info
    session.add(peer)
    session.commit()
    make_lb(session, "lb-b", zone, peer, mode=lb.mode, vrrp_priority=100, vip_interface="eth0")
    return agent, lb


def explicit_plan(session, lb):
    plan = hosts._lb_plan(session, lb.id)
    zone = session.get(hosts.Zone, lb.zone_id)
    agent = session.get(hosts.Agent, lb.agent_id)
    plan.keepalived = hosts.keepalived_spec(lb, zone, agent, ["192.0.2.20"], plan.backends, services=DNS_ONLY)
    return plan


def reply(plan, info, role=None):
    Agent.world[plan.agent_url] = {"info": info, "roles": {"keepalived": role or {"state": "ready"}}}


def run(plan):
    return asyncio.run(hosts._run_lb_plan(plan))


def applied_role(plan, **extra):
    h = hosts.spec_hash(plan.keepalived)
    return {"state": "ready", "applied_hash": h, "service_model": "explicit",
            "applied_services": ["dns-udp", "dns-tcp"], **extra}


def test_legacy_zone_is_pushed_to_an_old_agent_exactly_as_before(session, zone, world):
    agent, lb = two_directors(session, zone, peer_info=OLD, peer_online=False)  # even with a dead, old peer
    plan = hosts._lb_plan(session, lb.id)
    assert "services" not in plan.keepalived["ipvs"] and "requires" not in plan.keepalived
    reply(plan, OLD)
    out = run(plan)
    assert [p[1] for p in world.puts] == ["keepalived"]
    assert out.status is SyncStatus.online and out.error is None


def test_explicit_spec_is_not_sent_to_an_agent_without_the_capability(session, zone, world):
    agent, lb = two_directors(session, zone, peer_info=NEW)
    plan = explicit_plan(session, lb)
    for info in (OLD, OLD_BUT_NEWER_VERSION):
        world.puts.clear()
        reply(plan, info)
        out = run(plan)
        assert world.puts == [], "the spec reached an agent that cannot apply it"
        assert out.status is SyncStatus.error and not out.in_sync
        assert "does not support ipvs.services.v1" in out.error


def test_an_old_agent_cannot_report_false_convergence(session, zone, world):
    """Its applied hash even matches (it stored the spec) but it never echoes the services."""
    agent, lb = two_directors(session, zone, peer_info=NEW)
    plan = explicit_plan(session, lb)
    reply(plan, NEW, {"state": "ready", "applied_hash": hosts.spec_hash(plan.keepalived)})
    out = run(plan)
    assert not out.in_sync, "accepted must not count as applied"
    assert "accepted but not applied" in out.error


def test_capable_zone_gets_the_spec_and_converges_only_on_the_echo(session, zone, world):
    agent, lb = two_directors(session, zone, peer_info=NEW)
    plan = explicit_plan(session, lb)
    reply(plan, NEW, applied_role(plan))
    out = run(plan)
    assert [p[1] for p in world.puts] == ["keepalived"]
    assert world.puts[0][2]["requires"] == [caps.CAP_IPVS_SERVICES]
    assert out.in_sync and out.error is None
    # The agent applied different services than asked: not in sync.
    reply(plan, NEW, applied_role(plan, applied_services=["dns-udp"]))
    assert not run(plan).in_sync


@pytest.mark.parametrize("peer_info,online,why", [
    (OLD, True, "does not support"),
    (OLD_BUT_NEWER_VERSION, True, "does not support"),
    (NEW, False, "not reachable"),
    (None, True, "does not support"),
])
def test_incapable_or_unreachable_standby_blocks_the_whole_zone(session, zone, world, peer_info, online, why):
    agent, lb = two_directors(session, zone, peer_info=peer_info, peer_online=online)
    plan = explicit_plan(session, lb)
    reply(plan, NEW, applied_role(plan))   # this director is capable, and even claims to have applied it
    out = run(plan)
    assert world.puts == [], "the capable director got a spec its standby cannot apply"
    assert not out.in_sync and out.status is SyncStatus.error and why in out.error


def test_capability_loss_stops_further_pushes(session, zone, world):
    agent, lb = two_directors(session, zone, peer_info=NEW)
    plan = explicit_plan(session, lb)
    reply(plan, NEW, applied_role(plan))
    assert run(plan).in_sync and len(world.puts) == 1
    world.puts.clear()
    reply(plan, OLD, applied_role(plan))          # downgraded agent
    out = run(plan)
    assert world.puts == [] and not out.in_sync


def test_explicit_spec_has_its_own_hash_and_legacy_hash_is_untouched(session, zone):
    zone_with(session, zone, vip="192.0.2.53/24", vip6="2001:db8:0:1::53/64")
    agent, lb = ipvs_lb(session, zone, address6="2001:db8:0:1::11")
    backends = hosts.desired_backends(session, lb)
    legacy = hosts.keepalived_spec(lb, zone, agent, [], backends)
    explicit = hosts.keepalived_spec(lb, zone, agent, [], backends, services=DNS_ONLY)
    assert hosts.spec_hash(legacy) != hosts.spec_hash(explicit)
    assert "ports" not in explicit["ipvs"] and "protocols" not in explicit["ipvs"]
    assert explicit["requires"] == [caps.CAP_IPVS_SERVICES]
    assert hosts.keepalived_spec(lb, zone, agent, [], backends) == legacy  # default path unchanged


# ------------------------------------------------------------------ DoT probe
DOT = {"id": "dot", "kind": "dot", "proto": "tcp", "port": 853, "tls_name": "dns-test.example.test"}


def test_dot_service_needs_the_dot_probe_capability_on_top_of_services():
    spec = {"ipvs": {"services": DNS_ONLY + [DOT]}}
    assert caps.spec_requirements(spec) == {caps.CAP_IPVS_SERVICES, caps.CAP_IPVS_DOT_PROBE}
    assert caps.spec_requirements({"ipvs": {"services": DNS_ONLY}}) == {caps.CAP_IPVS_SERVICES}
    # An agent that lists only the service model (every real agent while encrypted services are locked)
    # cannot be sent a dot spec.
    assert caps.missing_capabilities(spec, NEW) == [caps.CAP_IPVS_DOT_PROBE]


def test_dot_spec_is_never_sent_while_no_agent_lists_the_probe(session, zone, world):
    agent, lb = two_directors(session, zone, peer_info=NEW)
    plan = hosts._lb_plan(session, lb.id)
    zone_row = session.get(hosts.Zone, lb.zone_id)
    ag = session.get(hosts.Agent, lb.agent_id)
    plan.keepalived = hosts.keepalived_spec(lb, zone_row, ag, ["192.0.2.20"], plan.backends, services=DNS_ONLY + [DOT])
    assert plan.keepalived["requires"] == [caps.CAP_IPVS_SERVICES, caps.CAP_IPVS_DOT_PROBE]
    reply(plan, NEW)
    out = run(plan)
    assert world.puts == [] and not out.in_sync
    assert "ipvs.dot-probe.v1" in out.error
