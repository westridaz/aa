"""R1: fresh, fail-closed capability verification for encrypted services.

An encrypted service (dot, doh, doq) is sent only when every enabled director has
just said, itself, that it can apply it. A recorded poll is not good enough, an
unreachable director counts as incapable, and a director that applied services and
then lost a capability is reported without any configured service being removed.
Plain DNS specs keep their old behaviour byte for byte.
"""
from __future__ import annotations

from app import capabilities as caps
from app import hosts
from app.models import SyncStatus
from tests.test_capability_negotiation import (  # noqa: F401  (fixtures and helpers)
    DNS_ONLY, NEW, Agent, applied_role, explicit_plan, reply, run, two_directors, world,
)

ENC = {"agent_version": "9.9.9", "capabilities": [caps.CAP_IPVS_SERVICES, caps.CAP_IPVS_DOT_PROBE]}
DOT = {"id": "dot", "kind": "dot", "proto": "tcp", "port": 853, "tls_name": "dns-test.example.test"}
DOH = {"id": "doh", "kind": "doh", "proto": "tcp", "port": 443}
DOQ = {"id": "doq", "kind": "doq", "proto": "udp", "port": 853}


def encrypted_plan(session, lb, services):
    plan = hosts._lb_plan(session, lb.id)
    zone = session.get(hosts.Zone, lb.zone_id)
    agent = session.get(hosts.Agent, lb.agent_id)
    plan.keepalived = hosts.keepalived_spec(lb, zone, agent, ["192.0.2.20"], plan.backends, services=services)
    return plan


def test_every_encrypted_kind_needs_the_bundle_capability():
    for svc in (DOT, DOH, DOQ):
        spec = {"ipvs": {"services": DNS_ONLY + [svc]}}
        assert caps.spec_requirements(spec) == {caps.CAP_IPVS_SERVICES, caps.CAP_IPVS_DOT_PROBE}, svc["kind"]
        assert caps.needs_fresh_verification(spec)
    assert not caps.needs_fresh_verification({"ipvs": {"services": DNS_ONLY}})
    assert not caps.needs_fresh_verification({"ipvs": {"ports": [53]}})
    assert not caps.needs_fresh_verification(None)


def test_manager_declares_the_bundle_for_doh_and_doq_specs_too(session, zone):
    agent, lb = two_directors(session, zone, peer_info=ENC)
    for svc in (DOH, DOQ):
        plan = encrypted_plan(session, lb, DNS_ONLY + [svc])
        assert plan.keepalived["requires"] == [caps.CAP_IPVS_SERVICES, caps.CAP_IPVS_DOT_PROBE]
    assert encrypted_plan(session, lb, DNS_ONLY).keepalived["requires"] == [caps.CAP_IPVS_SERVICES]


def test_recorded_peer_capabilities_are_not_trusted_for_encrypted_specs(session, zone, world):  # noqa: F811
    """The poll says the peer is capable; the peer itself, asked now, says it is not (downgraded since)."""
    agent, lb = two_directors(session, zone, peer_info=ENC)           # recorded: capable
    plan = encrypted_plan(session, lb, DNS_ONLY + [DOT])
    reply(plan, ENC)
    world.world[plan.peer_agents[0].url] = {"info": NEW, "roles": {}}        # live: lost the bundle
    out = run(plan)
    assert world.puts == [] and not out.in_sync and out.status is SyncStatus.error
    assert "does not support ipvs.dot-probe.v1" in out.error


def test_an_unreachable_peer_blocks_an_encrypted_spec_even_if_recorded_online(session, zone, world):  # noqa: F811
    agent, lb = two_directors(session, zone, peer_info=ENC)           # recorded: online and capable
    plan = encrypted_plan(session, lb, DNS_ONLY + [DOH])
    reply(plan, ENC)                                                   # the peer URL is absent: the live read fails
    out = run(plan)
    assert world.puts == [] and not out.in_sync
    assert "not reachable" in out.error


def test_encrypted_spec_is_sent_only_when_every_director_is_fresh_and_capable(session, zone, world):  # noqa: F811
    agent, lb = two_directors(session, zone, peer_info=ENC)
    plan = encrypted_plan(session, lb, DNS_ONLY + [DOT])
    reply(plan, ENC)
    world.world[plan.peer_agents[0].url] = {"info": ENC, "roles": {}}
    run(plan)
    assert [p[1] for p in world.puts] == ["keepalived"]


def test_plain_explicit_specs_still_use_the_recorded_peer_info(session, zone, world):  # noqa: F811
    """Backward compatibility: no live read of the peers, so a peer that is not in `world` does not matter."""
    agent, lb = two_directors(session, zone, peer_info=NEW)
    plan = explicit_plan(session, lb)
    reply(plan, NEW)
    out = run(plan)
    assert [p[1] for p in world.puts] == ["keepalived"] and out.error is None


def test_zone_blockers_require_fresh_info_when_asked():
    spec = {"ipvs": {"services": DNS_ONLY + [DOT]}}
    stale = caps.PeerAgent("b", True, ENC)                   # online, capable, but only as last recorded
    fresh = caps.PeerAgent("c", True, ENC, fresh=True)
    assert caps.zone_blockers(spec, [stale, fresh]) == []    # unchanged default behaviour
    out = caps.zone_blockers(spec, [stale, fresh], require_fresh=True)
    assert out == ["b: capabilities were not verified just now"]


def test_capability_loss_is_reported_and_nothing_is_removed(session, zone, world):  # noqa: F811
    """The agent applied dot, then came back as an older build: stop pushing, say so, never push a reduced spec."""
    agent, lb = two_directors(session, zone, peer_info=ENC)
    plan = encrypted_plan(session, lb, DNS_ONLY + [DOT])
    role = applied_role(plan, applied_services=["dns-udp", "dns-tcp", "dot"])
    reply(plan, NEW, role)
    world.world[plan.peer_agents[0].url] = {"info": ENC, "roles": {}}
    out = run(plan)
    assert world.puts == [], "a lost capability must never trigger a push, least of all a spec without the service"
    assert not out.in_sync and out.status is SyncStatus.error
    assert "capability lost" in out.error and "dot" in out.error


def test_capability_loss_helper_needs_applied_services_and_a_gap():
    spec = {"ipvs": {"services": DNS_ONLY + [DOT]}}
    role = {"applied_services": ["dot"]}
    assert caps.capability_loss(spec, ENC, role) is None                     # nothing missing
    assert caps.capability_loss(spec, NEW, {"applied_services": []}) is None  # never applied: a plain blocker, not a loss
    assert caps.capability_loss(spec, NEW, None) is None
    assert "capability lost" in caps.capability_loss(spec, NEW, role)
