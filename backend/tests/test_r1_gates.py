"""R1: fresh, fail-closed capability verification for encrypted services.

An encrypted service (dot, doh, doq) is sent only when every enabled director has
just said, itself, that it can apply it. A recorded poll is not good enough, an
unreachable director counts as incapable, and a director that applied services and
then lost a capability is reported without any configured service being removed.
Plain DNS specs keep their old behaviour byte for byte.
"""
from __future__ import annotations

import pytest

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


def test_every_encrypted_kind_needs_its_own_capability_and_fresh_verification():
    """R2 supersedes the R1 bundle: each kind has its own capability, none implies another."""
    for svc, cap in ((DOT, caps.CAP_IPVS_DOT_PROBE), (DOH, caps.CAP_IPVS_DOH), (DOQ, caps.CAP_IPVS_DOQ)):
        spec = {"ipvs": {"services": DNS_ONLY + [svc]}}
        assert caps.spec_requirements(spec) == {caps.CAP_IPVS_SERVICES, cap}, svc["kind"]
        assert caps.needs_fresh_verification(spec)
    assert not caps.needs_fresh_verification({"ipvs": {"services": DNS_ONLY}})
    assert not caps.needs_fresh_verification({"ipvs": {"ports": [53]}})
    assert not caps.needs_fresh_verification(None)


def test_manager_declares_the_kind_capability_and_refuses_doh_and_doq_specs(session, zone):
    agent, lb = two_directors(session, zone, peer_info=ENC)
    lbrow = session.get(hosts.LoadBalancer, lb.id)
    zone_row = session.get(hosts.Zone, lbrow.zone_id)
    ag = session.get(hosts.Agent, lbrow.agent_id)
    for svc in (DOH, DOQ):
        with pytest.raises(ValueError, match="not available"):
            hosts.keepalived_spec(lbrow, zone_row, ag, [], [], services=DNS_ONLY + [svc])
    plan = encrypted_plan(session, lb, DNS_ONLY + [DOT])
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
    plan = encrypted_plan(session, lb, DNS_ONLY + [DOT])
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


# ------------------------------------------------------------------ R2: native DoT, independent gates
def test_a_dot_agent_does_not_satisfy_a_doh_or_doq_requirement():
    dot_agent = {"capabilities": [caps.CAP_IPVS_SERVICES, caps.CAP_IPVS_DOT_PROBE]}
    assert caps.missing_capabilities({"ipvs": {"services": DNS_ONLY + [DOT]}}, dot_agent) == []
    assert caps.missing_capabilities({"ipvs": {"services": DNS_ONLY + [DOH]}}, dot_agent) == [caps.CAP_IPVS_DOH]
    assert caps.missing_capabilities({"ipvs": {"services": DNS_ONLY + [DOQ]}}, dot_agent) == [caps.CAP_IPVS_DOQ]
    both = {"ipvs": {"services": DNS_ONLY + [DOT, DOQ]}}
    assert caps.missing_capabilities(both, dot_agent) == [caps.CAP_IPVS_DOQ]


def test_validate_services_accepts_plain_and_dot_and_normalises_the_name():
    out = caps.validate_services(DNS_ONLY + [{**DOT, "tls_name": "DNS-Test.Example.Test"}])
    assert out[-1]["tls_name"] == "dns-test.example.test"
    assert caps.validate_services(DNS_ONLY) == DNS_ONLY


@pytest.mark.parametrize("bad,why", [
    ({**DOT, "tls_name": ""}, "empty"),
    ({**DOT, "tls_name": "192.0.2.1"}, "IP address"),
    ({**DOT, "tls_name": "2001:db8::1"}, "IP address"),
    ({**DOT, "tls_name": "*.example.test"}, "invalid label"),
    ({**DOT, "tls_name": "example.test."}, "invalid label"),
    ({**DOT, "tls_name": "example.test:853"}, "invalid label"),
    ({**DOT, "tls_name": "x.test\"; rm -rf /"}, "invalid label"),
    ({**DOT, "tls_name": "a" * 64 + ".test"}, "invalid label"),
    ({k: v for k, v in DOT.items() if k != "tls_name"}, "empty"),
    ({**DOT, "proto": "udp"}, "runs over"),
    ({**DOT, "port": 0}, "invalid port"),
    ({**DOT, "port": 53}, "already used"),
    ({**DOH, "tls_name": "x.test"}, "not available"),
    ({"id": "x", "kind": "dns", "proto": "udp", "port": 5353}, "stays on port 53"),
    ({"id": "x", "kind": "dnscrypt", "proto": "udp", "port": 443}, "unsupported kind"),
    ({**DOH}, "not available"),
    ({**DOQ}, "not available"),
])
def test_validate_services_rejects(bad, why):
    with pytest.raises(ValueError, match=why):
        caps.validate_services(DNS_ONLY + [bad])


def test_an_encrypted_service_never_replaces_plain_dns():
    with pytest.raises(ValueError, match="plain DNS enabled on UDP and TCP port 53"):
        caps.validate_services([DOT])
    with pytest.raises(ValueError, match="plain DNS enabled"):
        caps.validate_services([DNS_ONLY[0], DOT])
    off = [{**DNS_ONLY[1], "enabled": False}]
    with pytest.raises(ValueError, match="plain DNS enabled"):
        caps.validate_services([DNS_ONLY[0]] + off + [DOT])
    # A disabled encrypted service is not a requirement.
    assert caps.validate_services([DNS_ONLY[0], DNS_ONLY[1], {**DOT, "enabled": False}])


def test_dot_spec_is_pushed_only_to_directors_that_list_the_dot_capability(session, zone, world):  # noqa: F811
    agent, lb = two_directors(session, zone, peer_info=ENC)
    plan = encrypted_plan(session, lb, DNS_ONLY + [DOT])
    reply(plan, ENC)
    world.world[plan.peer_agents[0].url] = {"info": ENC, "roles": {}}
    out = run(plan)
    assert [p[1] for p in world.puts] == ["keepalived"] and out.error is None
    sent = world.puts[0]
    assert "ipvs.dot-probe.v1" in str(sent) and "ipvs.doh.v1" not in str(sent)


# ---- R3: a DoH name never turns into a DoT requirement ------------------------------

def test_a_doh_tls_name_does_not_require_the_dot_capability():
    spec = {"ipvs": {"services": [{"id": "doh", "kind": "doh", "proto": "tcp", "port": 443,
                                   "tls_name": "dns-test.example.test"}]}}
    needs = caps.spec_requirements(spec)
    assert "ipvs.doh.v1" in needs
    assert "ipvs.dot-probe.v1" not in needs
    dot = {"ipvs": {"services": [DOT]}}
    assert "ipvs.dot-probe.v1" in caps.spec_requirements(dot)
    assert "ipvs.doh.v1" not in caps.spec_requirements(dot)


def test_doh_stays_unsendable_even_with_a_name():
    import pytest
    with pytest.raises(ValueError, match="not available"):
        caps.validate_services(DNS_ONLY + [{**DOH, "tls_name": "dns-test.example.test"}])
