"""R4: native DNS-over-QUIC, manager side.

The control plane still does not send DoQ (the agent refuses it too, and its live
qualification is open); what R4 adds here is the structural rules the two sides must
agree on, and proof that DoQ stays independent of DoT and DoH. These are unit tests of
the manager's decisions, not evidence of any live behaviour.
"""
from __future__ import annotations

import pytest

from app import capabilities as caps
from tests.test_capability_negotiation import DNS_ONLY
from tests.test_r1_gates import DOH, DOQ, DOT

NAMED_DOQ = {**DOQ, "tls_name": "dns-test.example.test"}


@pytest.mark.parametrize("bad,why", [
    ({**DOQ, "port": 8853}, "UDP port 853"),
    ({**DOQ, "port": 53}, "UDP port 853"),
    ({**DOQ, "proto": "tcp"}, "runs over"),
])
def test_native_doq_is_udp_853_only(bad, why):
    with pytest.raises(ValueError, match=why):
        caps.validate_services(DNS_ONLY + [bad])


def test_doq_stays_unsendable_whatever_its_name():
    for svc in (DOQ, NAMED_DOQ):
        with pytest.raises(ValueError, match="not available"):
            caps.validate_services(DNS_ONLY + [svc])


def test_dot_and_doq_use_different_slots_on_853():
    # TCP 853 (DoT) and UDP 853 (DoQ) do not clash; DoQ is then refused for its own reason.
    with pytest.raises(ValueError, match="not available"):
        caps.validate_services(DNS_ONLY + [DOT, DOQ])
    # Two DoQ services on UDP 853 would clash, but DoQ is refused first; the agent's own
    # validation of that clash is covered in agent/internal/roles/keepalived/r4_test.go.
    with pytest.raises(ValueError, match="not available"):
        caps.validate_services(DNS_ONLY + [DOQ, {**DOQ, "id": "doq2"}])


def test_a_named_doq_service_requires_only_the_doq_capability():
    spec = {"ipvs": {"services": DNS_ONLY + [NAMED_DOQ]}}
    assert caps.spec_requirements(spec) == {caps.CAP_IPVS_SERVICES, caps.CAP_IPVS_DOQ}
    dot_only = {"capabilities": [caps.CAP_IPVS_SERVICES, caps.CAP_IPVS_DOT_PROBE]}
    doq_only = {"capabilities": [caps.CAP_IPVS_SERVICES, caps.CAP_IPVS_DOQ]}
    assert caps.missing_capabilities(spec, dot_only) == [caps.CAP_IPVS_DOQ]
    assert caps.missing_capabilities(spec, doq_only) == []
    # DoQ support implies neither DoT nor DoH.
    assert caps.missing_capabilities({"ipvs": {"services": DNS_ONLY + [DOT]}}, doq_only) == [caps.CAP_IPVS_DOT_PROBE]
    assert caps.missing_capabilities({"ipvs": {"services": DNS_ONLY + [DOH]}}, doq_only) == [caps.CAP_IPVS_DOH]


def test_a_doq_name_does_not_make_a_spec_require_the_dot_capability():
    plain = {"ipvs": {"services": DNS_ONLY}}
    assert caps.spec_requirements(plain) == {caps.CAP_IPVS_SERVICES}
    named = {"ipvs": {"services": DNS_ONLY + [NAMED_DOQ]}}
    assert caps.CAP_IPVS_DOT_PROBE not in caps.spec_requirements(named)


def test_capability_loss_for_doq_is_reported_without_removing_services():
    spec = {"ipvs": {"services": DNS_ONLY + [NAMED_DOQ]}}
    lost = caps.capability_loss(spec, {"capabilities": [caps.CAP_IPVS_SERVICES]}, {"applied_services": ["doq"]})
    assert lost and "capability lost" in lost and caps.CAP_IPVS_DOQ in lost
    assert caps.capability_loss(spec, {"capabilities": [caps.CAP_IPVS_SERVICES, caps.CAP_IPVS_DOQ]}, {"applied_services": ["doq"]}) is None
