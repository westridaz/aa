"""R6.2.6: the certificates role of a PRODUCTION agent reports available=false (the compile-time flag) while it runs through
run-time activation. R6.2.5 treated that as "this build does not contain the role" and kept the TEST-DNS upgrade
unconfirmed. These tests use the status JSON that the real agent role produces with a real activation store (Go test
`status_authorization_test.go`), not a hand-written response:

* `tests/agent_status/certificates-authorized-r625-agent.json` is a committed capture from the R6.2.5 agent code (the shape
  the live TEST-DNS agent is still running), so the stuck upgrade is reproduced against what the agent really sends;
* when AGENT_STATUS_EXPORT points at a directory (the CI boundary job does), the JSON the CURRENT agent code exports is checked as well.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from app import upgrade_check
from tests.test_r625_upgrade import BODIES, DNS_ONLY, Out, Wire, verify  # noqa: F401  (fixtures: shipped version patch)
from tests.test_r625_upgrade import shipped  # noqa: F401

HERE = Path(__file__).parent
LIVE_SHAPE = json.loads((HERE / "agent_status" / "certificates-authorized-r625-agent.json").read_text())
EXPORT = os.environ.get("AGENT_STATUS_EXPORT")


def exported(name):
    if not EXPORT:
        pytest.skip("AGENT_STATUS_EXPORT not set (the CI boundary job sets it)")
    return json.loads((Path(EXPORT) / f"{name}.json").read_text())


def test_the_captured_live_shape_is_what_the_bug_looked_like():
    assert LIVE_SHAPE["available"] is False and "state" not in LIVE_SHAPE and "ready" not in LIVE_SHAPE
    assert LIVE_SHAPE["certificate"]["state"] == "ok"


def test_the_live_shape_is_ready_for_the_manager():
    assert upgrade_check.role_ready("certificates", LIVE_SHAPE) == (True, None)


@pytest.mark.anyio
async def test_the_stuck_dns_only_upgrade_reconciles_with_the_real_agent_status():
    """Reproduces TEST-DNS: every role fine, certificates reporting available=false with a live certificate."""
    wire = Wire({"certificates": LIVE_SHAPE})
    check = await verify(wire, Out(DNS_ONLY))
    assert check["ok"] is True and wire.confirmed == 1, check


@pytest.mark.anyio
async def test_a_locked_role_without_a_certificate_still_blocks_with_an_accurate_reason():
    locked = {"available": False, "authorized": False, "ready": False}
    wire = Wire({"certificates": locked})
    check = await verify(wire, Out(DNS_ONLY))
    assert wire.confirmed == 0 and "no live certificate" in check["reason"] and "not authorized" in check["reason"]


@pytest.mark.anyio
async def test_an_expired_certificate_blocks_even_when_available_is_true():
    wire = Wire({"certificates": {"available": True, "certificate": {"state": "expired"}}})
    check = await verify(wire, Out(DNS_ONLY))
    assert wire.confirmed == 0 and "expired" in check["reason"]


def test_available_alone_is_never_readiness():
    assert upgrade_check.role_ready("certificates", {"available": True})[0] is False


def test_a_new_agent_that_says_not_ready_overrides_a_held_certificate():
    ok, why = upgrade_check.role_ready("certificates", {"available": False, "authorized": False, "ready": False, "certificate": {"state": "ok"}})
    assert ok is False and "not authorized" in why


# ------------------------------------------------------------------ the current agent code (CI boundary job)
def test_the_current_agent_reports_an_activated_production_role_as_ready():
    st = exported("certificates-authorized")
    assert st["available"] is False and st["authorized"] is True and st["ready"] is True
    assert upgrade_check.role_ready("certificates", st) == (True, None)


def test_the_current_agent_reports_a_locked_role_as_not_ready():
    st = exported("certificates-locked")
    assert upgrade_check.role_ready("certificates", st)[0] is False


def test_the_current_agent_reports_an_expired_certificate_as_not_ready():
    st = exported("certificates-expired")
    assert st["ready"] is False and upgrade_check.role_ready("certificates", st)[0] is False
