"""R6.3 C2 live finding (17 December 2026): the manager never recognised a finished installation.

Cause: drive_server() sent the spec with PUT and judged the phase from the PUT response. The real agent answers PUT with HTTP 202
{"accepted": true, "hash": ...} and no state, so every pass ended in "installing" with the agent record overwritten by nothing.
These tests use a fake that speaks the REAL contract (see FakeAgent.put_role) and pin the corrected semantics. The same flow against
the real agent binary is in test_c2_reconcile_real_agent.py (collected only where the binary is built; see the CI job).
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from sqlmodel import Session, select

from app import unbound_install as ui
from app.agent_client import AgentError
from app.database import engine
from app.models import Server, UnboundConfig
from app.pki import spec_hash
from tests.test_c2_unbound_install import CAPS, GOLDEN_DEFAULT_HASH, FakeAgent, agent_status, fresh_report, url
from tests.test_hosts import make_agent, make_server


@pytest.fixture(autouse=True)
def _fake_agent(monkeypatch):
    monkeypatch.setattr(ui, "AgentClient", FakeAgent)
    FakeAgent.status, FakeAgent.puts, FakeAgent.gets, FakeAgent.fail = agent_status(), [], 0, None


@pytest.fixture
def host(session, zone):
    agent = make_agent(session, zone=zone)
    agent.info = {"agent_version": "0.6.0-rc1", "capabilities": CAPS}
    session.add(agent)
    session.commit()
    return make_server(session, "fresh-dns", zone, agent=agent)


def drive(session, host):
    session.expire_all()
    return asyncio.run(ui.drive_server(session, session.get(Server, host.id)))


def cfg_of(session):
    session.expire_all()
    return session.exec(select(UnboundConfig)).one()


def approved(client, admin_headers, host, status=None):
    client.put(url(host), json={}, headers=admin_headers)
    FakeAgent.status = status or agent_status("installing", "unpacked")
    assert client.post(url(host, "/approve"), json={"plan_hash": GOLDEN_DEFAULT_HASH}, headers=admin_headers).status_code == 200


def settled(session, **over):
    """The agent's GET body for an installation that is ready AND matches the approved plan, as the real agent reports it."""
    cfg = cfg_of(session)
    spec = ui.spec_for(cfg)
    h = spec_hash(spec)
    st = agent_status("ready", "ready", desired_hash=h, applied_hash=h, report=fresh_report())
    st["install"]["plan_hash"] = cfg.install["approval"]["plan_hash"]
    st.update(over)
    return st


def phase(client, admin_headers, host):
    return client.get(url(host), headers=admin_headers).json()


# ------------------------------------------------------------------ the defect itself
def test_a_put_acknowledgement_is_never_read_as_the_installation_state(client, admin_headers, session, host):
    approved(client, admin_headers, host, agent_status("ready", "ready", _applies=True))
    # the fake's PUT answers exactly like the agent: no "state", no "install"; the phase must come from the GET that follows
    cfg = cfg_of(session)
    assert cfg.install["agent"]["install"]["phase"] == "ready"
    assert cfg.install["phase"] == "ready" and cfg.managed is True


def test_a_malformed_or_mismatched_acknowledgement_promotes_nothing(client, admin_headers, session, host, monkeypatch):
    approved(client, admin_headers, host)

    async def bad(self, role, spec):
        FakeAgent.puts.append(spec)
        return {"accepted": True, "hash": "0" * 64}
    monkeypatch.setattr(FakeAgent, "put_role", bad)
    FakeAgent.status = settled(session, desired_hash="x" * 64)
    assert drive(session, host) in ("installing", "awaiting_approval") or cfg_of(session).managed is False
    assert cfg_of(session).managed is False
    assert "acknowledgement" in (cfg_of(session).install.get("reason") or "")


def test_status_always_comes_from_get_and_keeps_the_agents_record(client, admin_headers, session, host):
    approved(client, admin_headers, host, agent_status("installing", "downloaded"))
    inst = cfg_of(session).install
    assert inst["agent"]["install"]["phase"] == "downloaded" and inst["agent"]["host"]["mem_total_mib"] == 4096


# ------------------------------------------------------------------ recovery of the live state
def test_an_installed_but_unconfirmed_record_reconciles_without_resending(client, admin_headers, session, host):
    """The TEST-UNBOUND state: approved, the host is installed and healthy, the manager stuck on 'installing' with nothing managed."""
    approved(client, admin_headers, host)
    status = settled(session)
    cfg = cfg_of(session)
    inst = dict(cfg.install)
    inst.update(phase="installing", agent={})          # what the old build left behind after its PUT
    cfg.install, cfg.managed, cfg.state = inst, False, "discovered_unmanaged"
    session.add(cfg)
    session.commit()
    FakeAgent.status = status
    FakeAgent.puts.clear()
    assert drive(session, host) == "ready"
    cfg = cfg_of(session)
    assert cfg.managed is True and cfg.state == "managed"
    assert FakeAgent.puts == [], "the agent already holds this exact specification: nothing is sent"
    assert phase(client, admin_headers, host)["verification"]["ready"] is True


def test_repeated_reconciliation_changes_nothing(client, admin_headers, session, host):
    approved(client, admin_headers, host)
    FakeAgent.status = settled(session)
    FakeAgent.puts.clear()
    for _ in range(5):
        assert drive(session, host) == "ready"
    assert FakeAgent.puts == []
    assert cfg_of(session).managed is True


def test_a_host_that_lost_the_spec_gets_it_again_once(client, admin_headers, session, host):
    approved(client, admin_headers, host)
    FakeAgent.status = settled(session, desired_hash="", applied_hash="")
    FakeAgent.puts.clear()
    drive(session, host)
    assert len(FakeAgent.puts) == 1


def test_active_operations_clear_only_after_verified_completion(client, admin_headers, session, host):
    approved(client, admin_headers, host)

    def active():
        return [o for o in client.get("/api/encrypted-dns/operations", headers=admin_headers).json()["operations"] if o["type"] == "unbound_install"]
    FakeAgent.status = settled(session, report=None)
    assert drive(session, host) == "installing" and active()
    FakeAgent.status = settled(session)
    assert drive(session, host) == "ready" and not active()


# ------------------------------------------------------------------ evidence that must NOT produce ready or managed
def _stale():
    return fresh_report(checked_at=(datetime.now(timezone.utc) - timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%SZ"))


@pytest.mark.parametrize("name,over,expect", [
    ("record from another plan", {"install": {"phase": "ready", "plan_hash": "f" * 64}}, "not_verified"),
    ("record without plan hash", {"install": {"phase": "ready"}}, "not_verified"),
    ("desired and applied differ", {"applied_hash": "e" * 64}, "installing"),
    ("agent holds another spec", {"desired_hash": "d" * 64, "applied_hash": "d" * 64}, None),
    ("no report yet", {"report": None}, "installing"),
    ("stale report", {"report": _stale()}, "not_verified"),
    ("report not ready", {"report": fresh_report(False, checks=[{"id": "dnssec_valid", "status": "failed", "detail": "x"}])}, "not_verified"),
    ("unsafe listener", {"report": fresh_report(True, unsafe="0.0.0.0:53")}, "not_verified"),
    ("agent error", {"state": "error", "message": "boom"}, "retrying"),
    ("agent not ready", {"state": "installing"}, "installing"),
])
def test_incomplete_or_mismatched_evidence_is_never_ready_or_managed(client, admin_headers, session, host, name, over, expect):
    approved(client, admin_headers, host)
    st = settled(session, **over)
    FakeAgent.status = st
    got = drive(session, host)
    assert got != "ready", name
    if expect:
        assert got == expect, name
    assert cfg_of(session).managed is False, name


def test_a_policy_refusal_is_blocked_and_a_held_failure_is_failed(client, admin_headers, session, host):
    approved(client, admin_headers, host)
    FakeAgent.status = settled(session, state="error", message="settings cannot be changed", retry={"blocked": True, "class": "policy_violation"})
    assert drive(session, host) == "blocked"
    FakeAgent.status = settled(session, state="error", message="rolled back", retry={"blocked": True, "class": "persistent_rejection"})
    assert drive(session, host) == "failed"


# ------------------------------------------------------------------ what happens after it is ready
def test_ownership_survives_every_later_failure_but_the_phase_tells_the_truth(client, admin_headers, session, host):
    approved(client, admin_headers, host)
    FakeAgent.status = settled(session)
    assert drive(session, host) == "ready"
    FakeAgent.status = settled(session, report=fresh_report(False, checks=[{"id": "process", "status": "failed", "detail": "down"}]))
    assert drive(session, host) == "not_verified" and cfg_of(session).managed is True
    FakeAgent.fail = AgentError("connection refused")
    assert drive(session, host) == "unavailable"
    body = phase(client, admin_headers, host)
    assert body["managed"] is True and body["unavailable_since"] and body["agent"]["report"], "the last facts stay visible"
    FakeAgent.fail = None
    FakeAgent.status = settled(session)
    assert drive(session, host) == "ready" and phase(client, admin_headers, host)["unavailable_since"] is None


def test_a_managed_host_is_judged_by_the_approved_plan_not_a_new_one(client, admin_headers, session, host):
    approved(client, admin_headers, host)
    FakeAgent.status = settled(session)
    assert drive(session, host) == "ready"
    st = settled(session)
    st["host"]["mem_total_mib"] = 8192           # the memory changed since: a new plan would differ, but nothing is re-approved
    FakeAgent.status = st
    FakeAgent.puts.clear()
    assert drive(session, host) == "ready" and FakeAgent.puts == []


def test_a_thin_status_does_not_erase_what_was_known(client, admin_headers, session, host):
    approved(client, admin_headers, host, agent_status("installing", "unpacked"))
    FakeAgent.status = {"state": "installing"}
    drive(session, host)
    inst = cfg_of(session).install
    assert inst["agent"]["install"]["phase"] == "unpacked" and inst["agent"]["install_stale"] is True


def test_manager_restart_recovers_from_the_database_alone(client, admin_headers, session, host):
    approved(client, admin_headers, host)
    FakeAgent.status = settled(session)
    FakeAgent.puts.clear()
    assert drive(session, host) == "ready"
    with Session(engine) as fresh:                     # a new process: nothing but the database
        server = fresh.get(Server, host.id)
        assert asyncio.run(ui.drive_server(fresh, server)) == "ready"
        assert fresh.exec(select(UnboundConfig)).one().managed is True
    assert FakeAgent.puts == []


def test_discovery_never_overwrites_managed_ownership(client, admin_headers, session, host):
    from app import unbound
    approved(client, admin_headers, host)
    FakeAgent.status = settled(session)
    drive(session, host)
    unbound._record(session, host, ok=True, state="discovered_unmanaged", reason="x", actor="t", payload={"discovery_hash": "h"})
    cfg = cfg_of(session)
    assert cfg.managed is True and cfg.state == "managed"
    assert cfg.desired_hash == GOLDEN_DEFAULT_HASH, "discovery never writes desired state"
    body = phase(client, admin_headers, host)
    assert body["phase"] == "ready" and body["managed"] is True
