"""R6.2.7: an older installed-but-unconfirmed (or rolled-back) upgrade is history once the manager ships another artifact.

The R6.2.6 live finding: after a manager-only update the stuck TEST-DNS operation still read "the agent runs X, the upgrade
record targets X, this manager ships Y" for ever. Superseded is not success: nothing here confirms anything.
"""
from datetime import datetime, timedelta, timezone

import pytest
from sqlmodel import select

from app import agent_bin, hosts, upgrade_check
from app.models import Agent
from tests.test_r625_upgrade import DNS_ONLY, Out, Wire, _set, verify


def _view(client, headers):
    d = client.get("/api/encrypted-dns/operations", headers=headers).json()
    return [o for o in d["operations"] if o["type"] == "agent_upgrade"], [o for o in d["superseded"] if o["type"] == "agent_upgrade"], d


def _agent(session, zone):
    from tests.test_r6_encrypted import prepared_zone
    prepared_zone(session, zone, proto="dot")
    return session.exec(select(Agent)).first()


def test_an_installed_older_artifact_is_superseded_not_active_and_the_overview_is_idle(client, session, zone, admin_headers, monkeypatch):
    monkeypatch.setattr(agent_bin, "shipped_version", lambda: "0.6.0-rc1-dev.971c77dafd5e")
    ag, now = _agent(session, zone), datetime.now(timezone.utc)
    _set(session, ag, {"upgrade": {"from": "0.5.0", "to": "0.6.0-rc1-dev.e1d66fefe51d", "phase": "installed", "at": (now - timedelta(hours=9)).isoformat()}}, now)
    active, history, d = _view(client, admin_headers)
    assert active == [] and not [o for o in d["operations"] if o["type"] == "agent_upgrade"]
    (h,) = history
    assert h["state"] == "superseded" and h["active"] is False and "never confirmed" in h["reason"]
    assert h["to_version"].endswith("e1d66fefe51d") and h["shipped_version"].endswith("971c77dafd5e")
    assert h["link"].startswith("/hosts?host=")


def test_an_upgrade_to_the_shipped_artifact_is_still_active_and_verified_as_before(client, session, zone, admin_headers, monkeypatch):
    monkeypatch.setattr(agent_bin, "shipped_version", lambda: "0.6.0-rc1-dev.971c77dafd5e")
    ag, now = _agent(session, zone), datetime.now(timezone.utc)
    _set(session, ag, {"upgrade": {"from": "x", "to": "0.6.0-rc1-dev.971c77dafd5e", "phase": "installed", "at": (now - timedelta(minutes=3)).isoformat()}}, now)
    active, history, _ = _view(client, admin_headers)
    assert [o["state"] for o in active] == ["verifying"] and history == []


def test_failed_and_superseded_rollbacks_are_told_apart(client, session, zone, admin_headers, monkeypatch):
    ag, now = _agent(session, zone), datetime.now(timezone.utc)
    rb = {"from": "0.5.0", "to": "0.6.0-rc1-dev.aaaaaaaaaaaa", "phase": "rolled_back", "reason": "the new binary did not stay up", "at": now.isoformat()}
    monkeypatch.setattr(agent_bin, "shipped_version", lambda: "0.6.0-rc1-dev.aaaaaaaaaaaa")
    _set(session, ag, {"upgrade": rb}, now)
    active, history, _ = _view(client, admin_headers)
    assert [o["state"] for o in active] == ["failed"] and history == []              # the shipped artifact itself failed
    monkeypatch.setattr(agent_bin, "shipped_version", lambda: "0.6.0-rc1-dev.bbbbbbbbbbbb")
    active, history, _ = _view(client, admin_headers)
    assert active == [] and [h["state"] for h in history] == ["superseded"] and "did not stay up" in history[0]["reason"]


def test_nothing_is_reclassified_when_the_manager_ships_no_release(client, session, zone, admin_headers, monkeypatch):
    monkeypatch.setattr(agent_bin, "shipped_version", lambda: None)
    ag, now = _agent(session, zone), datetime.now(timezone.utc)
    _set(session, ag, {"upgrade": {"from": "x", "to": "y", "phase": "installed", "at": now.isoformat()}}, now)
    active, history, _ = _view(client, admin_headers)
    assert len(active) == 1 and history == []


def test_a_newer_upgrade_attempt_replaces_the_superseded_record_and_is_active(client, session, zone, admin_headers, monkeypatch):
    monkeypatch.setattr(agent_bin, "shipped_version", lambda: "0.6.0-rc1-dev.971c77dafd5e")
    ag, now = _agent(session, zone), datetime.now(timezone.utc)
    _set(session, ag, {"upgrade": {"from": "x", "to": "0.6.0-rc1-dev.e1d66fefe51d", "phase": "installed", "at": now.isoformat()}}, now)
    assert _view(client, admin_headers)[0] == []
    _set(session, ag, {"upgrade": {"from": "0.6.0-rc1-dev.e1d66fefe51d", "to": "0.6.0-rc1-dev.971c77dafd5e", "phase": "prepared", "at": now.isoformat()}}, now)
    active, history, _ = _view(client, admin_headers)
    assert [o["state"] for o in active] == ["applying"] and history == []
    _set(session, ag, {"upgrade": {"from": "x", "to": "0.6.0-rc1-dev.971c77dafd5e", "phase": "confirmed", "at": now.isoformat()}}, now)
    assert _view(client, admin_headers)[:2] == ([], [])


def test_is_superseded_is_exact():
    s = "0.6.0"
    assert upgrade_check.is_superseded({"phase": "installed", "to": "0.5.9"}, s)
    assert upgrade_check.is_superseded({"phase": "rolled_back", "to": "0.5.9"}, s)
    assert not upgrade_check.is_superseded({"phase": "installed", "to": s}, s)
    assert not upgrade_check.is_superseded({"phase": "prepared", "to": "0.5.9"}, s)      # in flight: the agent is still working on it
    assert not upgrade_check.is_superseded({"phase": "confirmed", "to": "0.5.9"}, s)
    assert not upgrade_check.is_superseded({"phase": "installed", "to": "0.5.9"}, None)


@pytest.mark.anyio
async def test_the_manager_never_confirms_an_artifact_it_does_not_ship_and_a_matching_one_still_needs_every_check(monkeypatch):
    monkeypatch.setattr(hosts.agent_bin, "shipped_version", lambda: "0.6.0")
    monkeypatch.setattr(hosts.agent_bin, "release_commit", lambda: "")
    wire = Wire()
    check = await verify(wire, Out(DNS_ONLY, version="0.5.9", to="0.5.9"))               # an older installed artifact
    assert wire.confirmed == 0 and check["ok"] is False and "ships 0.6.0" in check["reason"]
    wire = Wire()
    check = await verify(wire, Out(DNS_ONLY, version="0.6.0", to="0.5.9"))               # right binary, record for another one
    assert wire.confirmed == 0 and check["ok"] is False
    wire = Wire(bodies={"doh-gateway": {"available": True, "state": "not_ready", "ready": False}})
    check = await verify(wire, Out(DNS_ONLY))                                              # the shipped artifact, role failing
    assert wire.confirmed == 0 and check["ok"] is False
    wire = Wire()
    assert (await verify(wire, Out(DNS_ONLY)))["ok"] is True and wire.confirmed == 1   # unchanged happy path
