"""R6.2.5: role-appropriate confirmation of an agent upgrade, and the Active operations that report it.

The stuck "Agent upgrade / Verifying 2 of 3" of the R6.2.4 live test: the manager read each enabled role from
the agent under the role's *name* (``ipvs_backend``, ``doh_gateway``, ``admin_access``) while the agent routes them
with hyphens, and it demanded ``state == ready`` from roles that have no state (``certificates``, ``admin_access``).
A DNS-only backend could therefore never be confirmed. These tests run the real ``AgentClient`` against a transport
that serves exactly the agent's route table (agent/internal/server/server.go), so the defect cannot hide behind a
fake client that is more forgiving than the agent.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from sqlmodel import select

from app import hosts, upgrade_check
from app.agent_client import AgentClient, AgentError
from app.models import Agent

SERVER_GO = Path(__file__).resolve().parents[2] / "agent" / "internal" / "server" / "server.go"
NOW = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)


def agent_routes() -> set[str]:
    """The GET role routes the agent really serves, read from its source."""
    return set(re.findall(r'"GET (/v1/[a-z-]+)"', SERVER_GO.read_text()))


# What each role of the real agent answers to GET /v1/<role>.
BODIES = {
    "adguard": {"state": "ready"},
    "ipvs-backend": {"state": "ready", "vip_present": True},
    "activation": {"state": "ready"},
    "certificates": {"available": False, "certificate": {"state": "ok"}},         # the live shape: compile-time flag false, no "state"
    "doh-gateway": {"available": True, "state": "ready", "ready": True},
    "admin-access": {"available": True, "enabled": True, "listeners": []},       # no "state" key
    "dnsdist": {"state": "ready"},
    "keepalived": {"state": "ready"},
}


class Wire:
    """An AgentClient over a transport that serves only the agent's real routes."""

    def __init__(self, bodies=None, confirm_status=200):
        self.bodies = {**BODIES, **(bodies or {})}
        self.routes = agent_routes()
        self.requests: list[str] = []
        self.confirmed = 0
        self.confirm_status = confirm_status

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.requests.append(f"{req.method} {req.url.path}")
        if req.method == "POST" and req.url.path == "/v1/self-update/confirm":
            if self.confirm_status != 200:
                return httpx.Response(self.confirm_status, json={"error": "refused"})
            self.confirmed += 1
            return httpx.Response(200, json={"ok": True})
        if req.method == "GET" and req.url.path in self.routes:
            body = self.bodies.get(req.url.path[len("/v1/"):])
            if body is not None:
                return httpx.Response(200, json=body)
        return httpx.Response(404, json={"error": "not found"})

    def client(self) -> AgentClient:
        c = AgentClient.__new__(AgentClient)
        c.base_url, c.timeout = "https://agent.invalid", 5.0
        c._client = httpx.AsyncClient(base_url=c.base_url, transport=httpx.MockTransport(self.handler))
        return c


class Plan:
    name = "test-dns"


class Out:
    def __init__(self, roles, *, version="0.6.0", to="0.6.0", health=True, build=None):
        self.info = {"agent_version": version, "roles": roles, "upgrade": {"phase": "installed", "from": "0.5.0", "to": to, "at": NOW.isoformat()},
                     "build": build or {}}
        self.health = {"ok": True} if health else None


@pytest.fixture(autouse=True)
def shipped(monkeypatch):
    monkeypatch.setattr(hosts.agent_bin, "shipped_version", lambda: "0.6.0")
    monkeypatch.setattr(hosts.agent_bin, "release_commit", lambda: "")


async def verify(wire: Wire, out: Out):
    c = wire.client()
    try:
        await hosts._confirm_upgrade_if_verified(c, Plan(), out)
    finally:
        await c.aclose()
    return out.info.get("upgrade_check")


DNS_ONLY = ["adguard", "ipvs_backend", "activation", "certificates", "doh_gateway", "admin_access"]
DIRECTOR = ["keepalived", "dnsdist", "activation", "certificates", "doh_gateway", "admin_access"]


# ------------------------------------------------------------------ the route table the tests rely on
def test_the_agent_routes_roles_with_hyphens_and_not_with_underscores():
    routes = agent_routes()
    assert {"/v1/ipvs-backend", "/v1/doh-gateway", "/v1/admin-access", "/v1/certificates"} <= routes
    assert not {"/v1/ipvs_backend", "/v1/doh_gateway", "/v1/admin_access"} & routes


@pytest.mark.anyio
async def test_the_client_reaches_every_role_the_agent_lists_in_info():
    wire = Wire()
    c = wire.client()
    for role in DNS_ONLY + DIRECTOR:
        assert await c.get_role(role) is not None, role
    await c.aclose()


# ------------------------------------------------------------------ role-appropriate confirmation
@pytest.mark.anyio
async def test_a_dns_only_backend_is_confirmed_without_any_director_evidence():
    wire = Wire()
    check = await verify(wire, Out(DNS_ONLY))
    assert wire.confirmed == 1 and check["ok"] is True and check["reason"] is None
    assert not [r for r in wire.requests if "keepalived" in r or "dnsdist" in r]     # never asked for director evidence


@pytest.mark.anyio
@pytest.mark.parametrize("role", ["ipvs_backend", "doh_gateway", "admin_access"])
async def test_root_cause_the_role_name_used_as_a_route_is_a_404_on_the_real_agent(role):
    """Pre-R6.2.5 the manager did GET /v1/<role name>. The agent answers 404 there, so the upgrade was never confirmed."""
    wire = Wire()
    c = wire.client()
    with pytest.raises(AgentError) as err:
        await c._request("GET", f"/v1/{role}")
    assert err.value.status_code == 404
    await c.aclose()


@pytest.mark.anyio
async def test_a_director_is_still_held_to_its_runtime_requirements():
    wire = Wire({"keepalived": {"state": "error", "message": "no VRRP instance"}})
    check = await verify(wire, Out(DIRECTOR))
    assert wire.confirmed == 0 and check["ok"] is False
    assert "keepalived" in check["reason"] and "no VRRP instance" in check["reason"]


@pytest.mark.anyio
async def test_a_director_with_everything_ready_is_confirmed():
    wire = Wire()
    assert (await verify(wire, Out(DIRECTOR)))["ok"] is True and wire.confirmed == 1


@pytest.mark.anyio
async def test_a_mixed_role_host_needs_both_its_backend_and_its_director_roles():
    mixed = ["adguard", "ipvs_backend", "keepalived", "dnsdist"]
    wire = Wire({"dnsdist": {"state": "installing"}})
    check = await verify(wire, Out(mixed))
    assert wire.confirmed == 0 and "dnsdist" in check["reason"]
    wire = Wire()
    assert (await verify(wire, Out(mixed)))["ok"] is True


@pytest.mark.anyio
async def test_a_reported_version_alone_confirms_nothing():
    wire = Wire({"adguard": {"state": "error", "message": "crash looping"}})
    check = await verify(wire, Out(DNS_ONLY))                  # right version, role broken
    assert wire.confirmed == 0 and "adguard" in check["reason"]


@pytest.mark.anyio
@pytest.mark.parametrize("kw,needle", [
    ({"version": "0.5.0"}, "runs 0.5.0"),
    ({"to": "0.7.0"}, "targets 0.7.0"),
    ({"health": False}, "health check"),
])
async def test_wrong_version_or_no_health_is_recorded_with_its_reason(kw, needle):
    wire = Wire()
    check = await verify(wire, Out(DNS_ONLY, **kw))
    assert wire.confirmed == 0 and check["ok"] is False and needle in check["reason"]


@pytest.mark.anyio
async def test_a_wrong_artifact_is_not_confirmed(monkeypatch):
    monkeypatch.setattr(hosts.agent_bin, "release_commit", lambda: "a" * 40)
    wire = Wire()
    check = await verify(wire, Out(DNS_ONLY, build={"commit": "b" * 40}))
    assert wire.confirmed == 0 and "shipped artifact" in check["reason"]


@pytest.mark.anyio
async def test_a_confirmation_the_agent_refuses_is_reported_not_swallowed():
    wire = Wire(confirm_status=500)
    check = await verify(wire, Out(DNS_ONLY))
    assert check["ok"] is False and "confirmation could not be delivered" in check["reason"]


@pytest.mark.anyio
async def test_recovery_a_failed_check_is_followed_by_a_confirmation_when_the_role_recovers():
    wire = Wire({"doh-gateway": {"available": True, "state": "starting", "ready": False}})
    first = await verify(wire, Out(DNS_ONLY))
    assert first["ok"] is False and "doh_gateway" in first["reason"] and wire.confirmed == 0
    wire.bodies["doh-gateway"] = BODIES["doh-gateway"]
    second = await verify(wire, Out(DNS_ONLY))
    assert second["ok"] is True and wire.confirmed == 1


@pytest.mark.parametrize("role,body,ok", [
    ("adguard", {"state": "ready"}, True), ("adguard", {"state": "installing"}, False), ("adguard", {}, False),
    ("certificates", {"available": True}, False), ("certificates", {"available": False, "certificate": {"state": "ok"}}, True),
    ("certificates", {"available": False, "certificate": {"state": "expired"}}, False), ("certificates", {"available": False}, False),
    ("admin_access", {"available": True, "listeners": []}, True), ("admin_access", "x", False),
    ("doh_gateway", {"ready": True}, True), ("doh_gateway", {"state": "ready"}, True), ("doh_gateway", {"state": "error", "message": "m"}, False),
])
def test_role_ready_rules(role, body, ok):
    assert upgrade_check.role_ready(role, body)[0] is ok


# ------------------------------------------------------------------ the dashboard state
def test_upgrade_state_stale_or_missing_observation_is_unknown_never_verifying():
    started = NOW - timedelta(minutes=2)
    assert upgrade_check.upgrade_state(phase="installed", started=started, check=None, last_seen=None, now=NOW)[0] == "unknown"
    old = NOW - timedelta(seconds=upgrade_check.FRESH_SECONDS + 1)
    assert upgrade_check.upgrade_state(phase="installed", started=started, check=None, last_seen=old, now=NOW)[0] == "unknown"


def test_upgrade_state_progresses_to_blocked_and_then_timed_out_with_the_reason():
    fresh = NOW - timedelta(seconds=5)
    bad = {"ok": False, "reason": "role adguard is error", "checked_at": fresh.isoformat()}
    def s(age):
        return upgrade_check.upgrade_state(phase="installed", started=NOW - timedelta(seconds=age), check=bad, last_seen=fresh, now=NOW)
    assert s(60) == ("verifying", "role adguard is error")
    assert s(600) == ("blocked", "role adguard is error")
    state, reason = s(2400)
    assert state == "blocked" and "timed out" in reason and "role adguard is error" in reason


def test_an_upgrade_with_no_verification_result_at_all_also_times_out():
    fresh = NOW - timedelta(seconds=5)
    def st(age):
        return upgrade_check.upgrade_state(phase="installed", started=NOW - timedelta(seconds=age), check=None, last_seen=fresh, now=NOW)
    assert st(120)[0] == "verifying"
    assert st(2400)[0] == "blocked" and "timed out" in st(2400)[1]


def test_a_passed_check_waiting_for_the_agent_to_report_confirmed_is_verifying():
    fresh = NOW - timedelta(seconds=5)
    ok = {"ok": True, "reason": None, "checked_at": fresh.isoformat()}
    state, reason = upgrade_check.upgrade_state(phase="installed", started=NOW - timedelta(hours=3), check=ok, last_seen=fresh, now=NOW)
    assert state == "verifying" and "confirmation was sent" in reason


# ------------------------------------------------------------------ the operations API
def _set(session, ag, info, last_seen):
    ag.info, ag.last_seen = info, last_seen
    session.add(ag)
    session.commit()


def _ops(client, headers):
    return [o for o in client.get("/api/encrypted-dns/operations", headers=headers).json()["operations"] if o["type"] == "agent_upgrade"]


def test_the_details_link_goes_to_the_hosts_page_and_names_the_host(client, session, zone, admin_headers):
    from tests.test_r6_encrypted import prepared_zone
    prepared_zone(session, zone, proto="dot")
    ag = session.exec(select(Agent)).first()
    now = datetime.now(timezone.utc)
    _set(session, ag, {"upgrade": {"from": "a", "to": "0.6.0", "phase": "installed", "at": now.isoformat()}}, now)
    (op,) = _ops(client, admin_headers)
    assert op["link"] == "/hosts?host=" + ag.name.replace(" ", "%20") and not op["link"].startswith("/agents")


def test_a_stuck_record_from_the_live_test_reconciles_and_disappears_once_the_agent_reports_confirmed(client, session, zone, admin_headers):
    from tests.test_r6_encrypted import prepared_zone
    prepared_zone(session, zone, proto="dot")
    ag = session.exec(select(Agent)).first()
    now = datetime.now(timezone.utc)
    stuck = {"from": "x", "to": "0.6.0", "phase": "installed", "at": (now - timedelta(minutes=13)).isoformat()}
    _set(session, ag, {"upgrade": stuck}, now)
    (op,) = _ops(client, admin_headers)                      # existing record, no verification result yet: still honest
    assert op["state"] == "verifying" and "first runtime verification" in op["reason"]
    _set(session, ag, {"upgrade": stuck}, now)               # the manager upgrade: the next pass verifies and confirms
    _set(session, ag, {"upgrade": {**stuck, "phase": "confirmed"}}, now)
    assert _ops(client, admin_headers) == []


def test_an_agent_that_is_not_heard_from_shows_unknown_and_never_complete(client, session, zone, admin_headers):
    from tests.test_r6_encrypted import prepared_zone
    prepared_zone(session, zone, proto="dot")
    ag = session.exec(select(Agent)).first()
    now = datetime.now(timezone.utc)
    _set(session, ag, {"upgrade": {"from": "x", "to": "0.6.0", "phase": "installed", "at": (now - timedelta(minutes=13)).isoformat()}}, now - timedelta(minutes=13))
    (op,) = _ops(client, admin_headers)
    assert op["state"] == "unknown" and "no fresh observation" in op["reason"]


def test_a_timed_out_upgrade_stays_visible_as_blocked_with_the_reason(client, session, zone, admin_headers):
    from tests.test_r6_encrypted import prepared_zone
    prepared_zone(session, zone, proto="dot")
    ag = session.exec(select(Agent)).first()
    now = datetime.now(timezone.utc)
    info = {"upgrade": {"from": "x", "to": "0.6.0", "phase": "installed", "at": (now - timedelta(hours=2)).isoformat()},
            "upgrade_check": {"ok": False, "reason": "role adguard is error: crash looping", "checked_at": now.isoformat(), "to": "0.6.0"}}
    _set(session, ag, info, now)
    (op,) = _ops(client, admin_headers)
    assert op["state"] == "blocked" and "timed out" in op["reason"] and "crash looping" in op["reason"]
    assert op["last_observation"]["verified_at"] == info["upgrade_check"]["checked_at"]


def test_a_verification_of_an_earlier_upgrade_is_not_used_for_this_one(client, session, zone, admin_headers):
    from tests.test_r6_encrypted import prepared_zone
    prepared_zone(session, zone, proto="dot")
    ag = session.exec(select(Agent)).first()
    now = datetime.now(timezone.utc)
    info = {"upgrade": {"from": "y", "to": "0.6.0", "phase": "installed", "at": now.isoformat()},
            "upgrade_check": {"ok": True, "reason": None, "checked_at": now.isoformat(), "to": "y"}}
    _set(session, ag, info, now)
    (op,) = _ops(client, admin_headers)
    assert op["last_observation"]["verified_at"] is None and "first runtime verification" in op["reason"]


def test_a_rolled_back_upgrade_stays_visible_as_failed_with_the_agents_reason(client, session, zone, admin_headers):
    from tests.test_r6_encrypted import prepared_zone
    prepared_zone(session, zone, proto="dot")
    ag = session.exec(select(Agent)).first()
    now = datetime.now(timezone.utc)
    _set(session, ag, {"upgrade": {"from": "x", "to": "0.6.0", "phase": "rolled_back", "reason": "the new binary did not stay up", "at": now.isoformat()}}, now)
    (op,) = _ops(client, admin_headers)
    assert op["state"] == "failed" and "did not stay up" in op["reason"]


# ------------------------------------------------------------------ the internal health-check filter (query log)
def test_the_internal_health_check_signature_is_exact():
    from app.routers.querylog import is_internal_health_check as f
    assert f("127.0.0.1", ".", "NS") and f("::1", "", "NS") and f("127.0.0.1", "", "ns")
    assert not f("10.0.0.9", ".", "NS")              # a genuine client asking for the root
    assert not f("127.0.0.1", "example.com", "NS")   # a real query from the host itself
    assert not f("127.0.0.1", ".", "A")
    assert not f("", ".", "NS") and not f(None, None, None)
