"""R6.3 C3: adoption of an EXISTING Unbound (manager side).

The fake agent here is a real HTTP handler behind httpx.MockTransport, and the manager's real AgentClient talks to it, so paths,
methods and JSON bodies are the real contract (the lesson of the C2 reconciliation defect, where a fake with the wrong contract hid the
bug). The documents it answers with are the agent's own: agent/internal/unboundadopt/testdata/*.golden.json, written by the agent's
tests, so both sides share one contract. The same flow against the real agent binary and a real Unbound is in the live harness.
"""
from __future__ import annotations

import asyncio
import json
import pathlib

import httpx
import pytest
from sqlmodel import select

from app import unbound, unbound_adopt
from app import unbound_install as ui
from app.agent_client import AgentClient
from app.models import AuditEntry, LoadBalancer, Server, UnboundConfig
from tests.test_c1_unbound import sample
from tests.test_hosts import make_agent, make_server

DATA = pathlib.Path(__file__).resolve().parents[2] / "agent" / "internal" / "unboundadopt" / "testdata"
CAPS = [unbound.CAP_UNBOUND_DISCOVERY, unbound_adopt.CAP_ADOPT]


def golden(name):
    return json.loads((DATA / f"{name}.golden.json").read_text())


class Wire:
    """The agent, as HTTP."""
    calls: list = []
    status = None
    fail: dict = {}
    apply_state = None
    apply_timeout = False
    applied_silently = False
    silent_state = "adopted_fragment"
    silent_status = None     # the status ENDPOINT's observed state, when it differs from the record's terminal state
    silent_detail = ""       # the last history entry's detail (the agent's actual verification/rollback errors)
    silent_attempt = None    # None: the attempt id the manager sent; "" or another value: an old or foreign record
    last_attempt = ""

    @staticmethod
    def reset():
        Wire.calls, Wire.status, Wire.fail, Wire.apply_state = [], golden("status"), {}, None
        Wire.apply_timeout, Wire.applied_silently, Wire.silent_state = False, False, "adopted_fragment"
        Wire.silent_status, Wire.silent_detail, Wire.silent_attempt, Wire.last_attempt = None, "", None, ""

    @staticmethod
    def route(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content) if req.content else None
        Wire.calls.append((req.method, req.url.path, body))
        key = f"{req.method} {req.url.path}"
        if key in Wire.fail:
            code, msg = Wire.fail[key]
            if code == 0:
                raise httpx.ConnectError("unreachable")
            if code == -1:
                raise httpx.ReadTimeout("no answer")
            return httpx.Response(code, json={"error": msg})
        if key == "GET /v1/info":
            return httpx.Response(200, json={"agent_version": "0.6.0-rc1-dev.x", "capabilities": CAPS})
        if key == "GET /v1/resolver/unbound":
            return httpx.Response(200, json=sample())
        if key == "GET /v1/unbound/adopt":
            if Wire.applied_silently:   # the apply finished on the host while the manager's request had already given up
                st = golden("status")
                st["state"] = Wire.silent_status or Wire.silent_state
                st["record"]["state"] = Wire.silent_state
                st["record"]["attempt_id"] = Wire.last_attempt if Wire.silent_attempt is None else Wire.silent_attempt
                if Wire.silent_detail:
                    st["record"]["history"] = [{"at": "2026-12-21T00:00:00Z", "action": "adopt", "result": Wire.silent_state, "detail": Wire.silent_detail}]
                return httpx.Response(200, json=st)
            return httpx.Response(200, json=Wire.status)
        if key == "POST /v1/unbound/adopt/preview":
            return httpx.Response(200, json=golden("preview_conflict" if "prefetch" in (body or {}).get("options", {}) else "preview"))
        if key == "POST /v1/unbound/adopt/apply" and Wire.apply_timeout:
            Wire.last_attempt = body["attempt_id"]
            Wire.apply_timeout = False
            Wire.applied_silently = True
            raise httpx.ReadTimeout("the agent is still working")
        if key == "POST /v1/unbound/adopt/apply":
            # C8-R2 (modified historical assertion): the approval now also names its attempt (attempt_id), so a lost response can be matched to it
            assert set(body) == {"level", "options", "override", "observed_hash", "preview_hash", "approved_by", "attempt_id"}, body
            res = golden("apply_result")
            if Wire.apply_state:
                res["state"], res["rolled_back"], res["changed"] = Wire.apply_state, True, False
                res["problems"] = ["cloudflare.com over udp at 127.0.0.1:53: rcode 0 before, 2 after"]
            return httpx.Response(200, json=res)
        if key in ("POST /v1/unbound/adopt/rollback", "POST /v1/unbound/adopt/release"):
            res = golden("apply_result")
            res["state"] = "rolled_back" if key.endswith("rollback") else "released"
            res["record"]["state"] = res["state"]
            return httpx.Response(200, json=res)
        return httpx.Response(404, json={"error": "no such route"})


class WireClient(AgentClient):
    def __init__(self, base_url, *, pki=None, timeout=None):
        self.base_url, self.timeout = base_url, timeout or 15.0
        self._client = httpx.AsyncClient(transport=httpx.MockTransport(Wire.route), base_url="http://agent")


@pytest.fixture(autouse=True)
def wire(monkeypatch):
    monkeypatch.setattr(unbound_adopt, "OUTCOME_WAIT", 0.0)
    for mod in (unbound, unbound_adopt):
        monkeypatch.setattr(mod, "AgentClient", WireClient)
    Wire.reset()
    unbound.reset_throttle()


@pytest.fixture
def host(session, zone):
    agent = make_agent(session, zone=zone)
    agent.info = {"agent_version": "0.6.0-rc1-dev.x", "capabilities": CAPS}
    session.add(agent)
    session.commit()
    return make_server(session, "test-dns", zone, agent=agent)


def url(server, tail=""):
    return f"/api/servers/{server.id}/unbound/adopt{tail}"


def discovered(client, admin_headers, host):
    assert client.post(f"/api/servers/{host.id}/unbound/discover", headers=admin_headers).status_code == 200
    unbound.reset_throttle()


def preview(client, admin_headers, host, level="fragment", options=None):
    options = {"msg-cache-size": "64m", "hide-version": "yes"} if options is None and level == "fragment" else (options or {})
    return client.post(url(host, "/preview"), json={"level": level, "options": options}, headers=admin_headers)


def cfg_of(session):
    session.expire_all()
    return session.exec(select(UnboundConfig)).one()


def agent_calls(prefix="/v1/unbound/adopt"):
    return [(m, p) for m, p, _ in Wire.calls if p.startswith(prefix)]


# ------------------------------------------------------------------ what is offered, and to whom
def test_adoption_is_offered_for_an_observed_unmanaged_unbound(client, admin_headers, host):
    discovered(client, admin_headers, host)
    v = client.get(url(host), headers=admin_headers).json()
    assert v["available"] is True and v["refusal"] is None and v["capability"]["listed"] is True
    assert v["state"] == "discovered_unmanaged" and v["adopted"] is False and "restart Unbound" in v["never"]


def test_nothing_is_offered_before_a_discovery(client, admin_headers, host):
    v = client.get(url(host), headers=admin_headers).json()
    assert v["available"] is False and v["refusal"]["code"] == "not_discovered"
    r = preview(client, admin_headers, host)
    assert r.status_code == 409 and agent_calls() == []


@pytest.mark.parametrize("path", ["/preview", "/apply", "/rollback", "/release"])
def test_only_an_administrator_can_act(client, viewer_headers, admin_headers, host, path):
    discovered(client, admin_headers, host)
    body = {"level": "observe"} if path == "/preview" else ({"preview_hash": "x"} if path == "/apply" else {})
    assert client.post(url(host, path), json=body, headers=viewer_headers).status_code == 403
    assert client.post(url(host, path), json=body).status_code in (401, 403)
    assert agent_calls() == []
    assert client.get(url(host), headers=viewer_headers).status_code == 200


def test_an_older_agent_is_never_called(client, admin_headers, session, host):
    discovered(client, admin_headers, host)
    agent = host.agent_id and session.get(__import__("app.models", fromlist=["Agent"]).Agent, host.agent_id)
    agent.info = {"agent_version": "0.5.0", "capabilities": [unbound.CAP_UNBOUND_DISCOVERY]}
    session.add(agent)
    session.commit()
    assert client.get(url(host), headers=admin_headers).json()["refusal"]["code"] == "agent_lacks_capability"
    assert preview(client, admin_headers, host).status_code == 409
    assert agent_calls() == []


def test_a_load_balancer_is_refused(client, admin_headers, session, host, zone):
    discovered(client, admin_headers, host)
    session.add(LoadBalancer(name="lb", zone_id=zone.id, agent_id=host.agent_id))
    session.commit()
    assert client.get(url(host), headers=admin_headers).json()["refusal"]["code"] == "load_balancer"
    assert preview(client, admin_headers, host).status_code == 409 and agent_calls() == []


def test_a_host_the_manager_installed_is_refused(client, admin_headers, session, host):
    discovered(client, admin_headers, host)
    cfg = cfg_of(session)
    cfg.managed, cfg.state = True, "managed"
    session.add(cfg)
    session.commit()
    assert client.get(url(host), headers=admin_headers).json()["refusal"]["code"] == "managed"
    assert preview(client, admin_headers, host).status_code == 409 and agent_calls() == []


def test_a_requested_installation_and_an_adoption_exclude_each_other(client, admin_headers, session, host):
    discovered(client, admin_headers, host)
    cfg = cfg_of(session)
    cfg.install = {"intent": {"enabled": True, "settings": {}}, "phase": "awaiting_approval"}
    session.add(cfg)
    session.commit()
    assert client.get(url(host), headers=admin_headers).json()["refusal"]["code"] == "install_requested"
    cfg = cfg_of(session)
    cfg.install, cfg.state = None, "adopted_fragment"
    session.add(cfg)
    session.commit()
    with pytest.raises(ui.Invalid):
        ui.request_install(session, session.get(Server, host.id), {}, "admin-user")


# ------------------------------------------------------------------ the preview
def test_a_preview_is_requested_over_the_real_route_and_stored(client, admin_headers, session, host):
    discovered(client, admin_headers, host)
    r = preview(client, admin_headers, host)
    assert r.status_code == 200, r.text
    assert [c for c in Wire.calls if c[1] == "/v1/unbound/adopt/preview"] == [("POST", "/v1/unbound/adopt/preview",
            {"level": "fragment", "options": {"msg-cache-size": "64m", "hide-version": "yes"}, "override": {}})]
    v = r.json()
    assert v["preview"]["response"]["preview_hash"] == golden("preview")["preview_hash"]
    assert v["preview"]["response"]["fragment"].startswith("# Managed by AdGuard Admin")
    assert v["preview"]["response"]["needs_restart"] is False and v["approval"] is None and v["adopted"] is False
    cfg = cfg_of(session)
    assert cfg.managed is False and cfg.desired is None and cfg.desired_hash is None and cfg.state == "discovered_unmanaged"


def test_a_preview_never_changes_anything_and_discards_an_earlier_approval(client, admin_headers, session, host):
    discovered(client, admin_headers, host)
    preview(client, admin_headers, host)
    cfg = cfg_of(session)
    a = dict(cfg.adoption)
    a["approval"] = {"by": "x", "preview_hash": "old"}
    cfg.adoption = a
    session.add(cfg)
    session.commit()
    assert preview(client, admin_headers, host).json()["approval"] is None
    assert [p for m, p in agent_calls() if p.endswith(("apply", "rollback", "release"))] == []


@pytest.mark.parametrize("body", [{"level": "takeover"}, {"level": "observe", "options": {"verbosity": "2"}},
                                  {"level": "fragment", "options": {"verbosity": "2\ninterface: 0.0.0.0"}},
                                  {"level": "fragment", "options": {"Bad Name": "1"}}, {"level": "fragment", "options": {"verbosity": "1"}, "override": {"other": True}},
                                  {"level": "fragment", "options": {f"o{i}": "1" for i in range(13)}}])
def test_an_invalid_request_never_reaches_the_agent(client, admin_headers, host, body):
    discovered(client, admin_headers, host)
    assert client.post(url(host, "/preview"), json=body, headers=admin_headers).status_code in (409, 422)
    assert agent_calls() == []


def test_a_conflict_is_shown_and_blocks_the_approval(client, admin_headers, host):
    discovered(client, admin_headers, host)
    v = preview(client, admin_headers, host, options={"prefetch": "yes"}).json()
    assert v["preview"]["response"]["refusals"] and v["preview"]["response"]["options"][0]["status"] == "conflict"
    n = len(Wire.calls)
    r = client.post(url(host, "/apply"), json={"preview_hash": v["preview"]["response"]["preview_hash"]}, headers=admin_headers)
    assert r.status_code == 409 and "refusals" in r.json()["detail"] and len(Wire.calls) == n


def test_an_agent_answer_that_is_too_large_or_malformed_is_rejected(client, admin_headers, session, host, monkeypatch):
    discovered(client, admin_headers, host)
    big = golden("preview")
    big["fragment"] = "x" * 9000
    monkeypatch.setattr(Wire, "route", staticmethod(lambda req: httpx.Response(200, json=big)))
    assert preview(client, admin_headers, host).status_code == 409
    assert cfg_of(session).adoption is None


def test_unknown_fields_from_the_agent_are_dropped(client, admin_headers, host, monkeypatch):
    discovered(client, admin_headers, host)
    pv = golden("preview")
    pv["private_key"] = "-----BEGIN PRIVATE KEY-----"
    monkeypatch.setattr(Wire, "route", staticmethod(lambda req: httpx.Response(200, json=pv)))
    r = preview(client, admin_headers, host)
    assert r.status_code == 200 and "PRIVATE KEY" not in r.text


# ------------------------------------------------------------------ the approval and the adoption
def approve(client, admin_headers, host, level="fragment", options=None):
    v = preview(client, admin_headers, host, level, options).json()
    return client.post(url(host, "/apply"), json={"preview_hash": v["preview"]["response"]["preview_hash"]}, headers=admin_headers)


def test_the_approval_is_bound_to_the_previewed_hash(client, admin_headers, host):
    discovered(client, admin_headers, host)
    preview(client, admin_headers, host)
    n = len(Wire.calls)
    r = client.post(url(host, "/apply"), json={"preview_hash": "0" * 64}, headers=admin_headers)
    assert r.status_code == 409 and "preview changed" in r.json()["detail"] and len(Wire.calls) == n
    assert client.post(url(host, "/apply"), json={"preview_hash": ""}, headers=admin_headers).status_code == 409
    assert len(Wire.calls) == n


def test_apply_without_a_preview_is_refused(client, admin_headers, host):
    discovered(client, admin_headers, host)
    assert client.post(url(host, "/apply"), json={"preview_hash": "x"}, headers=admin_headers).status_code == 409
    assert agent_calls() == []


def test_an_approved_fragment_adoption_is_recorded_and_stays_unmanaged(client, admin_headers, session, host):
    discovered(client, admin_headers, host)
    r = approve(client, admin_headers, host)
    assert r.status_code == 200, r.text
    v = r.json()
    assert v["state"] == "adopted_fragment" and v["adopted"] is True and v["level"] == "fragment"
    assert v["approval"]["by"] == "admin-user" and v["record"]["fragment_sha256"] == golden("apply_result")["record"]["fragment_sha256"]
    assert v["record"]["backup"]["files"] == golden("apply_result")["record"]["backup"]["files"] and v["result"]["problems"] == []
    body = [b for m, p, b in Wire.calls if p.endswith("/apply")][0]
    assert body["approved_by"] == "admin-user" and body["options"] == {"msg-cache-size": "64m", "hide-version": "yes"}
    cfg = cfg_of(session)
    assert cfg.state == "adopted_fragment" and cfg.managed is False and cfg.desired is None and cfg.desired_hash is None
    assert client.get(f"/api/servers/{host.id}/unbound", headers=admin_headers).json()["mode"] == "read_only"


def test_observe_only_adoption(client, admin_headers, session, host, monkeypatch):
    discovered(client, admin_headers, host)
    res = golden("apply_result")
    res["state"], res["changed"], res["record"]["state"], res["record"]["level"] = "observed_only", False, "observed_only", "observe"
    orig = Wire.route
    monkeypatch.setattr(Wire, "route", staticmethod(lambda req: httpx.Response(200, json=res) if req.url.path.endswith("/apply") else orig(req)))
    pv = golden("preview")
    pv["level"], pv["options"], pv["fragment"] = "observe", [], ""
    monkeypatch.setattr(Wire, "route", staticmethod(lambda req: httpx.Response(200, json=res) if req.url.path.endswith("/apply") else
                                                     (httpx.Response(200, json=pv) if req.url.path.endswith("/preview") else orig(req))))
    v = client.post(url(host, "/preview"), json={"level": "observe"}, headers=admin_headers).json()
    r = client.post(url(host, "/apply"), json={"preview_hash": v["preview"]["response"]["preview_hash"]}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["state"] == "observed_only"
    assert cfg_of(session).state == "observed_only" and cfg_of(session).managed is False


def test_a_later_discovery_keeps_an_adopted_state(client, admin_headers, session, host):
    discovered(client, admin_headers, host)
    approve(client, admin_headers, host)
    unbound.reset_throttle()
    assert client.post(f"/api/servers/{host.id}/unbound/discover", headers=admin_headers).status_code == 200
    cfg = cfg_of(session)
    assert cfg.state == "adopted_fragment" and cfg.managed is False


def test_a_changed_host_is_refused_as_stale_and_nothing_is_recorded_as_adopted(client, admin_headers, session, host):
    discovered(client, admin_headers, host)
    v = preview(client, admin_headers, host).json()
    Wire.fail["POST /v1/unbound/adopt/apply"] = (409, "stale: the host or the preview changed since the approval; run the preview again")
    r = client.post(url(host, "/apply"), json={"preview_hash": v["preview"]["response"]["preview_hash"]}, headers=admin_headers)
    assert r.status_code == 409 and "changed since the preview" in r.json()["detail"]
    cfg = cfg_of(session)
    assert cfg.state == "discovered_unmanaged" and cfg.adoption["preview"]["stale"] is True and "approval" not in cfg.adoption
    assert client.get(url(host), headers=admin_headers).json()["preview_outdated"] is True


def test_an_agent_refusal_is_reported_and_changes_nothing(client, admin_headers, session, host):
    discovered(client, admin_headers, host)
    v = preview(client, admin_headers, host).json()
    Wire.fail["POST /v1/unbound/adopt/apply"] = (422, "refused: a later setting wins over the fragment")
    r = client.post(url(host, "/apply"), json={"preview_hash": v["preview"]["response"]["preview_hash"]}, headers=admin_headers)
    assert r.status_code == 409 and "later setting" in r.json()["detail"]
    assert cfg_of(session).state == "discovered_unmanaged"


def test_a_rolled_back_adoption_is_not_claimed(client, admin_headers, session, host):
    discovered(client, admin_headers, host)
    Wire.apply_state = "rolled_back"
    r = approve(client, admin_headers, host)
    assert r.status_code == 200
    v = r.json()
    assert v["adopted"] is False and v["state"] == "discovered_unmanaged" and v["approval"] is None
    assert "cloudflare.com" in v["result"]["problems"][0] and v["result"]["rolled_back"] is True
    assert cfg_of(session).state == "discovered_unmanaged"


def test_an_unreachable_agent_changes_nothing(client, admin_headers, session, host):
    discovered(client, admin_headers, host)
    v = preview(client, admin_headers, host).json()
    Wire.fail["POST /v1/unbound/adopt/apply"] = (0, "")
    Wire.status = {"state": "none", "level": "", "reasons": []}   # the agent answers a status, and nothing is adopted: the apply never happened
    r = client.post(url(host, "/apply"), json={"preview_hash": v["preview"]["response"]["preview_hash"]}, headers=admin_headers)
    assert r.status_code == 409 and cfg_of(session).state == "discovered_unmanaged"


# ------------------------------------------------------------------ drift is reported, never repaired
def poll(session, host):
    session.expire_all()
    asyncio.run(unbound_adopt.poll_agent(session, host.agent_id))


def test_drift_is_reported_and_never_repaired(client, admin_headers, session, host):
    discovered(client, admin_headers, host)
    approve(client, admin_headers, host)
    Wire.calls.clear()
    Wire.status = {"state": "drifted", "level": "fragment", "reasons": ["the fragment was changed after it was written"]}
    poll(session, host)
    v = client.get(url(host), headers=admin_headers).json()
    assert v["status"]["state"] == "drifted" and "changed after" in v["status"]["reasons"][0]
    assert v["adopted"] is True and cfg_of(session).state == "adopted_fragment"
    assert Wire.calls == [("GET", "/v1/unbound/adopt", None)]  # one read, and no write of any kind


def test_an_operator_change_to_the_host_is_reported(client, admin_headers, session, host):
    discovered(client, admin_headers, host)
    approve(client, admin_headers, host)
    Wire.status = {"state": "host_changed", "level": "fragment", "reasons": ["the operator's configuration files changed since the approval"]}
    poll(session, host)
    assert client.get(url(host), headers=admin_headers).json()["status"]["state"] == "host_changed"


def test_an_unreachable_agent_is_reported_not_guessed(client, admin_headers, session, host):
    discovered(client, admin_headers, host)
    approve(client, admin_headers, host)
    Wire.fail["GET /v1/unbound/adopt"] = (0, "")
    poll(session, host)
    assert client.get(url(host), headers=admin_headers).json()["status"]["state"] == "unavailable"
    assert cfg_of(session).state == "adopted_fragment"


def test_hosts_that_are_not_adopted_are_never_polled(client, admin_headers, session, host):
    discovered(client, admin_headers, host)
    Wire.calls.clear()
    poll(session, host)
    assert Wire.calls == []


def test_the_reconcile_hook_polls_an_adopted_host(client, admin_headers, session, host, monkeypatch):
    from app import hosts
    discovered(client, admin_headers, host)
    approve(client, admin_headers, host)
    Wire.calls.clear()
    asyncio.run(hosts._drive_unbound(host.agent_id))
    assert ("GET", "/v1/unbound/adopt", None) in Wire.calls


# ------------------------------------------------------------------ rollback and release
@pytest.mark.parametrize("action", ["rollback", "release"])
def test_rollback_and_release_hand_the_host_back_to_the_operator(client, admin_headers, session, host, action):
    discovered(client, admin_headers, host)
    approve(client, admin_headers, host)
    body = {"remove_fragment": True} if action == "release" else None
    r = client.post(url(host, f"/{action}"), json=body, headers=admin_headers) if body else client.post(url(host, f"/{action}"), headers=admin_headers)
    assert r.status_code == 200, r.text
    v = r.json()
    assert v["adopted"] is False and v["state"] == "discovered_unmanaged" and v["preview"] is None and v["approval"] is None
    sent = [b for m, p, b in Wire.calls if p.endswith(f"/{action}")]
    assert sent == [{"remove_fragment": True} if action == "release" else {}]
    assert [h["action"] for h in v["history"]][-1] == action


def test_rollback_of_nothing_is_refused(client, admin_headers, host):
    discovered(client, admin_headers, host)
    assert client.post(url(host, "/rollback"), headers=admin_headers).status_code == 409
    assert client.post(url(host, "/release"), json={}, headers=admin_headers).status_code == 409
    assert agent_calls() == []


# ------------------------------------------------------------------ audit, secrets, upgrade path
def test_the_audit_names_who_and_what_but_never_the_configuration(client, admin_headers, session, host):
    discovered(client, admin_headers, host)
    approve(client, admin_headers, host)
    rows = session.exec(select(AuditEntry).where(AuditEntry.action.like("unbound.adopt.%"))).all()
    assert [r.action for r in rows] == ["unbound.adopt.preview", "unbound.adopt.apply"]
    assert all(r.actor == "admin-user" and r.target == "test-dns" for r in rows)
    text = " ".join(r.detail for r in rows)
    for leak in ("msg-cache-size: 64m", "/etc/unbound", "server:"):
        assert leak not in text


def test_the_history_is_bounded(client, admin_headers, session, host):
    discovered(client, admin_headers, host)
    for _ in range(40):
        preview(client, admin_headers, host)
    assert len(cfg_of(session).adoption["history"]) <= 30


def test_the_column_is_added_to_a_database_from_before_c3(tmp_path, monkeypatch):
    from sqlalchemy import create_engine, inspect, text
    from app import database
    eng = create_engine(f"sqlite:///{tmp_path}/old.db")
    with eng.begin() as c:
        c.execute(text("CREATE TABLE unboundconfig (id INTEGER PRIMARY KEY, server_id INTEGER, install JSON)"))
    monkeypatch.setattr(database, "engine", eng)
    database._ensure_columns()
    assert "adoption" in {c["name"] for c in inspect(eng).get_columns("unboundconfig")}


def test_the_client_has_no_route_to_restart_or_edit(client):
    import inspect as insp
    src = insp.getsource(AgentClient.unbound_adopt)
    assert "restart" not in src and "reload" not in src and "PUT" not in src
    with pytest.raises(ValueError):
        asyncio.run(WireClient("http://x").unbound_adopt("restart"))


# ------------------------------------------------------------------ found by the real-agent harness: a slow host outlasts the manager's request
def test_a_timeout_during_apply_is_reconciled_with_what_the_agent_says_happened(client, admin_headers, host, session):
    discovered(client, admin_headers, host)
    pv = preview(client, admin_headers, host).json()["preview"]["response"]
    Wire.apply_timeout = True
    r = client.post(url(host, "/apply"), json={"preview_hash": pv["preview_hash"]}, headers=admin_headers)
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "adopted_fragment"
    assert cfg_of(session).state == "adopted_fragment" and cfg_of(session).managed is False
    assert not any(m == "POST" and p.endswith("/apply") and False for m, p in agent_calls())


def test_a_timeout_whose_outcome_cannot_be_confirmed_claims_nothing(client, admin_headers, host, session):
    discovered(client, admin_headers, host)
    pv = preview(client, admin_headers, host).json()["preview"]["response"]
    Wire.fail["POST /v1/unbound/adopt/apply"] = (-1, "no answer")
    Wire.fail["GET /v1/unbound/adopt"] = (0, "unreachable")
    r = client.post(url(host, "/apply"), json={"preview_hash": pv["preview_hash"]}, headers=admin_headers)
    assert r.status_code == 409 and "outcome could not be confirmed" in r.text
    assert cfg_of(session).state == "discovered_unmanaged"
    assert cfg_of(session).adoption["history"][-1]["result"] == "unknown"


def test_a_refused_connection_is_not_waited_on(client, admin_headers, host, session, monkeypatch):
    discovered(client, admin_headers, host)
    pv = preview(client, admin_headers, host).json()["preview"]["response"]
    Wire.fail["POST /v1/unbound/adopt/apply"] = (0, "refused")
    monkeypatch.setattr(unbound_adopt, "OUTCOME_WAIT", 3600.0)   # would hang the request if the manager waited
    r = client.post(url(host, "/apply"), json={"preview_hash": pv["preview_hash"]}, headers=admin_headers)
    assert r.status_code == 409 and "refused" in r.text and not [1 for m, p in agent_calls() if m == "GET" and p.endswith("/adopt")][1:]


# ------------------------------------------------------------------ C8-R2: the outcome of a lost apply is recovered for THIS attempt, whatever it was
def _lost_apply(client, admin_headers, host, state, **wire):
    discovered(client, admin_headers, host)
    pv = preview(client, admin_headers, host).json()["preview"]["response"]
    Wire.apply_timeout, Wire.silent_state = True, state
    for k, v in wire.items():
        setattr(Wire, k, v)
    return client.post(url(host, "/apply"), json={"preview_hash": pv["preview_hash"]}, headers=admin_headers)


def _last(session):
    return cfg_of(session).adoption["history"][-1]


def test_a_lost_apply_is_never_sent_again(client, admin_headers, host):
    _lost_apply(client, admin_headers, host, "rolled_back")
    assert len([1 for m, p in agent_calls() if m == "POST" and p.endswith("/apply")]) == 1


def test_a_rolled_back_outcome_of_this_attempt_is_recovered_with_the_real_errors(client, admin_headers, host, session):
    detail = "cloudflare.com over udp at 127.0.0.1:53: no answer after the change; the service changed during the reload"
    r = _lost_apply(client, admin_headers, host, "rolled_back", silent_detail=detail)
    assert r.status_code == 200, r.text
    assert cfg_of(session).state == "discovered_unmanaged" and cfg_of(session).managed is False
    h = _last(session)
    assert h["result"] == "rolled_back" and "no answer after the change" in h["detail"]
    assert cfg_of(session).adoption["result"]["rolled_back"] is True and cfg_of(session).adoption["result"]["changed"] is False


def test_a_durable_failed_rollback_is_drifted_needs_the_operator_and_is_never_adopted(client, admin_headers, host, session):
    detail = "the service changed during the reload; ROLLBACK FAILED, remove the fragment by hand: reload: exit 1"
    r = _lost_apply(client, admin_headers, host, "drifted", silent_detail=detail)
    assert r.status_code == 200, r.text
    cfg = cfg_of(session)
    assert cfg.state != "adopted_fragment" and cfg.managed is False
    assert _last(session)["result"] == "drifted" and "ROLLBACK FAILED" in _last(session)["detail"]
    assert cfg.adoption["status"]["state"] == "drifted" and any("fragment may still be in effect" in x for x in cfg.adoption["status"]["reasons"])
    assert cfg.adoption["result"]["changed"] is False


def test_drift_observed_later_is_not_the_outcome_of_the_attempt(client, admin_headers, host, session):
    # the attempt ended adopted (durable record), a later status observes drift: the attempt's outcome is still "adopted", the drift is reported by the status check
    r = _lost_apply(client, admin_headers, host, "adopted_fragment", silent_status="drifted")
    assert r.status_code == 200 and cfg_of(session).state == "adopted_fragment"


@pytest.mark.parametrize("terminal", ["adopted_fragment", "rolled_back", "drifted"])
def test_an_older_record_with_the_same_preview_hash_is_not_this_attempt(client, admin_headers, host, session, terminal):
    r = _lost_apply(client, admin_headers, host, terminal, silent_attempt="an-older-attempt")
    assert r.status_code == 409 and "could not be confirmed" in r.text
    assert cfg_of(session).state == "discovered_unmanaged" and _last(session)["result"] == "unknown"


@pytest.mark.parametrize("terminal", ["adopted_fragment", "rolled_back", "drifted"])
def test_a_record_without_an_attempt_id_is_not_taken_for_this_attempt(client, admin_headers, host, session, terminal):
    r = _lost_apply(client, admin_headers, host, terminal, silent_attempt="")      # an agent from before attempt ids
    assert r.status_code == 409 and _last(session)["result"] == "unknown"


def test_a_record_for_another_preview_is_not_this_attempt(client, admin_headers, host, session):
    orig = Wire.route

    def other_hash(req):
        resp = orig(req)
        if req.method == "GET" and req.url.path == "/v1/unbound/adopt":
            d = json.loads(resp.content)
            d["record"]["preview_hash"] = "f" * 64
            return httpx.Response(200, json=d)
        return resp
    Wire.route = staticmethod(other_hash)
    try:
        r = _lost_apply(client, admin_headers, host, "rolled_back")
    finally:
        Wire.route = staticmethod(orig)
    assert r.status_code == 409 and _last(session)["result"] == "unknown"


def test_the_attempt_id_is_new_for_every_approval_and_kept_in_the_approval(client, admin_headers, host, session):
    discovered(client, admin_headers, host)
    approve(client, admin_headers, host)
    client.post(url(host, "/rollback"), headers=admin_headers)
    unbound.reset_throttle()
    discovered(client, admin_headers, host)
    approve(client, admin_headers, host)
    ids = [b["attempt_id"] for m, p, b in Wire.calls if m == "POST" and p.endswith("/apply")]
    assert len(ids) == 2 and ids[0] != ids[1] and all(len(i) == 32 for i in ids)
