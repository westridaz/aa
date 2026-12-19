"""R6.3 C4: the managed configuration of an Unbound (manager side).

The fake agent is a real HTTP handler behind httpx.MockTransport and the manager's real AgentClient talks to it, so paths, methods and
JSON bodies are the real contract. The documents it answers with are the agent's own (agent/internal/unboundadopt/testdata/cfg_*.golden.json,
written by the agent's tests). The same flow against the real agent binary and a real Unbound is in the live harness.
"""
from __future__ import annotations

import asyncio
import copy
import json
import pathlib

import httpx
import pytest
from sqlmodel import select

from app import unbound, unbound_adopt, unbound_config
from app.agent_client import AgentClient
from app.models import Agent, AuditEntry, LoadBalancer, UnboundConfig
from tests.test_c1_unbound import sample
from tests.test_hosts import make_agent, make_server

DATA = pathlib.Path(__file__).resolve().parents[2] / "agent" / "internal" / "unboundadopt" / "testdata"
CAPS = [unbound.CAP_UNBOUND_DISCOVERY, unbound_adopt.CAP_ADOPT, unbound_config.CAP_CONFIG]


def golden(name):
    return json.loads((DATA / f"cfg_{name}.golden.json").read_text())


class W:
    """The agent, as HTTP."""
    calls: list = []
    fail: dict = {}
    doc = None
    ops: dict = {}
    pv = None
    start_state = "running"  # what an apply is answered with: running | committed | rolled_back

    @staticmethod
    def reset():
        W.calls, W.fail, W.ops, W.start_state = [], {}, {}, "running"
        W.pv = golden("preview")
        # the document golden was taken after the change (revision 1); the manager sees the one before it
        W.doc = {**golden("document"), "revision": W.pv["base_revision"]}

    @staticmethod
    def finish(op_id, state="committed"):
        op = copy.deepcopy(golden("operation"))
        op["id"] = op_id
        if state == "rolled_back":
            op.update(outcome="rolled_back", application="restored", verification="failed", new_revision=0,
                      problems=["cloudflare.com over udp at 127.0.0.1:53: rcode 0 before, 2 after"])
        W.ops[op_id] = op

    @staticmethod
    def route(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content) if req.content else None
        W.calls.append((req.method, req.url.path, body))
        key = f"{req.method} {req.url.path}"
        if key in W.fail:
            code, msg = W.fail[key]
            if code == 0:
                raise httpx.ConnectError("unreachable")
            if code == -1:
                raise httpx.ReadTimeout("no answer")
            return httpx.Response(code, json={"error": msg})
        if key == "GET /v1/info":
            return httpx.Response(200, json={"agent_version": "0.6.0-rc1-dev.x", "capabilities": CAPS})
        if key == "GET /v1/resolver/unbound":
            return httpx.Response(200, json=sample())
        if key == "GET /v1/unbound/config":
            return httpx.Response(200, json=W.doc)
        if key == "POST /v1/unbound/config/preview":
            return httpx.Response(200, json=golden("preview_expansion") if "cache-max-ttl" in (body or {}).get("set", {}) else W.pv)
        if key == "POST /v1/unbound/config/apply":
            op = copy.deepcopy(golden("operation"))
            op.update(id=body["operation_id"], phase="approved", outcome="", application="pending", verification="pending", new_revision=0,
                      changes=[], problems=[])
            W.ops[body["operation_id"]] = op
            if W.start_state != "running":
                W.finish(body["operation_id"], W.start_state)
            return httpx.Response(202, json=W.ops[body["operation_id"]])
        if req.method == "GET" and req.url.path.startswith("/v1/unbound/config/operations/"):
            op = W.ops.get(req.url.path.rsplit("/", 1)[1])
            return httpx.Response(200, json=op) if op else httpx.Response(404, json={"error": "not found: no such operation"})
        return httpx.Response(404, json={"error": "no such route"})


class WireClient(AgentClient):
    def __init__(self, base_url, *, pki=None, timeout=None):
        self.base_url, self.timeout = base_url, timeout or 15.0
        self._client = httpx.AsyncClient(transport=httpx.MockTransport(W.route), base_url="http://agent")


@pytest.fixture(autouse=True)
def wire(monkeypatch):
    for mod in (unbound, unbound_config):
        monkeypatch.setattr(mod, "AgentClient", WireClient)
    W.reset()
    unbound.reset_throttle()


@pytest.fixture
def host(session, zone):
    agent = make_agent(session, zone=zone)
    agent.info = {"agent_version": "0.6.0-rc1-dev.x", "capabilities": CAPS}
    session.add(agent)
    session.commit()
    return make_server(session, "test-dns", zone, agent=agent)


def url(server, tail=""):
    return f"/api/servers/{server.id}/unbound/config{tail}"


def cfg_of(session):
    session.expire_all()
    return session.exec(select(UnboundConfig)).one()


def adopted(client, admin_headers, session, host, state="adopted_fragment", managed=False):
    assert client.post(f"/api/servers/{host.id}/unbound/discover", headers=admin_headers).status_code == 200
    unbound.reset_throttle()
    cfg = cfg_of(session)
    cfg.state, cfg.managed = state, managed
    session.add(cfg)
    session.commit()
    assert client.post(url(host, "/refresh"), headers=admin_headers).status_code == 200
    W.calls.clear()


def agent_calls(prefix="/v1/unbound/config"):
    return [(m, p) for m, p, _ in W.calls if p.startswith(prefix)]


def posts():
    return [c for c in agent_calls() if c[0] == "POST" and c[1].endswith("/apply")]


def start(client, admin_headers, host, set_=None):
    r = client.post(url(host, "/preview"), json={"set": set_ or {"msg-cache-size": "96m"}}, headers=admin_headers)
    assert r.status_code == 200, r.text
    h = r.json()["preview"]["response"]["preview_hash"]
    return client.post(url(host, "/apply"), json={"preview_hash": h}, headers=admin_headers)


# ------------------------------------------------------------------ what is offered, and to whom
@pytest.mark.parametrize("state,managed", [("adopted_fragment", False), ("managed", True)])
def test_both_ownership_targets_are_offered(client, admin_headers, session, host, state, managed):
    adopted(client, admin_headers, session, host, state, managed)
    v = client.get(url(host), headers=admin_headers).json()
    assert v["available"] is True and v["refusal"] is None and v["document"]["writable"] is True
    assert v["document"]["target"] == "adopted" and len(v["document"]["options"]) == 17 and "restart Unbound" in v["never"]


def test_a_discovered_unmanaged_or_observe_only_resolver_is_never_writable(client, admin_headers, session, host):
    assert client.post(f"/api/servers/{host.id}/unbound/discover", headers=admin_headers).status_code == 200
    v = client.get(url(host), headers=admin_headers).json()
    assert v["available"] is False and v["refusal"]["code"] == "not_managed"
    r = client.post(url(host, "/preview"), json={"set": {"prefetch": "yes"}}, headers=admin_headers)
    assert r.status_code == 409 and agent_calls() == []
    cfg = cfg_of(session)
    cfg.state = "observed_only"
    session.add(cfg)
    session.commit()
    assert client.get(url(host), headers=admin_headers).json()["refusal"]["code"] == "observe_only"
    assert client.post(url(host, "/preview"), json={"set": {"prefetch": "yes"}}, headers=admin_headers).status_code == 409
    assert agent_calls() == []


def test_an_older_agent_and_a_load_balancer_are_never_called(client, admin_headers, session, host, zone):
    adopted(client, admin_headers, session, host)
    session.add(LoadBalancer(name="lb", zone_id=zone.id, agent_id=host.agent_id))
    session.commit()
    assert client.get(url(host), headers=admin_headers).json()["refusal"]["code"] == "load_balancer"
    session.exec(__import__("sqlmodel").delete(LoadBalancer))
    session.commit()
    agent = session.get(Agent, host.agent_id)
    agent.info = {"agent_version": "0.5.0", "capabilities": [unbound.CAP_UNBOUND_DISCOVERY]}
    session.add(agent)
    session.commit()
    assert client.get(url(host), headers=admin_headers).json()["refusal"]["code"] == "agent_lacks_capability"
    assert client.post(url(host, "/preview"), json={"set": {"prefetch": "yes"}}, headers=admin_headers).status_code == 409
    assert agent_calls() == []


@pytest.mark.parametrize("path,body", [("/preview", {"set": {"prefetch": "yes"}}), ("/apply", {"preview_hash": "x"}), ("/refresh", None), ("/preview/cancel", {"preview_hash": "x"})])
def test_only_an_administrator_can_act(client, viewer_headers, admin_headers, session, host, path, body):
    adopted(client, admin_headers, session, host)
    assert client.post(url(host, path), json=body, headers=viewer_headers).status_code == 403
    assert client.post(url(host, path), json=body).status_code in (401, 403)
    assert agent_calls() == []
    assert client.get(url(host), headers=viewer_headers).status_code == 200


# ------------------------------------------------------------------ requests are typed before the agent sees them
@pytest.mark.parametrize("body", [
    {"set": {"prefetch": "yes\nport: 1"}}, {"set": {"prefetch": 'ye"s'}}, {"set": {"Prefetch": "yes"}}, {"set": {"../x": "yes"}}, {"set": {}},
    {"set": {"prefetch": "yes"}, "override": {"verbosity": True}}, {"set": {"prefetch": "yes"}, "expand": ["verbosity"]},
    {"set": {"prefetch": "yes"}, "unset": ["prefetch"]}, {"kind": "rollback", "set": {"prefetch": "yes"}}, {"kind": "reboot"},
    {"set": {f"opt-{i}": "1" for i in range(18)}}, {"set": {"prefetch": "x" * 41}},
])
def test_a_malformed_request_never_reaches_the_agent(client, admin_headers, session, host, body):
    adopted(client, admin_headers, session, host)
    assert client.post(url(host, "/preview"), json=body, headers=admin_headers).status_code == 409
    assert agent_calls() == []


# ------------------------------------------------------------------ preview and approval
def test_a_preview_is_stored_and_replaces_an_earlier_approval(client, admin_headers, session, host):
    adopted(client, admin_headers, session, host)
    r = client.post(url(host, "/preview"), json={"set": {"msg-cache-size": "96m"}}, headers=admin_headers)
    pv = r.json()["preview"]
    assert pv["response"]["preview_hash"] and pv["request"]["set"] == {"msg-cache-size": "96m"} and r.json()["approval"] is None
    assert agent_calls() == [("POST", "/v1/unbound/config/preview")]


def test_apply_needs_a_preview_the_exact_hash_and_no_refusals(client, admin_headers, session, host):
    adopted(client, admin_headers, session, host)
    assert client.post(url(host, "/apply"), json={"preview_hash": "x"}, headers=admin_headers).status_code == 409
    client.post(url(host, "/preview"), json={"set": {"msg-cache-size": "96m"}}, headers=admin_headers)
    assert client.post(url(host, "/apply"), json={"preview_hash": "0" * 64}, headers=admin_headers).status_code == 409
    client.post(url(host, "/preview"), json={"set": {"cache-max-ttl": "3600"}}, headers=admin_headers)  # needs an ownership expansion
    h = cfg_of(session).config["preview"]["response"]
    assert h["refusals"] and h["expansion"] == ["cache-max-ttl"]
    r = client.post(url(host, "/apply"), json={"preview_hash": h["preview_hash"]}, headers=admin_headers)
    assert r.status_code == 409 and posts() == []


def test_a_preview_made_for_another_revision_is_stale(client, admin_headers, session, host):
    adopted(client, admin_headers, session, host)
    client.post(url(host, "/preview"), json={"set": {"msg-cache-size": "96m"}}, headers=admin_headers)
    h = cfg_of(session).config["preview"]["response"]["preview_hash"]
    W.doc = {**W.doc, "revision": W.doc["revision"] + 5}
    assert client.post(url(host, "/refresh"), headers=admin_headers).status_code == 200
    r = client.post(url(host, "/apply"), json={"preview_hash": h}, headers=admin_headers)
    assert r.status_code == 409 and "revision" in r.json()["detail"] and posts() == []
    assert client.get(url(host), headers=admin_headers).json()["preview_outdated"] is True


# ------------------------------------------------------------------ the transaction
def test_apply_is_accepted_as_a_start_and_the_outcome_is_read_later(client, admin_headers, session, host):
    adopted(client, admin_headers, session, host)
    r = start(client, admin_headers, host)
    assert r.status_code == 202
    v = r.json()
    op = v["open_operation"]
    # HTTP 202 is the start, never the result
    assert op["outcome"] == "" and op["approval"] == "approved" and op["application"] == "pending" and op["verification"] == "pending" and op["sent"] is True
    assert len(posts()) == 1
    body = [b for m, p, b in W.calls if p.endswith("/apply")][0]
    pv = golden("preview")
    assert body["preview_hash"] == pv["preview_hash"] and body["observed_hash"] == pv["observed_hash"] and body["base_revision"] == pv["base_revision"]
    assert body["approved_by"] and len(body["operation_id"]) == 36 and body["set"] == {"msg-cache-size": "96m"} and body["kind"] == "apply"
    assert set(body) == {"operation_id", "set", "unset", "override", "expand", "ack_operator_change", "base_revision", "observed_hash", "preview_hash",
                         "approved_by", "kind"}
    # nothing else can start while it runs
    assert client.post(url(host, "/preview"), json={"set": {"prefetch": "yes"}}, headers=admin_headers).status_code == 409
    # reconciliation is a GET and settles it from the agent's record
    W.finish(op["id"])
    got = client.get(url(host, f"/operations/{op['id']}"), headers=admin_headers)
    assert got.status_code == 200 and got.json()["outcome"] == "committed" and got.json()["verification"] == "passed" and got.json()["new_revision"] == 1
    assert len(posts()) == 1 and all(m == "GET" or p.endswith(("/apply", "/preview")) for m, p in agent_calls())
    final = client.get(url(host), headers=admin_headers).json()
    assert final["open_operation"] is None and final["operations"][0]["outcome"] == "committed"
    audit = [e.action for e in session.exec(select(AuditEntry)).all()]
    assert "unbound.config.preview" in audit and "unbound.config.apply" in audit


def test_an_unanswered_start_is_settled_by_reading_never_by_sending_again(client, admin_headers, session, host):
    adopted(client, admin_headers, session, host)
    W.fail["POST /v1/unbound/config/apply"] = (-1, "")
    r = start(client, admin_headers, host)
    assert r.status_code == 202
    op = r.json()["open_operation"]
    assert op["outcome"] == "" and op["sent"] is True and "GET" in op["notes"][0]
    # the agent had in fact recorded it and finished
    del W.fail["POST /v1/unbound/config/apply"]
    W.finish(op["id"])
    got = client.get(url(host, f"/operations/{op['id']}"), headers=admin_headers).json()
    assert got["outcome"] == "committed" and len(posts()) == 1


def test_a_start_that_never_arrived_is_recognised_without_a_second_mutation(client, admin_headers, session, host):
    adopted(client, admin_headers, session, host)
    W.fail["POST /v1/unbound/config/apply"] = (-1, "")
    op = start(client, admin_headers, host).json()["open_operation"]
    got = client.get(url(host, f"/operations/{op['id']}"), headers=admin_headers).json()   # the agent has no such record
    assert got["outcome"] == "not_started" and "never began" in got["problems"][0] and len(posts()) == 1
    assert client.get(url(host), headers=admin_headers).json()["open_operation"] is None


def test_an_unreachable_agent_leaves_the_outcome_unknown_and_assumes_nothing(client, admin_headers, session, host):
    adopted(client, admin_headers, session, host)
    op = start(client, admin_headers, host).json()["open_operation"]
    W.fail[f"GET /v1/unbound/config/operations/{op['id']}"] = (0, "")
    got = client.get(url(host, f"/operations/{op['id']}"), headers=admin_headers).json()
    assert got["outcome"] == "" and got["unreachable_since"] and "nothing is assumed" in got["notes"][0]
    del W.fail[f"GET /v1/unbound/config/operations/{op['id']}"]
    W.finish(op["id"])
    assert client.get(url(host, f"/operations/{op['id']}"), headers=admin_headers).json()["outcome"] == "committed"


def test_a_rolled_back_change_is_reported_with_the_four_facts_kept_apart(client, admin_headers, session, host):
    adopted(client, admin_headers, session, host)
    W.start_state = "rolled_back"
    v = start(client, admin_headers, host).json()
    op = v["operations"][0]
    assert (op["approval"], op["application"], op["verification"], op["outcome"]) == ("approved", "restored", "failed", "rolled_back")
    assert op["new_revision"] == 0 and "rcode 0 before" in op["problems"][0]


def test_the_agents_refusals_are_recorded_and_surfaced(client, admin_headers, session, host):
    adopted(client, admin_headers, session, host)
    W.fail["POST /v1/unbound/config/apply"] = (409, "the host changed")
    r = start(client, admin_headers, host)
    assert r.status_code == 409
    assert cfg_of(session).config["operations"][-1]["outcome"] == "stale"
    W.fail["POST /v1/unbound/config/apply"] = (422, "not editable")
    r = start(client, admin_headers, host)
    assert r.status_code == 409 and "refused" in r.json()["detail"]
    assert cfg_of(session).config["operations"][-1]["outcome"] == "refused"
    assert client.get(url(host), headers=admin_headers).json()["open_operation"] is None


def test_a_rollback_goes_through_the_same_transaction(client, admin_headers, session, host):
    adopted(client, admin_headers, session, host)
    r = client.post(url(host, "/preview"), json={"kind": "rollback"}, headers=admin_headers)
    assert r.status_code == 200 and [b for m, p, b in W.calls if p.endswith("/preview")][0]["kind"] == "rollback"
    h = r.json()["preview"]["response"]["preview_hash"]
    assert client.post(url(host, "/apply"), json={"preview_hash": h}, headers=admin_headers).status_code == 202
    assert [b for m, p, b in W.calls if p.endswith("/apply")][0]["kind"] == "rollback"
    actions = [e.action for e in session.exec(select(AuditEntry)).all()]
    assert "unbound.config.rollback" in actions
    assert "unbound.config.apply" not in actions


def test_the_reconcile_pass_settles_open_operations_and_refreshes_the_document(client, admin_headers, session, host):
    adopted(client, admin_headers, session, host)
    op = start(client, admin_headers, host).json()["open_operation"]
    W.finish(op["id"])
    W.doc = {**W.doc, "revision": 1}
    asyncio.run(unbound_config.poll_agent(session, host.agent_id))
    v = client.get(url(host), headers=admin_headers).json()
    assert v["open_operation"] is None and v["operations"][0]["outcome"] == "committed" and v["document"]["revision"] == 1
    assert v["status"]["state"] == "in_sync"


def test_an_unreadable_document_is_reported_not_invented(client, admin_headers, session, host):
    adopted(client, admin_headers, session, host)
    before = client.get(url(host), headers=admin_headers).json()["document"]
    W.fail["GET /v1/unbound/config"] = (0, "")
    assert client.post(url(host, "/refresh"), headers=admin_headers).status_code == 409
    v = client.get(url(host), headers=admin_headers).json()
    assert v["status"]["state"] == "unavailable" and v["document"] == before


def test_an_agent_answer_that_does_not_fit_the_contract_is_rejected(client, admin_headers, session, host):
    adopted(client, admin_headers, session, host)
    W.doc = {**W.doc, "options": [{"name": "x" * 500}]}
    assert client.post(url(host, "/refresh"), headers=admin_headers).status_code == 409


def test_unknown_operations_are_not_found(client, admin_headers, session, host):
    adopted(client, admin_headers, session, host)
    assert client.get(url(host, "/operations/not-an-id"), headers=admin_headers).status_code == 404
    assert client.get(url(host, "/operations/00000000-0000-4000-8000-00000000dead"), headers=admin_headers).status_code == 404


def test_the_config_column_exists_after_a_migration(session):
    from sqlalchemy import inspect
    assert "config" in {c["name"] for c in inspect(session.get_bind()).get_columns("unboundconfig")}

@pytest.mark.parametrize("kind", ["apply", "rollback"])
def test_c4_r1_drift_after_preview_blocks_approval_without_an_agent_write(client, admin_headers, session, host, kind):
    adopted(client, admin_headers, session, host)
    req = {"kind": "rollback"} if kind == "rollback" else {"set": {"msg-cache-size": "96m"}}
    r = client.post(url(host, "/preview"), json=req, headers=admin_headers)
    assert r.status_code == 200
    h = r.json()["preview"]["response"]["preview_hash"]
    W.doc = {**W.doc, "writable": False, "in_sync": False, "why": "owned file drift"}
    assert client.post(url(host, "/refresh"), headers=admin_headers).status_code == 200
    v = client.get(url(host), headers=admin_headers).json()
    assert v["preview_outdated"] is True
    assert v["status"]["state"] == "needs_attention"
    assert client.post(url(host, "/apply"), json={"preview_hash": h}, headers=admin_headers).status_code == 409
    assert posts() == []

def test_c4_r1_cancel_exact_rollback_preview_persists_without_agent_request(client, admin_headers, session, host):
    adopted(client, admin_headers, session, host)
    r = client.post(url(host, "/preview"), json={"kind": "rollback"}, headers=admin_headers)
    assert r.status_code == 200
    h = r.json()["preview"]["response"]["preview_hash"]
    W.calls.clear()
    assert client.post(url(host, "/preview/cancel"), json={"preview_hash": "0" * 64}, headers=admin_headers).status_code == 409
    assert client.get(url(host), headers=admin_headers).json()["preview"]["response"]["preview_hash"] == h
    r = client.post(url(host, "/preview/cancel"), json={"preview_hash": h}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["preview"] is None
    assert client.get(url(host), headers=admin_headers).json()["preview"] is None
    assert client.post(url(host, "/apply"), json={"preview_hash": h}, headers=admin_headers).status_code == 409
    assert agent_calls() == []
    assert not cfg_of(session).config.get("operations")
