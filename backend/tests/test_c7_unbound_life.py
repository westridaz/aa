"""R6.3 C7: the operator-controlled lifecycle of a managed Unbound (manager side).

The fake agent is a real HTTP handler behind httpx.MockTransport and the manager's real AgentClient talks to it. The documents it answers with
are the agent's own (agent/internal/unboundlife/testdata/life_*.golden.json, written by the agent's tests), so both sides share one contract.
"""
from __future__ import annotations

import copy
import json
import pathlib

import httpx
import pytest
from sqlmodel import select

from app import unbound, unbound_install, unbound_life
from app.agent_client import AgentClient
from app.models import AuditEntry, LoadBalancer, UnboundConfig
from app.pki import spec_hash
from tests.test_c1_unbound import sample
from tests.test_hosts import make_agent, make_server

DATA = pathlib.Path(__file__).resolve().parents[2] / "agent" / "internal" / "unboundlife" / "testdata"
CAPS = [unbound.CAP_UNBOUND_DISCOVERY, unbound_install.CAP_INSTALL, unbound_life.CAP_LIFE]


def golden(name):
    return json.loads((DATA / f"life_{name}.golden.json").read_text())


class W:
    calls: list = []
    fail: dict = {}
    ops: dict = {}
    held_hash = None
    start_state = "running"  # running | done | rolled_back
    preview_name = "preview_update"

    @staticmethod
    def reset():
        W.calls, W.fail, W.ops, W.held_hash, W.start_state, W.preview_name = [], {}, {}, None, "running", "preview_update"

    @staticmethod
    def finish(op_id, state):
        op = copy.deepcopy(golden("operation_done" if state == "done" else "operation_rolled_back"))
        op["id"] = op_id
        W.ops[op_id] = {**W.ops.get(op_id, {}), **op}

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
        if key == "GET /v1/unbound/lifecycle":
            return httpx.Response(200, json=golden("facts"))
        if key == "POST /v1/unbound/lifecycle/check-updates":
            return httpx.Response(200, json={**golden("facts"), "note": "the package index was refreshed" if body.get("refresh") else "the package index was not refreshed",
                                              "refreshed": bool(body.get("refresh"))})
        if key == "POST /v1/unbound/lifecycle/preview":
            name = W.preview_name if body["kind"] == "update" else "preview_uninstall"
            pv = copy.deepcopy(golden(name))
            pv["kind"] = body["kind"]
            return httpx.Response(200, json=pv)
        if key == "POST /v1/unbound/lifecycle/apply":
            op = copy.deepcopy(golden("operation_done"))
            op.update(id=body["operation_id"], kind=body["kind"], phase="approved", outcome="", detail="", rollback=None)
            W.ops[body["operation_id"]] = op
            if W.start_state != "running":
                W.finish(body["operation_id"], W.start_state)
            return httpx.Response(202, json=W.ops[body["operation_id"]])
        if req.method == "GET" and req.url.path.startswith("/v1/unbound/lifecycle/operations/"):
            op = W.ops.get(req.url.path.rsplit("/", 1)[1])
            return httpx.Response(200, json=op) if op else httpx.Response(404, json={"error": "not found"})
        if key == "PUT /v1/unbound":
            W.held_hash = spec_hash(body)
            return httpx.Response(202, json={"accepted": True, "hash": W.held_hash})
        if key == "GET /v1/unbound":
            return httpx.Response(200, json={"desired_hash": W.held_hash})
        return httpx.Response(404, json={"error": "no such route"})


class WireClient(AgentClient):
    def __init__(self, base_url, *, pki=None, timeout=None):
        self.base_url, self.timeout = base_url, timeout or 15.0
        self._client = httpx.AsyncClient(transport=httpx.MockTransport(W.route), base_url="http://agent")


class AG:
    """AdGuard Home as the manager reads it: whatever dns_info answers is set per test."""
    info: object = {"upstream_dns": ["9.9.9.9"], "bootstrap_dns": ["9.9.9.10"]}
    error: Exception | None = None
    reads = 0

    def __init__(self, server):
        pass

    async def dns_info(self):
        AG.reads += 1
        if AG.error:
            raise AG.error
        return AG.info

    @staticmethod
    def reset():
        AG.info, AG.error, AG.reads = {"upstream_dns": ["9.9.9.9"], "bootstrap_dns": ["9.9.9.10"]}, None, 0


@pytest.fixture(autouse=True)
def wire(monkeypatch):
    from app import unbound_upstream
    AG.reset()
    monkeypatch.setattr(unbound_upstream, "_client", lambda server: AG(server))
    for mod in (unbound, unbound_life, unbound_install):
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
    return f"/api/servers/{server.id}/unbound/lifecycle{tail}"


def cfg_of(session):
    session.expire_all()
    return session.exec(select(UnboundConfig)).one()


def managed(client, admin_headers, session, host):
    assert client.post(f"/api/servers/{host.id}/unbound/discover", headers=admin_headers).status_code == 200
    unbound.reset_throttle()
    cfg = cfg_of(session)
    cfg.state, cfg.managed = "managed", True
    cfg.install = {"intent": {"enabled": True, "settings": {}}, "phase": "ready"}
    session.add(cfg)
    session.commit()
    W.calls.clear()


def lc():
    return [(m, p, b) for m, p, b in W.calls if p.startswith("/v1/unbound/lifecycle")]


def applies():
    return [c for c in lc() if c[0] == "POST" and c[1].endswith("/apply")]


def preview(client, admin_headers, host, kind):
    r = client.post(url(host, "/preview"), json={"kind": kind}, headers=admin_headers)
    assert r.status_code == 200, r.text
    return r.json()["preview"]["response"]


def apply_(client, admin_headers, host, h, confirm=None):
    body = {"preview_hash": h}
    if confirm is not None:
        body["confirm"] = confirm
    return client.post(url(host, "/apply"), json=body, headers=admin_headers)


def audit_actions(session):
    return [e.action for e in session.exec(select(AuditEntry)).all()]


# ------------------------------------------------------------------ who is offered what
def test_an_unmanaged_host_an_old_agent_and_a_load_balancer_are_never_called(client, admin_headers, session, host, zone):
    assert client.post(f"/api/servers/{host.id}/unbound/discover", headers=admin_headers).status_code == 200
    W.calls.clear()
    v = client.get(url(host), headers=admin_headers).json()
    assert v["available"] is False and v["refusal"] == "not_managed"
    for tail, body in (("/preview", {"kind": "update"}), ("/check-updates", {}), ("/withdraw", None), ("/refresh", None)):
        assert client.post(url(host, tail), json=body, headers=admin_headers).status_code == 409
    assert lc() == []
    cfg = cfg_of(session)
    cfg.managed = True
    session.add(cfg)
    from app.models import Agent
    ag = session.get(Agent, host.agent_id)
    ag.info = {"agent_version": "x", "capabilities": [unbound.CAP_UNBOUND_DISCOVERY]}
    session.add(ag)
    session.commit()
    assert client.get(url(host), headers=admin_headers).json()["refusal"] == "agent_lacks_capability"
    assert client.post(url(host, "/preview"), json={"kind": "update"}, headers=admin_headers).status_code == 409
    ag.info = {"agent_version": "x", "capabilities": CAPS}
    session.add(ag)
    session.add(LoadBalancer(name="lb", zone_id=host.zone_id, agent_id=host.agent_id))
    session.commit()
    assert client.get(url(host), headers=admin_headers).json()["refusal"] == "load_balancer"
    assert lc() == []


def test_only_an_administrator_may_act(client, admin_headers, viewer_headers, session, host):
    managed(client, admin_headers, session, host)
    assert client.get(url(host)).status_code in (401, 403)
    assert client.get(url(host), headers=viewer_headers).status_code == 200
    for tail, body in (("/preview", {"kind": "update"}), ("/check-updates", {}), ("/apply", {"preview_hash": "x"}), ("/withdraw", None)):
        assert client.post(url(host, tail), json=body, headers=viewer_headers).status_code == 403
    assert lc() == []


# ------------------------------------------------------------------ the update check
def test_the_package_index_is_refreshed_only_when_asked(client, admin_headers, session, host):
    managed(client, admin_headers, session, host)
    r = client.post(url(host, "/check-updates"), json={}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["check"]["refreshed"] is False and "not refreshed" in r.json()["check"]["note"]
    assert lc()[-1][2] == {"refresh": False}
    r = client.post(url(host, "/check-updates"), json={"refresh_index": True}, headers=admin_headers)
    assert r.json()["check"]["refreshed"] is True and lc()[-1][2] == {"refresh": True}
    facts = r.json()["facts"]
    assert {p["name"] for p in facts["packages"]} == {"unbound", "unbound-anchor", "dns-root-data"}
    assert facts["policy"]["unattended_upgrades_installed"] is True  # reported, never changed
    assert {"unbound.lifecycle.check_updates"} <= set(audit_actions(session))


# ------------------------------------------------------------------ update
def test_an_update_is_previewed_approved_by_hash_and_sends_no_package_names(client, admin_headers, session, host):
    managed(client, admin_headers, session, host)
    pv = preview(client, admin_headers, host, "update")
    assert pv["allowed"] is True and all(p["rollback"]["available"] for p in pv["packages"])
    r = apply_(client, admin_headers, host, pv["hash"])
    assert r.status_code == 202, r.text
    (_, _, body), = applies()
    assert set(body) == {"operation_id", "kind", "preview_hash", "confirm", "approved_by"}
    assert body["kind"] == "update" and body["preview_hash"] == pv["hash"]
    op = r.json()["open_operation"]
    assert op["outcome"] == "" and op["sent"] is True
    W.finish(op["id"], "done")
    got = client.get(url(host, f"/operations/{op['id']}"), headers=admin_headers).json()
    assert got["outcome"] == "done"
    assert cfg_of(session).managed is True  # an update does not end the installation
    assert {"unbound.lifecycle.preview", "unbound.lifecycle.update"} <= set(audit_actions(session))


def test_a_stale_or_unknown_hash_sends_nothing(client, admin_headers, session, host):
    managed(client, admin_headers, session, host)
    assert apply_(client, admin_headers, host, "abc").status_code == 409  # no preview at all
    preview(client, admin_headers, host, "update")
    assert apply_(client, admin_headers, host, "0" * 64).status_code == 409
    assert applies() == []
    W.fail["POST /v1/unbound/lifecycle/apply"] = (409, "stale: the plan changed since the preview")
    h = cfg_of(session).life["preview"]["response"]["hash"]
    assert apply_(client, admin_headers, host, h).status_code == 409
    op = cfg_of(session).life["operations"][-1]
    assert op["outcome"] == "stale" and "Nothing was changed" in op["detail"]


def test_a_refused_preview_cannot_be_approved(client, admin_headers, session, host):
    managed(client, admin_headers, session, host)
    pv = preview(client, admin_headers, host, "update")
    st = cfg_of(session).life
    st["preview"]["response"]["allowed"] = False
    st["preview"]["response"]["refusals"] = ["unbound is on hold on this host"]
    cfg = cfg_of(session)
    cfg.life = st
    session.add(cfg)
    session.commit()
    r = apply_(client, admin_headers, host, pv["hash"])
    assert r.status_code == 409 and applies() == []


def test_no_package_rollback_is_shown_exactly_as_the_agent_found_it(client, admin_headers, session, host):
    managed(client, admin_headers, session, host)
    W.preview_name = "preview_update_no_rollback"
    pv = preview(client, admin_headers, host, "update")
    assert all(p["rollback"]["available"] is False for p in pv["packages"])
    assert "not available" in pv["package_rollback"] and pv["warnings"]
    v = client.get(url(host), headers=admin_headers).json()
    assert v["preview"]["response"]["packages"][0]["rollback"]["detail"].endswith("a package rollback is not available")
    r = apply_(client, admin_headers, host, pv["hash"])
    assert r.json()["open_operation"]["package_rollback"] == pv["package_rollback"]


def test_a_rolled_back_update_is_recorded_with_what_the_agent_did(client, admin_headers, session, host):
    managed(client, admin_headers, session, host)
    W.start_state = "rolled_back"
    pv = preview(client, admin_headers, host, "update")
    r = apply_(client, admin_headers, host, pv["hash"])
    assert r.status_code == 202
    op = r.json()["operations"][0]
    assert op["outcome"] == "rolled_back" and op["rollback"]["packages_restored"] is True and op["rollback"]["verified_after"] is True
    assert cfg_of(session).managed is True


def test_one_action_at_a_time(client, admin_headers, session, host):
    managed(client, admin_headers, session, host)
    pv = preview(client, admin_headers, host, "update")
    assert apply_(client, admin_headers, host, pv["hash"]).status_code == 202
    pv = preview(client, admin_headers, host, "update")
    assert apply_(client, admin_headers, host, pv["hash"]).status_code == 409
    assert len(applies()) == 1


class Clock:
    """The manager's clock, moved by the test (the quiet window of C5 is 5 minutes)."""
    t = None

    @staticmethod
    def install(monkeypatch):
        import datetime as dt
        Clock.t = dt.datetime(2026, 12, 20, 12, 0, tzinfo=dt.timezone.utc)
        monkeypatch.setattr(unbound_life, "utcnow", lambda: Clock.t)
        monkeypatch.setattr(unbound_life, "_now", lambda: Clock.t)

    @staticmethod
    def advance(seconds):
        import datetime as dt
        Clock.t = Clock.t + dt.timedelta(seconds=seconds)


def lost_start(client, admin_headers, host):
    pv = preview(client, admin_headers, host, "update")
    W.fail["POST /v1/unbound/lifecycle/apply"] = (-1, "")
    r = apply_(client, admin_headers, host, pv["hash"])
    assert r.status_code == 202 and r.json()["open_operation"]["sent"] is True
    W.fail.clear()
    return r.json()["open_operation"]["id"]


def test_an_unanswered_start_is_never_sent_again_and_a_premature_404_is_not_proof(client, admin_headers, session, host, monkeypatch):
    Clock.install(monkeypatch)
    managed(client, admin_headers, session, host)
    op_id = lost_start(client, admin_headers, host)
    got = client.get(url(host, f"/operations/{op_id}"), headers=admin_headers).json()
    assert not got["outcome"] and "does not prove" in " ".join(got["notes"])
    Clock.advance(30)
    assert not client.get(url(host, f"/operations/{op_id}"), headers=admin_headers).json()["outcome"]
    assert len(applies()) == 1


def test_a_missing_record_closes_only_after_the_quiet_conditions_and_never_as_certain(client, admin_headers, session, host, monkeypatch):
    Clock.install(monkeypatch)
    managed(client, admin_headers, session, host)
    op_id = lost_start(client, admin_headers, host)
    for _ in range(3):
        Clock.advance(120)
        got = client.get(url(host, f"/operations/{op_id}"), headers=admin_headers).json()
    assert got["outcome"] == "not_started" and got["late_start_possible"] is True and "not proof" in got["detail"]
    assert len(applies()) == 1


def test_the_late_record_wins_over_the_missing_reads(client, admin_headers, session, host, monkeypatch):
    Clock.install(monkeypatch)
    managed(client, admin_headers, session, host)
    op_id = lost_start(client, admin_headers, host)
    Clock.advance(100)
    assert not client.get(url(host, f"/operations/{op_id}"), headers=admin_headers).json()["outcome"]
    W.ops[op_id] = copy.deepcopy(golden("operation_done"))
    W.ops[op_id]["id"] = op_id
    Clock.advance(300)
    got = client.get(url(host, f"/operations/{op_id}"), headers=admin_headers).json()
    assert got["outcome"] == "done" and not got.get("missing")


def test_a_second_approval_of_the_same_preview_is_refused_and_sends_nothing(client, admin_headers, session, host):
    managed(client, admin_headers, session, host)
    pv = preview(client, admin_headers, host, "update")
    assert apply_(client, admin_headers, host, pv["hash"]).status_code == 202
    r = apply_(client, admin_headers, host, pv["hash"])
    assert r.status_code in (409, 429) and len(applies()) == 1


def test_a_save_made_against_an_old_revision_loses_and_changes_nothing(session, host, client, admin_headers):
    managed(client, admin_headers, session, host)
    first = unbound_life.Doc(session, host.id)
    second = unbound_life.Doc(session, host.id)
    first.state["marker"] = "first"
    first.save()
    second.state["marker"] = "second"
    with pytest.raises(unbound_life.Stale):
        second.save()
    assert cfg_of(session).life["marker"] == "first"


def test_two_concurrent_approvals_start_one_operation(client, admin_headers, session, host):
    import asyncio
    managed(client, admin_headers, session, host)
    pv = preview(client, admin_headers, host, "update")
    server = session.get(type(host), host.id)

    async def both():
        return await asyncio.gather(unbound_life.apply(session, server, pv["hash"], None, "a"), unbound_life.apply(session, server, pv["hash"], None, "b"),
                                    return_exceptions=True)
    res = asyncio.run(both())
    assert sum(1 for r in res if isinstance(r, dict)) == 1 and sum(1 for r in res if isinstance(r, unbound_life.Invalid)) == 1
    assert len(applies()) == 1


# ------------------------------------------------------------------ ending an installation
@pytest.mark.parametrize("kind", ["release", "remove_config", "uninstall"])
def test_ending_actions_need_the_desired_state_off_first(client, admin_headers, session, host, kind):
    managed(client, admin_headers, session, host)
    pv = preview(client, admin_headers, host, kind)
    assert pv["allowed"] is False and any("desired state" in x for x in pv["manager_refusals"])
    r = apply_(client, admin_headers, host, pv["hash"], "uninstall unbound")
    assert r.status_code == 409 and applies() == []


def test_withdraw_sends_only_a_disabled_specification_and_removes_nothing(client, admin_headers, session, host):
    managed(client, admin_headers, session, host)
    r = client.post(url(host, "/withdraw"), headers=admin_headers)
    assert r.status_code == 200 and r.json()["withdrawn"] is True
    puts = [c for c in W.calls if c[0] == "PUT"]
    assert puts == [("PUT", "/v1/unbound", {"enabled": False, "requires": [unbound_install.CAP_INSTALL]})]
    assert applies() == []
    cfg = cfg_of(session)
    assert cfg.managed is True and (cfg.life["withdrawal"]["requested"]["by"] and cfg.life["withdrawal"]["confirmed"])
    assert "unbound.lifecycle.withdraw" in audit_actions(session)


def test_withdrawn_hosts_are_not_sent_the_managed_specification_again(client, admin_headers, session, host):
    import asyncio
    managed(client, admin_headers, session, host)
    assert client.post(url(host, "/withdraw"), headers=admin_headers).status_code == 200
    W.calls.clear()
    assert asyncio.run(unbound_install.drive_server(session, session.get(type(host), host.id))) == "withdrawn"
    assert [c for c in W.calls if c[0] == "PUT"] == []
    assert client.post(url(host, "/resume"), headers=admin_headers).status_code == 200
    assert "withdrawal" not in (cfg_of(session).life or {})


def test_dot_and_an_adguard_upstream_block_the_ending_of_an_installation(client, admin_headers, session, host):
    managed(client, admin_headers, session, host)
    cfg = cfg_of(session)
    cfg.dot = {"enabled": True}
    session.add(cfg)
    session.commit()
    assert client.post(url(host, "/withdraw"), headers=admin_headers).status_code == 409
    cfg = cfg_of(session)
    cfg.dot = None
    cfg.upstream = {"mode": "add"}
    session.add(cfg)
    session.commit()
    r = client.post(url(host, "/withdraw"), headers=admin_headers)
    assert r.status_code == 409 and "upstream" in r.json()["detail"]
    assert [c for c in W.calls if c[0] == "PUT"] == []


def test_uninstall_needs_the_typed_confirmation_and_ends_the_ownership(client, admin_headers, session, host):
    managed(client, admin_headers, session, host)
    assert client.post(url(host, "/withdraw"), headers=admin_headers).status_code == 200
    pv = preview(client, admin_headers, host, "uninstall")
    assert pv["allowed"] is True and pv["confirm_phrase"] == "uninstall unbound" and pv["remove"] == ["dns-root-data", "unbound", "unbound-anchor"]
    assert apply_(client, admin_headers, host, pv["hash"]).status_code == 409
    assert apply_(client, admin_headers, host, pv["hash"], "yes").status_code == 409
    assert applies() == []
    W.start_state = "done"
    r = apply_(client, admin_headers, host, pv["hash"], "uninstall unbound")
    assert r.status_code == 202 and r.json()["operations"][0]["outcome"] == "done"
    cfg = cfg_of(session)
    assert cfg.managed is False and cfg.install is None and cfg.desired is None
    assert cfg.life["ended"]["kind"] == "uninstall" and cfg.life["operations"]
    assert "unbound.lifecycle.uninstall" in audit_actions(session)


def test_release_ends_the_ownership_only_when_the_agent_says_done(client, admin_headers, session, host):
    managed(client, admin_headers, session, host)
    assert client.post(url(host, "/withdraw"), headers=admin_headers).status_code == 200
    pv = preview(client, admin_headers, host, "release")
    r = apply_(client, admin_headers, host, pv["hash"])
    assert r.status_code == 202
    assert cfg_of(session).managed is True  # started, not done
    W.finish(r.json()["open_operation"]["id"], "rolled_back")
    client.get(url(host, f"/operations/{r.json()['open_operation']['id']}"), headers=admin_headers)
    assert cfg_of(session).managed is True  # an action that did not complete does not end ownership


def test_the_refusals_are_audited(client, admin_headers, session, host):
    managed(client, admin_headers, session, host)
    preview(client, admin_headers, host, "uninstall")
    h = cfg_of(session).life["preview"]["response"]["hash"]
    apply_(client, admin_headers, host, h, "uninstall unbound")
    assert "unbound.lifecycle.refused" in audit_actions(session)


def test_a_preview_made_while_withdrawn_is_not_honoured_after_resume(client, admin_headers, session, host):
    managed(client, admin_headers, session, host)
    assert client.post(url(host, "/withdraw"), headers=admin_headers).status_code == 200
    pv = preview(client, admin_headers, host, "uninstall")
    assert pv["allowed"] is True
    assert client.post(url(host, "/resume"), headers=admin_headers).status_code == 200
    r = apply_(client, admin_headers, host, pv["hash"], "uninstall unbound")
    assert r.status_code == 409 and "desired state" in r.json()["detail"] and applies() == []


def test_the_manager_ships_no_package_manager_reference_and_executes_no_program():
    """The release-security workflow (step 6 of the container image job) fails the image if any file under app/ mentions dpkg or apt-get or
    executes a program. The lifecycle runs on the agent; the manager only asks. The same patterns, checked here so a docstring cannot break the gate."""
    import re
    root = pathlib.Path(__file__).resolve().parents[1] / "app"
    pkg, ex = re.compile(r"dpkg|apt-get|dpkg-source"), re.compile(r"\b(subprocess|os\.system|os\.popen|create_subprocess)")
    bad = [str(p.relative_to(root)) for p in root.rglob("*.py") if "static" not in p.parts and "agent-bin" not in p.parts
           and (pkg.search(p.read_text(errors="replace")) or ex.search(p.read_text(errors="replace")))]
    assert bad == []


# ------------------------------------------------------------------ AdGuard Home evidence (finding 3)
def withdrawn_host(client, admin_headers, session, host):
    managed(client, admin_headers, session, host)
    assert client.post(url(host, "/withdraw"), headers=admin_headers).status_code == 200


@pytest.mark.parametrize("info,words", [
    ({"upstream_dns": ["127.0.0.1:5335"], "bootstrap_dns": []}, "this Unbound"),
    ({"upstream_dns": ["[/lan/]127.0.0.1:5335"], "bootstrap_dns": []}, "this Unbound"),
    ({"upstream_dns": ["tls://127.0.0.1:8535"], "bootstrap_dns": []}, "this Unbound"),
    ({"upstream_dns": ["[::1]:5335"], "bootstrap_dns": []}, "this Unbound"),
    ({"upstream_dns": ["9.9.9.9"], "bootstrap_dns": ["localhost:5335"]}, "this Unbound"),
    ({"upstream_dns": ["9.9.9.9"], "fallback_dns": ["127.0.0.1:5335"]}, "this Unbound"),
    ({"upstream_dns": ["9.9.9.9"], "local_ptr_upstreams": ["127.0.0.1:5335"]}, "this Unbound"),
    ({"upstream_dns": ["sdns://AQMAAAAAAAAAFDE0OS4xMTIuMTEyLjExMjo4NDQz"]}, "DNS stamp"),
    ({"upstream_dns": ["9.9.9.9"], "upstream_dns_file": "/etc/ups.txt"}, "file"),
    ({"bootstrap_dns": []}, "did not report"),
    ("not a document", "could not be read"),
])
def test_the_ending_of_an_installation_refuses_on_what_adguard_home_actually_uses(client, admin_headers, session, host, info, words):
    withdrawn_host(client, admin_headers, session, host)
    AG.info = info
    r = client.post(url(host, "/preview"), json={"kind": "release"}, headers=admin_headers)
    assert r.status_code == 200
    pv = r.json()["preview"]["response"]
    assert pv["allowed"] is False and words in " ".join(pv["manager_refusals"])
    assert applies() == []


def test_unavailable_adguard_evidence_is_a_refusal_not_a_pass(client, admin_headers, session, host):
    withdrawn_host(client, admin_headers, session, host)
    AG.error = RuntimeError("down")
    pv = client.post(url(host, "/preview"), json={"kind": "uninstall"}, headers=admin_headers).json()["preview"]["response"]
    assert pv["allowed"] is False and "could not be read" in " ".join(pv["manager_refusals"])


def test_adguard_is_read_again_at_the_moment_of_approval(client, admin_headers, session, host):
    withdrawn_host(client, admin_headers, session, host)
    pv = preview(client, admin_headers, host, "release")
    assert pv["allowed"] is True
    AG.info = {"upstream_dns": ["127.0.0.1:5335"]}  # changed after the preview
    r = apply_(client, admin_headers, host, pv["hash"])
    assert r.status_code == 409 and "this Unbound" in r.json()["detail"] and applies() == []


def test_the_dot_name_and_recorded_entries_count_as_use(client, admin_headers, session, host):
    withdrawn_host(client, admin_headers, session, host)
    cfg = cfg_of(session)
    cfg.dot = {"enabled": False, "tls_name": "dns.example.net"}
    cfg.upstream = {"mode": "off", "entries": ["10.1.1.1:5335"]}
    session.add(cfg)
    session.commit()
    for info in ({"upstream_dns": ["tls://dns.example.net"]}, {"upstream_dns": ["10.1.1.1:5335"]}):
        AG.info = info
        pv = client.post(url(host, "/preview"), json={"kind": "release"}, headers=admin_headers).json()["preview"]["response"]
        assert pv["allowed"] is False


def test_unrelated_upstreams_do_not_block(client, admin_headers, session, host):
    withdrawn_host(client, admin_headers, session, host)
    AG.info = {"upstream_dns": ["https://dns.quad9.net/dns-query", "[/corp/]10.0.0.53"], "bootstrap_dns": ["9.9.9.10"], "fallback_dns": ["1.1.1.1"]}
    assert preview(client, admin_headers, host, "release")["allowed"] is True


# ------------------------------------------------------------------ withdrawal: requested is not confirmed (finding 6)
def test_a_withdrawal_the_agent_did_not_confirm_is_requested_but_never_allows_an_ending(client, admin_headers, session, host):
    managed(client, admin_headers, session, host)
    W.fail["PUT /v1/unbound"] = (0, "")
    r = client.post(url(host, "/withdraw"), headers=admin_headers)
    assert r.status_code == 409 and "not confirmed" in r.json()["detail"]
    view = client.get(url(host), headers=admin_headers).json()
    assert view["withdrawal_requested"] is True and view["withdrawn"] is False
    pv = client.post(url(host, "/preview"), json={"kind": "release"}, headers=admin_headers).json()["preview"]["response"]
    assert pv["allowed"] is False and "confirms it" in " ".join(pv["manager_refusals"])
    # the manager does not send the managed specification again while the withdrawal is requested
    assert asyncio_drive(session, host) == "withdrawn"


def asyncio_drive(session, host):
    import asyncio
    return asyncio.run(unbound_install.drive_server(session, session.get(type(host), host.id)))


def test_the_agents_state_is_read_again_at_apply_not_the_stored_flag(client, admin_headers, session, host):
    withdrawn_host(client, admin_headers, session, host)
    pv = preview(client, admin_headers, host, "release")
    assert pv["allowed"] is True
    W.held_hash = "something-else"  # the agent no longer holds the 'off' state
    r = apply_(client, admin_headers, host, pv["hash"])
    assert r.status_code == 409 and "confirm" in r.json()["detail"] and applies() == []


def test_resume_clears_the_request_and_the_confirmation(client, admin_headers, session, host):
    withdrawn_host(client, admin_headers, session, host)
    assert client.post(url(host, "/resume"), headers=admin_headers).status_code == 200
    v = client.get(url(host), headers=admin_headers).json()
    assert v["withdrawal_requested"] is False and v["withdrawn"] is False
