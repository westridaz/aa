"""R6.2.7: the DoH readiness probe's identity, the managed AdGuard Home client, and the query-log filter.

A fake AdGuard Home client stands in for the server here; the real binaries are exercised by the Go real-AdGuard tests.
"""
import asyncio
from datetime import datetime, timedelta, timezone

from app import health_identity as hi
from app.adguard_client import AdGuardError

ON = {"enabled": True, "exclude_querylog": True, "exclude_statistics": True}


class Fake:
    def __init__(self, clients=None, access=None, log=None, log_enabled=True, fail=None):
        self.clients = [dict(c) for c in (clients or [])]
        self.access = access or {"allowed_clients": [], "disallowed_clients": [], "blocked_hosts": []}
        self.log = log or []
        self.log_enabled = log_enabled
        self.writes = []
        self.fail = fail

    async def clients_list(self):
        if self.fail:
            raise AdGuardError(self.fail)
        return [dict(c) for c in self.clients]

    async def client_add(self, c):
        self.writes.append(("add", c["name"]))
        self.clients.append(dict(c))

    async def client_update(self, name, c):
        self.writes.append(("update", name))
        self.clients = [dict(c) if x["name"] == name else x for x in self.clients]

    async def client_delete(self, name):
        self.writes.append(("delete", name))
        self.clients = [x for x in self.clients if x["name"] != name]

    async def access_list(self):
        return self.access

    async def query_log(self, params):
        return {"data": self.log}

    async def querylog_settings(self):
        return {"enabled": self.log_enabled}


def run(fake, settings=ON, wanted=True, previous=None, identity=None, dry=False):
    return asyncio.run(hi.reconcile(fake, settings, wanted, previous or {}, identity, dry_run=dry))


OPERATOR = {"name": "Kitchen tablet", "ids": ["192.168.1.7"], "ignore_querylog": True, "ignore_statistics": False,
            "use_global_settings": False, "blocked_services": ["tiktok"], "tags": ["device_tablet"], "upstreams": []}


def test_the_managed_client_is_created_once_and_a_second_pass_writes_nothing():
    f = Fake([OPERATOR])
    st = run(f)
    assert st["state"] == "provisioned" and st["exclude_querylog"] and st["exclude_statistics"]
    assert st["statistics"] == "configured"
    assert f.writes == [("add", hi.PROBE_CLIENT_NAME)]
    ours = next(c for c in f.clients if c["name"] == hi.PROBE_CLIENT_NAME)
    assert ours["ids"] == [hi.PROBE_CLIENT_ID] and ours["ignore_querylog"] and ours["ignore_statistics"]
    f.writes.clear()
    st2 = run(f, previous=st)
    assert st2["state"] == "provisioned" and f.writes == []          # idempotent
    assert next(c for c in f.clients if c["name"] == "Kitchen tablet") == OPERATOR   # operator client untouched


def test_a_changed_exclusion_is_applied_and_turning_it_off_restores_logging():
    f = Fake()
    run(f)
    st = run(f, settings={**ON, "exclude_querylog": False})
    assert st["state"] == "provisioned" and st["exclude_querylog"] is False and st["querylog"] == "logged"
    ours = f.clients[0]
    assert ours["ignore_querylog"] is False and ours["ignore_statistics"] is True
    # drift made by hand on the server is put back
    ours["ignore_statistics"] = False
    st = run(f)
    assert f.clients[0]["ignore_statistics"] is True and f.clients[0]["ignore_querylog"] is True and st["state"] == "provisioned"


def test_disabling_or_a_backend_without_doh_removes_only_the_managed_client():
    f = Fake([OPERATOR])
    run(f)
    assert len(f.clients) == 2
    assert run(f, settings={**ON, "enabled": False})["state"] == "off"
    assert [c["name"] for c in f.clients] == ["Kitchen tablet"]
    f2 = Fake([OPERATOR])
    run(f2)
    assert run(f2, wanted=False)["state"] == "off" and [c["name"] for c in f2.clients] == ["Kitchen tablet"]
    # nothing to remove: no write at all
    f2.writes.clear()
    run(f2, wanted=False)
    assert f2.writes == []


def test_an_operator_client_using_the_id_or_the_name_is_a_conflict_and_never_touched():
    by_id = {"name": "My probe", "ids": [hi.PROBE_CLIENT_ID], "ignore_querylog": False}
    f = Fake([by_id])
    st = run(f)
    assert st["state"] == "conflict" and "My probe" in st["reason"] and f.writes == [] and f.clients == [by_id]
    by_name = {"name": hi.PROBE_CLIENT_NAME, "ids": ["10.1.1.1"]}
    f = Fake([by_name])
    st = run(f)
    assert st["state"] == "conflict" and f.writes == []
    # disabling must not delete a client that merely has our name
    run(f, settings={**ON, "enabled": False})
    assert f.writes == [] and f.clients == [by_name]


def test_access_lists_are_read_and_reported_never_changed():
    for access, want in (({"allowed_clients": ["10.0.0.0/8"], "disallowed_clients": []}, "blocked_by_allowlist"),
                         ({"allowed_clients": [], "disallowed_clients": [hi.PROBE_CLIENT_ID]}, "blocked_by_denylist")):
        f = Fake(access=access)
        st = run(f)
        assert st["state"] == "blocked" and st["access"] == want and st["reason"]
        assert f.access == access                                   # never altered
        assert hi.probe_client_id_for is not None
    for ok in ({"allowed_clients": [hi.PROBE_CLIENT_ID]}, {"allowed_clients": ["127.0.0.0/8"]}, {"allowed_clients": ["127.0.0.1"]},
               {"allowed_clients": []}, {"disallowed_clients": ["10.9.9.9"]}):
        assert run(Fake(access=ok))["state"] == "provisioned", ok


def test_the_query_log_exclusion_is_verified_from_the_servers_own_log():
    now = datetime.now(timezone.utc)
    prev = {"state": "provisioned", "verified_at": (now - timedelta(minutes=10)).isoformat()}
    old = {"client_id": hi.PROBE_CLIENT_ID, "time": (now - timedelta(minutes=9)).isoformat()}   # before the exclusion
    fresh = {"client_id": hi.PROBE_CLIENT_ID, "time": (now - timedelta(seconds=5)).isoformat()}
    other = {"client_id": "someone-else", "time": now.isoformat()}
    assert run(Fake(log=[old, other]), previous=prev, identity="identified")["querylog"] == "excluded"
    leak = run(Fake(log=[fresh, other]), previous=prev, identity="identified")
    assert leak["querylog"] == "leaking" and leak["state"] == "provisioned" and "1 probe entries" in leak["querylog_reason"]
    # no runtime evidence that probes carry the id: not claimed
    assert run(Fake(log=[]), previous=prev, identity=None)["querylog"] == "unknown"
    assert run(Fake(log=[]), previous=prev, identity="refused")["querylog"] == "unknown"
    assert run(Fake(log_enabled=False), previous=prev, identity="identified")["querylog"] == "log_disabled"


def test_dry_run_writes_nothing_and_an_unreachable_server_is_an_error_not_a_crash():
    f = Fake([OPERATOR])
    run(f, dry=True)
    assert f.writes == []
    st = run(Fake(fail="boom"))
    assert st["state"] == "error" and "boom" in st["reason"]


def test_only_a_verified_client_lets_the_agent_use_the_identity(session):
    assert hi.probe_client_id_for(session, 7) is None
    hi.put_status(session, 7, {"state": "provisioned"})
    session.commit()
    assert hi.probe_client_id_for(session, 7) == hi.PROBE_CLIENT_ID
    hi.put_status(session, 7, {"state": "blocked"})
    session.commit()
    assert hi.probe_client_id_for(session, 7) is None
    hi.put_status(session, 7, {"state": "provisioned"})
    session.commit()
    hi.set_settings(session, {"enabled": False})
    assert hi.probe_client_id_for(session, 7) is None


def test_settings_default_to_on_validate_and_persist(session):
    assert hi.get_settings(session) == ON
    assert hi.set_settings(session, {"exclude_statistics": False}) == {**ON, "exclude_statistics": False}
    assert hi.get_settings(session)["exclude_statistics"] is False
    try:
        hi.set_settings(session, {"enabled": "yes"})
        raise AssertionError("accepted")
    except ValueError:
        pass


def test_the_query_log_filter_matches_the_identified_probe_exactly_and_keeps_the_legacy_signature():
    from app.routers.querylog import is_internal_health_check as f
    assert f("127.0.0.1", ".", "NS", hi.PROBE_CLIENT_ID) and f("10.0.0.9", "", "NS", hi.PROBE_CLIENT_ID)
    assert not f("10.0.0.9", ".", "NS", "other-id")                 # a root NS from some other client id
    assert not f("10.0.0.9", "example.com", "NS", hi.PROBE_CLIENT_ID)   # the id alone is not enough
    assert not f("10.0.0.9", ".", "A", hi.PROBE_CLIENT_ID)
    assert f("127.0.0.1", ".", "NS")                                # unmigrated probes still hidden


def test_the_api_reads_and_changes_the_settings(client, admin_headers):
    r = client.get("/api/health-identity", headers=admin_headers)
    assert r.status_code == 200 and r.json()["settings"] == ON and r.json()["client_id"] == hi.PROBE_CLIENT_ID
    assert r.json()["interval_seconds"] == 5
    assert client.put("/api/health-identity", json={}, headers=admin_headers).status_code == 422
    r = client.put("/api/health-identity", json={"exclude_statistics": False}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["settings"]["exclude_statistics"] is False
    assert client.get("/api/health-identity").status_code in (401, 403)


class _Agent:
    def __init__(self):
        self.put = []

    async def put_role(self, name, spec):
        self.put.append((name, dict(spec)))

    async def get_role(self, name):
        return {"state": "ready"}


def _provision(caps):
    from types import SimpleNamespace

    from app import hosts
    spec = {"enabled": True, "tls_name": "dns.example.test", "addresses": ["192.0.2.1"], "probe_client_id": hi.PROBE_CLIENT_ID}
    plan = SimpleNamespace(activation=None, encrypted_roles={"doh-gateway": spec})
    outcome = SimpleNamespace(info={"desired_hashes": {"doh_gateway": ""}, "capabilities": caps}, encrypted_status={})
    agent = _Agent()
    asyncio.run(hosts._provision_encrypted(agent, plan, outcome, {}))
    return agent.put


def test_an_agent_without_the_capability_never_receives_the_probe_field_and_one_with_it_does():
    (name, spec), = _provision([])
    assert name == "doh-gateway" and "probe_client_id" not in spec        # strict decoding would refuse the whole spec
    (name, spec), = _provision(["doh-probe-identity.v1"])
    assert spec["probe_client_id"] == hi.PROBE_CLIENT_ID


def test_the_agent_lists_the_capability_it_sends_the_field_for():
    from pathlib import Path
    src = (Path(__file__).resolve().parents[2] / "agent" / "internal" / "capabilities" / "capabilities.go").read_text()
    assert '"doh-probe-identity.v1"' in src


def test_the_sync_plan_wants_the_identity_only_for_agent_backends_of_a_doh_zone_and_the_status_is_persisted(session, zone):
    from sqlmodel import select

    from app import sync
    from app.models import Server
    from tests.test_r6_encrypted import prepared_zone
    prepared_zone(session, zone, proto="doh")
    server = session.exec(select(Server).where(Server.agent_id != None)).first()  # noqa: E711
    plan = sync.build_plan(session, server)
    assert plan.health["wanted"] is True and plan.health["settings"] == ON and plan.health["previous"] == {}
    # the apply phase's result is stored, and "off" clears it
    sync.apply_updates(session, server.id, sync.ServerUpdates(health_status={"state": "provisioned", "client_id": hi.PROBE_CLIENT_ID}))
    assert hi.get_status(session, server.id)["state"] == "provisioned"
    assert sync.build_plan(session, server).health["previous"]["state"] == "provisioned"
    sync.apply_updates(session, server.id, sync.ServerUpdates(health_status={"state": "off"}))
    assert hi.get_status(session, server.id) == {}
    # a server without an agent is not part of this
    server.agent_id = None
    session.add(server)
    session.commit()
    assert sync.build_plan(session, server).health is None


def test_the_real_host_plan_carries_the_identity_only_once_the_client_is_verified_and_the_agent_decoder_accepts_it(session, zone):
    import json
    import os

    from sqlmodel import select

    from app import hosts
    from app.models import Agent, Server
    from tests.test_r6_encrypted import prepared_zone
    prepared_zone(session, zone, proto="doh")
    ag = session.exec(select(Agent)).first()
    srv = session.exec(select(Server).where(Server.agent_id == ag.id)).first()
    plain = hosts._agent_plan(session, ag.id).encrypted_roles["doh-gateway"]
    assert "probe_client_id" not in plain                                 # nothing verified yet: byte-identical to before
    hi.put_status(session, srv.id, {"state": "provisioned"})
    session.commit()
    spec = hosts._agent_plan(session, ag.id).encrypted_roles["doh-gateway"]
    assert spec["probe_client_id"] == hi.PROBE_CLIENT_ID
    hi.set_settings(session, {"enabled": False})
    assert "probe_client_id" not in hosts._agent_plan(session, ag.id).encrypted_roles["doh-gateway"]
    d = os.environ.get("MANAGER_SPEC_EXPORT")
    if d:                                                                 # CI: hand both specs to the real agent decoder
        os.makedirs(os.path.join(d, "gateway"), exist_ok=True)
        for name, s in (("plain", plain), ("identified", spec)):
            with open(os.path.join(d, "gateway", f"{name}.json"), "w") as fh:
                json.dump(s, fh, sort_keys=True)
