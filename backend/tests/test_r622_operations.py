"""R6.2.2: DoH failures with the server named, stage progress, the Active operations feed, the three clocks,
the controlled retry and the guarantee that reading all of it changes nothing."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlmodel import select

from app import encrypted as enc
from app import hosts, operations
from app.models import Agent, EncryptedZoneConfig, Server
from tests.test_r6_encrypted import NOW, cert, cfg, ev, host, prepared_zone, runtime, stage

BASE = "/api/encrypted-dns"

REWRITTEN = ("AdGuardHome.yaml does not carry the DoH policy after the restart (AdGuard Home rewrote it; schema_version 35, "
             "setting http.doh.insecure_enabled): [allow_unencrypted_doh_off]; the previous AdGuardHome.yaml was restored and AdGuard Home "
             "was left running on it")


def held(klass="config_rewritten", msg=REWRITTEN, **extra):
    retry = {"blocked": True, "class": klass, "scope": "doh_policy", "reason": msg, "since": "2026-12-15T11:55:34Z",
             "attempts": 1, "manual_retries": 0, "next_auto_retry": "2026-12-15T12:10:34Z", **extra}
    return {"state": "error", "message": msg, "retry": retry, "tls_listeners": True, "doh_backend": False}


def doh_backend(name="test-dns", adguard=None, gw=None):
    b = host(name, "doh", adguard=adguard if adguard is not None else {"state": "ready", "tls_listeners": True, "doh_backend": True},
             encrypted={**cert(), "dohgateway": gw if gw is not None else {"ready": True, "state": "ready"}})
    return b


# ---------------------------------------------------------------- failures name the server and the reason
def test_a_held_adguard_failure_names_the_server_the_reason_and_the_restored_configuration():
    res = ev(cfg("doh"), [host("lb1", "doh")], [doh_backend("TEST-DNS", adguard=held())])
    f = res["failures"][0]
    assert (f["server"], f["component"], f["code"], f["held"], f["restored"]) == ("TEST-DNS", "adguard", "config_rewritten", True, True)
    assert f["title"] == "AdGuard Home rewrote its configuration without the DoH policy"
    assert "schema_version 35" in f["reason"] and f["attempts"] == 1 and f["next_auto_retry"]
    assert "Retry" in f["instructions"] and "AdGuard Home build" in f["instructions"]
    lines = res["stages"][2]["detail"]
    assert any(ln.startswith("TEST-DNS: AdGuard Home rewrote its configuration") and "previous configuration was restored" in ln for ln in lines)
    assert any("what to do" in ln for ln in lines)
    assert stage(res, "backends") == "pending" and res["state"] == "provisioning" and res["verified"] is False


def test_each_failure_class_has_its_own_title_and_instruction():
    for klass in ("schema_unsupported", "policy_violation", "persistent_rejection", "certificate"):
        res = ev(cfg("doh"), [host("lb1", "doh")], [doh_backend("b1", adguard=held(klass, "msg"))])
        f = res["failures"][0]
        assert f["code"] == klass and f["title"] == enc.FAILURE_TITLES[klass] and f["instructions"]


def test_a_transient_error_is_reported_but_not_held():
    res = ev(cfg("doh"), [host("lb1", "doh")], [doh_backend("b1", adguard={"state": "error", "message": "connection refused"})])
    f = res["failures"][0]
    assert f["held"] is False and f["code"] == "transient" and f["reason"] == "connection refused"


def test_a_gateway_waiting_behind_the_adguard_failure_is_named_as_such():
    gw = {"ready": False, "state": "", "message": "AdGuard Home is not prepared for the DoH gateway (config_rewritten)", "state_": "error",
          "retry": {"blocked": True, "class": "prerequisite_blocked", "waiting_for": "adguard", "reason": "AdGuard Home is not prepared"}}
    gw["state"] = "error"
    res = ev(cfg("doh"), [host("lb1", "doh")], [doh_backend("b1", adguard=held(), gw=gw)])
    comps = {(f["component"], f["code"]) for f in res["failures"]}
    assert ("adguard", "config_rewritten") in comps and ("doh_gateway", "prerequisite_blocked") in comps
    gwf = next(f for f in res["failures"] if f["component"] == "doh_gateway")
    assert gwf["waiting_for"] == "adguard" and "waiting for AdGuard Home's DoH policy" in gwf["title"]


def test_dot_does_not_report_gateway_failures():
    gw = {"ready": False, "state": "error", "message": "x", "retry": {"blocked": True, "class": "persistent_rejection"}}
    res = ev(cfg("dot"), [host("lb1", "dot")], [host("b1", "dot", encrypted={**cert(), "dohgateway": gw})])
    assert not [f for f in res["failures"] if f["component"] == "doh_gateway"]


# ---------------------------------------------------------------- progress is stage completion only
def test_progress_counts_finished_stages_and_nothing_else():
    res = ev(cfg("dot"), [host("lb1", "dot")], [host("b1", "dot", adguard={"state": "error", "message": "x"})])
    p = res["progress"]
    assert p["done"] == 2 and p["total"] == 5 and p["percent"] == 40 and p["current"] == "backends"
    assert p["completed"] == ["activation", "certificates"]
    assert not {"eta", "elapsed", "estimate", "seconds_remaining"} & set(p)


def test_a_verified_protocol_is_five_of_five():
    res = ev(cfg("dot"), [host("lb1", "dot", serving=["dot"])], [host("b1", "dot")])
    assert res["verified"] and res["progress"]["done"] == 5 and res["progress"]["percent"] == 100 and res["progress"]["current"] is None


# ---------------------------------------------------------------- operation states come from evidence only
def _state(c, dirs, backs, now=NOW):
    obs = enc.Observed(directors=dirs, backends=backs)
    res = enc.evaluate(c, {c.protocol: __import__("tests.test_r6_encrypted", fromlist=["grant"]).grant(c.protocol)}, obs, now)
    return operations.provisioning_state(c, res, obs, now), res


def test_operation_states_follow_the_evidence():
    c = cfg("doh")
    (st, why), _ = _state(c, [host("lb1", "doh")], [doh_backend("b1", adguard=held())])
    assert st == "blocked" and "b1: AdGuard Home rewrote" in why
    (st, _), _ = _state(c, [host("lb1", "doh")], [doh_backend("b1", adguard={"state": "error", "message": "boom"})])
    assert st == "retrying"
    (st, _), _ = _state(c, [host("lb1", "doh")], [doh_backend("b1", adguard={"state": "configuring", "tls_listeners": False, "doh_backend": False})])
    assert st == "applying"
    (st, _), _ = _state(c, [host("lb1", "doh")], [doh_backend("b1", gw={"ready": False, "state": "starting"})])
    assert st == "verifying"
    (st, why), _ = _state(c, [host("lb1", "doh", gate=False)], [doh_backend("b1")])
    assert st == "provisioning" and why
    (st, _), _ = _state(c, [host("lb1", "doh", serving=["doh"])], [doh_backend("b1")])
    assert st == "complete"


def test_waiting_is_the_state_without_authorization_and_no_stage_is_claimed_done():
    c = cfg("doh")
    obs = enc.Observed(directors=[host("lb1", "doh", granted=False)], backends=[doh_backend("b1")])
    res = enc.evaluate(c, {}, obs, NOW)
    st, why = operations.provisioning_state(c, res, obs, NOW)
    assert st == "waiting" and why and res["progress"]["done"] == 0


def test_stale_or_unreachable_evidence_is_unknown_never_healthy():
    c = cfg("dot")
    old = runtime("master", at=NOW - timedelta(seconds=enc.RUNTIME_STALE_SECONDS + 60))
    (st, why), _ = _state(c, [host("lb1", "dot", serving=["dot"], rt=old)], [host("b1", "dot")])
    assert st == "unknown" and "no fresh runtime observation" in why
    (st, why), _ = _state(c, [host("lb1", "dot", serving=["dot"])], [host("b1", "dot", online=False)])
    assert st == "unknown" and "b1" in why


# ---------------------------------------------------------------- the feed and the API
def test_the_feed_lists_active_operations_and_is_idle_without_any(client, session, zone, admin_headers):
    r = client.get(f"{BASE}/operations", headers=admin_headers).json()
    assert r["idle"] is True and r["operations"] == []
    prepared_zone(session, zone, proto="doh")
    srv = session.exec(select(Server)).first()
    srv.agent_state = held()
    session.add(srv)
    session.commit()
    r = client.get(f"{BASE}/operations", headers=admin_headers).json()
    assert r["idle"] is False
    op = r["operations"][0]
    assert (op["zone"], op["protocol"], op["type"], op["state"]) == (zone.name, "doh", "provisioning", "blocked")
    assert op["hostname"] == "dns.example.net" and op["port"] == 443
    assert op["progress"]["done"] == 2 and op["progress"]["total"] == 5 and op["progress"]["current"] == "backends"
    assert op["affected"] == [srv.name] and op["retry"]["held"] is True and op["retry"]["attempts"] == 1
    assert op["link"].startswith("/encrypted-dns?zone=") and "TEST" not in op["reason"]
    assert not {"eta", "elapsed", "started_at"} & set(op)


def test_a_verified_zone_is_not_an_active_operation(client, session, zone, admin_headers):
    prepared_zone(session, zone, proto="dot")
    lb = session.exec(select(hosts.LoadBalancer)).first()
    lb.keepalived_state = {"applied_services": ["dot"], "service_verification": {"state": "verified"}, "service_model": "explicit",
                           "runtime": runtime("master", at=enc._now())}
    session.add(lb)
    session.commit()
    z = client.get(f"{BASE}/zones/{zone.id}", headers=admin_headers).json()
    assert z["protocols"][0]["status"]["state"] == "verified" and z["protocols"][0]["status"]["progress"]["done"] == 5
    assert client.get(f"{BASE}/operations", headers=admin_headers).json()["idle"] is True


def test_an_agent_upgrade_in_flight_is_an_operation_with_its_own_three_stages(client, session, zone, admin_headers):
    prepared_zone(session, zone, proto="dot")
    ag = session.exec(select(Agent)).first()
    ag.info = {**(ag.info or {}), "upgrade": {"from": "0.6.0-rc1-dev.a", "to": "0.6.0-rc1-dev.b", "phase": "installed", "at": (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat()}}
    # R6.2.5 (modified historical test): an upgrade is only "verifying" while the manager has a fresh observation of the
    # agent; without one it is "unknown". The fixture now says the agent was just seen and the install was minutes ago (an install older than 30 minutes without confirmation is 'blocked').
    ag.last_seen = datetime.now(timezone.utc)
    session.add(ag)
    session.commit()
    ops = [o for o in client.get(f"{BASE}/operations", headers=admin_headers).json()["operations"] if o["type"] == "agent_upgrade"]
    assert len(ops) == 1 and ops[0]["state"] == "verifying" and ops[0]["progress"] == {
        "done": 2, "total": 3, "percent": 67, "completed": ["prepared", "installed"], "current": "confirmed", "stages": ["prepared", "installed", "confirmed"]}
    ag.info = {**ag.info, "upgrade": {**ag.info["upgrade"], "phase": "confirmed"}}
    session.add(ag)
    session.commit()
    assert not [o for o in client.get(f"{BASE}/operations", headers=admin_headers).json()["operations"] if o["type"] == "agent_upgrade"]


def test_a_withdrawal_in_progress_is_an_operation(client, session, zone, admin_headers):
    prepared_zone(session, zone, proto="dot")
    lb = session.exec(select(hosts.LoadBalancer)).first()
    lb.keepalived_state = {"applied_services": ["dot"], "service_verification": {"state": "verified"}, "service_model": "explicit",
                           "runtime": runtime("master", at=enc._now())}
    session.add(lb)
    session.commit()
    assert client.delete(f"{BASE}/authorization/dot", headers=admin_headers).status_code == 200
    ops = client.get(f"{BASE}/operations", headers=admin_headers).json()["operations"]
    assert [o["type"] for o in ops] == ["withdrawal"] and ops[0]["state"] in ("withdrawing", "blocked") and ops[0]["protocol"] == "dot"


def test_the_three_clocks_are_separate_and_never_copied(client, session, zone, admin_headers):
    prepared_zone(session, zone, proto="dot")
    lb = session.exec(select(hosts.LoadBalancer)).first()
    seen = enc._now() - timedelta(seconds=7)
    seen_agent = session.get(Agent, lb.agent_id)
    seen_agent.last_seen = seen
    session.add(seen_agent)
    lb.keepalived_state = {"runtime": runtime("master", at=enc._now() - timedelta(seconds=400))}
    session.add(lb)
    session.commit()
    obs = client.get(f"{BASE}/zones/{zone.id}", headers=admin_headers).json()["observation"]
    d = next(h for h in obs["hosts"] if h["role"] == "director")
    assert d["collected_at"].startswith(seen.isoformat()[:19]) and d["observed_at"] != d["collected_at"]
    assert d["stale"] is True and d["observation_age_seconds"] >= 400
    b = next(h for h in obs["hosts"] if h["role"] == "backend")
    assert b["observed_at"] is None, "a backend reports no runtime observation time: it must not be filled in"
    assert obs["server_time"]


def test_reading_the_status_and_the_feed_changes_nothing(client, session, zone, admin_headers):
    """Polling is read-only: no reconcile, no agent contact, no row written."""
    prepared_zone(session, zone, proto="doh")
    before = [(a.id, a.last_seen, a.status) for a in session.exec(select(Agent)).all()]
    n_cfg = session.exec(select(EncryptedZoneConfig)).first().updated_at
    called = []
    import app.agent_client as ac
    orig = ac.AgentClient._request

    async def spy(self, *a, **k):
        called.append(a)
        return await orig(self, *a, **k)
    ac.AgentClient._request = spy
    try:
        for _ in range(5):
            assert client.get(f"{BASE}", headers=admin_headers).status_code == 200
            assert client.get(f"{BASE}/operations", headers=admin_headers).status_code == 200
            assert client.get(f"{BASE}/zones/{zone.id}", headers=admin_headers).status_code == 200
    finally:
        ac.AgentClient._request = orig
    session.expire_all()
    assert called == [], "polling contacted an agent"
    assert [(a.id, a.last_seen, a.status) for a in session.exec(select(Agent)).all()] == before
    assert session.exec(select(EncryptedZoneConfig)).first().updated_at == n_cfg


# ---------------------------------------------------------------- the controlled retry
def test_retry_asks_only_the_servers_that_hold_a_failure(client, session, zone, admin_headers, monkeypatch):
    prepared_zone(session, zone, proto="doh")
    srv = session.exec(select(Server)).first()
    srv.agent_state = held()
    session.add(srv)
    session.commit()
    calls = []

    async def fake(self, role):
        calls.append((self.base_url, role))
        return {"accepted": True}
    import app.agent_client as ac
    monkeypatch.setattr(ac.AgentClient, "retry", fake)
    r = client.post(f"{BASE}/zones/{zone.id}/doh/retry", headers=admin_headers)
    assert r.status_code == 200 and r.json()["requested"] == [{"server": srv.name, "component": "adguard"}]
    assert [c[1] for c in calls] == ["adguard"]


def test_retry_with_nothing_held_is_refused(client, session, zone, admin_headers):
    prepared_zone(session, zone, proto="doh")
    assert client.post(f"{BASE}/zones/{zone.id}/doh/retry", headers=admin_headers).status_code == 409
    assert client.post(f"{BASE}/zones/{zone.id}/bogus/retry", headers=admin_headers).status_code == 404


def test_retry_needs_the_load_balancer_permission_and_is_audited(client, session, zone, admin_headers, viewer_headers, monkeypatch):
    prepared_zone(session, zone, proto="doh")
    srv = session.exec(select(Server)).first()
    srv.agent_state = held()
    session.add(srv)
    session.commit()
    assert client.post(f"{BASE}/zones/{zone.id}/doh/retry", headers=viewer_headers).status_code in (401, 403)

    async def fake(self, role):
        return {}
    import app.agent_client as ac
    monkeypatch.setattr(ac.AgentClient, "retry", fake)
    assert client.post(f"{BASE}/zones/{zone.id}/doh/retry", headers=admin_headers).status_code == 200
    from app.models import AuditEntry
    assert any(a.action == "encrypted.retry" for a in session.exec(select(AuditEntry)).all())
