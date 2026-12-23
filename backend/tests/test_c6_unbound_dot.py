"""R6.3 C6: the manager side of the local DNS-over-TLS listener and its use as an AdGuard Home upstream.

The agent is a fake that answers in the agent's own document shape; AdGuard Home is the C5 fake. The manager's real modules, routes and
database run against them. What is proved here is the manager's judgement: off by default, authorization-gated, fresh evidence only, no
silent upstream switch and no disabling while AdGuard Home uses the listener. Listener, certificate and Unbound behaviour are the agent's
tests and the combined live acceptance (docs/design/encrypted-dns-r63-c6.md), which has not been run.
"""
from __future__ import annotations

import copy
from datetime import timedelta

import pytest
from sqlmodel import select

from app import encrypted, mgmt_pki, unbound, unbound_dot as dot, unbound_upstream as up
from app.models import AuditEntry, InstallMethod, utcnow
from tests.test_c5_unbound_upstream import (  # noqa: F401 - the fixtures are used by name
    MINE, OPERATOR_LIST, FakeAG, Host, _agent, _managed, do_preview, fakes, good_proof, run, set_state, state)
from tests.test_hosts import make_server

# R6.4.4 (changed fixture values, the assertions below are as they were): names are now one label below the private CA's namespace, AdGuard Home is
# a native install, and a good report also shows the host's own certificate and AdGuard Home's trust in that CA.
NAME = "dns-dot.unbound.fournine.ltd"
ENTRY = f"tls://{NAME}:8535"
FP = "ab" * 32


def good_check(**over):
    now = utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    na = (utcnow() + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    c = {"state": "ready", "enabled": True, "authorized": True, "doh_authorized": False, "doq_authorized": False, "tls_name": NAME, "port": 8535,
         "listening": True, "plain_dns_ok": True, "plain_port": 5335, "effective_config_ok": True, "checked_at": now, "live": True, "problems": [],
         "certificate": {"fingerprint": FP, "not_after": na, "days_left": 30},
         "identity": {"state": "valid", "name": NAME, "fingerprint": FP, "ca_fingerprint": Dot.ca, "not_after": na, "days_left": 60},
         "trust": {"supported": True, "installed": True, "active": True, "ca_fingerprint": Dot.ca, "plain_dns_ok": True, "busy": False}}
    c.update(over)
    return c


def good_resolution(**over):
    r = {"name": NAME, "ok": True, "addresses": ["127.0.0.1"], "sources": [{"kind": "hosts", "addresses": ["127.0.0.1"]},
                                                                           {"kind": "bootstrap", "server": "9.9.9.9", "addresses": ["127.0.0.1"]}], "reasons": []}
    r.update(over)
    return r


class Dot:
    ca = ""
    check: dict | Exception = {}
    resolution: dict | Exception = {}
    calls = {"check": 0, "resolution": 0, "bootstrap": []}
    on_check = None


@pytest.fixture(autouse=True)
def dot_fakes(monkeypatch, session):
    Dot.ca = mgmt_pki.public_ca_fingerprint(session, "dot")
    Dot.check, Dot.resolution, Dot.on_check = good_check(), good_resolution(), None
    Dot.calls = {"check": 0, "resolution": 0, "bootstrap": []}

    async def fetch_check(session, server):
        Dot.calls["check"] += 1
        if Dot.on_check:
            Dot.on_check()
        if isinstance(Dot.check, Exception):
            raise dot.Invalid(f"The host could not measure the DoT listener right now ({Dot.check}). Nothing was changed.")
        return dot._clean_status(copy.deepcopy(Dot.check))

    async def fetch_resolution(session, server, name, bootstrap):
        Dot.calls["resolution"] += 1
        Dot.calls["bootstrap"].append(list(bootstrap))
        if isinstance(Dot.resolution, Exception):
            raise dot.Invalid(f"The host could not prove where {name} leads ({Dot.resolution}). Nothing was changed.")
        return copy.deepcopy(Dot.resolution)

    monkeypatch.setattr(dot, "fetch_check", fetch_check)
    monkeypatch.setattr(dot, "fetch_resolution", fetch_resolution)
    tested = []
    orig = FakeAG.test_upstream_dns

    async def test_upstream_dns(self, upstreams, bootstrap=None):
        tested.append((list(upstreams), list(bootstrap or [])))
        return await orig(self, upstreams)

    monkeypatch.setattr(FakeAG, "test_upstream_dns", test_upstream_dns)
    Dot.tested = tested
    yield


@pytest.fixture
def dbox(session, zone):
    agent = _agent(session, zone, "dot-host", "10.0.0.31", caps=(up.CAP_PROOF, dot.CAP_DOT))
    server = make_server(session, "dns-dot", zone, agent)
    server.install_method = InstallMethod.bare_metal
    session.add(server)
    _managed(session, server)
    return server


def grant(session, proto="dot", days=1):
    return encrypted.authorize(session, proto, scope="test", days=days, by="operator")


def enable(session, server, name=NAME, hours=None):
    return dot.set_desired(session, server, enabled=True, tls_name=name, min_remaining_hours=hours, actor="t")


def dot_cfg(session, server):
    session.expire_all()
    return unbound.get_config(session, server.id)


def dreq(action="add", confirm=False):
    return up.validate_request(action, None, True, confirm, "dot")


def dpreview(session, server, **kw):
    return run(up.preview(session, server, dreq(**kw), "tester"))


def dapply(session, server, pv):
    return run(up.apply(session, server, pv["hash"], "tester"))


def ready(session, server):
    grant(session)
    enable(session, server)


# =========================================================================== off by default, authorization
def test_dot_is_off_by_default_and_nothing_is_sent(session, dbox):
    v = run(dot.view(session, dbox))
    assert v["desired"]["enabled"] is False and v["available"] is True and v["integrated"] is False and v["entry"] is None
    assert v["authorization"]["active"] is False
    cfg = dot_cfg(session, dbox)
    assert cfg.dot is None and dot.agent_spec(session, cfg) == {"enabled": False, "tls_name": "disabled.invalid"}
    assert Dot.calls["check"] == 0 and FakeAG.writes == []


def test_enabling_needs_a_live_dot_authorization_and_a_doh_or_doq_one_does_not_count(session, dbox):
    with pytest.raises(dot.Invalid, match="not authorized"):
        enable(session, dbox)
    grant(session, "doh")
    grant(session, "doq")
    with pytest.raises(dot.Invalid, match="not authorized"):
        enable(session, dbox)
    grant(session, "dot")
    enable(session, dbox)
    d = dot.desired(dot_cfg(session, dbox))
    assert d == {"enabled": True, "tls_name": NAME, "min_remaining_hours": 24}
    assert "doh" in encrypted.active_grants(session) and dot.authorization(session)["active"]


def test_enabling_is_validated(session, dbox):
    grant(session)
    for bad in ("", "10.0.0.1", "*.c6.test", "a b.test", "x." * 200):
        with pytest.raises(dot.Invalid):
            enable(session, dbox, name=bad)
    for hours in (0, -1, 24 * 31, True):
        with pytest.raises(dot.Invalid, match="minimum remaining"):
            enable(session, dbox, hours=hours)
    enable(session, dbox, hours=1)
    assert dot.desired(dot_cfg(session, dbox))["min_remaining_hours"] == 1


def test_only_a_managed_unbound_on_an_agent_that_lists_the_capability_is_offered(session, zone):
    grant(session)
    old = _agent(session, zone, "old", "10.0.0.32", caps=(up.CAP_PROOF,))
    s_old = make_server(session, "old-dns", zone, old)
    _managed(session, s_old)
    with pytest.raises(dot.Invalid, match=dot.CAP_DOT):
        enable(session, s_old)
    new = _agent(session, zone, "new", "10.0.0.33", caps=(dot.CAP_DOT,))
    s_new = make_server(session, "unmanaged-dns", zone, new)
    _managed(session, s_new, state="discovered_unmanaged", managed=False)
    with pytest.raises(dot.Invalid, match="installed and manages"):
        enable(session, s_new)


def test_the_agent_gets_enabled_true_only_while_the_authorization_is_live(session, dbox):
    ready(session, dbox)
    cfg = dot_cfg(session, dbox)
    assert dot.agent_spec(session, cfg) == {"enabled": True, "tls_name": NAME, "min_remaining_hours": 24}
    encrypted.revoke(session, "dot")
    spec = dot.agent_spec(session, dot_cfg(session, dbox))
    assert spec["enabled"] is False and "min_remaining_hours" not in spec
    assert dot.desired(dot_cfg(session, dbox))["enabled"] is True        # the wish persists; the effect does not outlive the authorization


# =========================================================================== pushing to the agent
class FakeClient:
    puts: list = []
    status: dict = {}
    held = None

    def __init__(self, url, timeout=0):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return None

    async def put_role(self, role, spec):
        FakeClient.puts.append((role, spec))
        return {}

    async def get_role(self, role):
        return copy.deepcopy(FakeClient.status)


def test_push_sends_the_wish_remembers_a_cleaned_status_and_is_silent_when_never_asked(session, dbox, monkeypatch):
    from app.pki import spec_hash
    FakeClient.puts, FakeClient.status = [], dict(good_check(), secret_path="/etc/unbound/key", extra={"x": 1})
    monkeypatch.setattr(dot, "AgentClient", FakeClient)
    run(dot.push_agent(session, dbox.agent_id))
    assert FakeClient.puts == []                                   # never asked: nothing was ever sent
    ready(session, dbox)
    run(dot.push_agent(session, dbox.agent_id))
    assert FakeClient.puts == [("unbound_dot", {"enabled": True, "tls_name": NAME, "min_remaining_hours": 24})]
    st = dot_cfg(session, dbox).dot["status"]
    assert st["listening"] and st["certificate"]["fingerprint"] == FP and "secret_path" not in st and "extra" not in st
    # the agent already holds the spec: not sent again
    agent = session.get(type(session.get(dot.Agent, dbox.agent_id)), dbox.agent_id)
    agent.info = {**(agent.info or {}), "desired_hashes": {"unbound_dot": spec_hash(FakeClient.puts[0][1])}}
    session.add(agent)
    session.commit()
    run(dot.push_agent(session, dbox.agent_id))
    assert len(FakeClient.puts) == 1
    # a revoked authorization is sent as enabled=false
    encrypted.revoke(session, "dot")
    run(dot.push_agent(session, dbox.agent_id))
    assert FakeClient.puts[-1][1]["enabled"] is False


# =========================================================================== the upstream flow with DoT
def test_validate_request_for_dot_fixes_the_port_and_refuses_unknown_transports():
    r = up.validate_request("add", 1234, True, False, "dot")
    assert r["port"] == 8535 and r["ipv6"] is False and r["transport"] == "dot"
    with pytest.raises(up.Invalid):
        up.validate_request("add", 5335, False, False, "doh")
    assert "transport" not in up.validate_request("add", 5335, False, False)


def test_a_dot_preview_is_refused_while_dot_is_off(session, dbox):
    with pytest.raises(up.Invalid, match="not enabled"):
        dpreview(session, dbox)
    assert FakeAG.writes == [] and Dot.calls["check"] == 0


def test_a_dot_preview_needs_fresh_evidence_and_changes_nothing(session, dbox):
    ready(session, dbox)
    pv = dpreview(session, dbox)
    assert pv["entries"] == [ENTRY] and pv["transport"] == "dot" and pv["after"] == OPERATOR_LIST + [ENTRY]
    assert pv["proof"]["dot"]["fingerprint"] == FP and pv["proof"]["dot"]["bootstrap"] == ["9.9.9.9"] and pv["proof"]["dot"]["addresses"] == ["127.0.0.1"]
    assert Dot.calls["check"] == 1 and Dot.calls["resolution"] == 1 and Dot.calls["bootstrap"] == [["9.9.9.9"]]
    assert FakeAG.writes == [] and state(session, dbox).get("mode") in (None, "off")


@pytest.mark.parametrize("name,patch,text", [
    ("not live", {"live": False}, "not a live measurement"),
    ("stale", {"checked_at": "2020-01-01T00:00:00Z"}, "not fresh"),
    ("no checked_at", {"checked_at": None}, "not fresh"),
    ("not listening", {"listening": False}, "handshake"),
    ("plain dns down", {"plain_dns_ok": False}, "Plain DNS"),
    ("config not validated", {"effective_config_ok": False}, "effective"),
    ("host not authorized", {"authorized": False}, "no live DoT authorization"),
    ("other name", {"tls_name": "other.test"}, "different DoT name"),
    ("no certificate", {"certificate": None}, "no installed DoT certificate"),
    ("problem reported", {"problems": ["the installed certificate expired on 2020"]}, "expired"),
])
def test_a_dot_preview_is_refused_on_any_doubt_about_the_listener(session, dbox, name, patch, text):
    ready(session, dbox)
    Dot.check = good_check(**patch)
    with pytest.raises(up.Invalid, match=text):
        dpreview(session, dbox)
    assert FakeAG.writes == []


def test_a_certificate_with_under_an_hour_left_is_refused_even_if_the_host_still_accepts_it(session, dbox):
    ready(session, dbox)
    soon = (utcnow() + timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    Dot.check = good_check(certificate={"fingerprint": FP, "not_after": soon, "days_left": 0})
    with pytest.raises(up.Invalid, match="less than one hour"):
        dpreview(session, dbox)


@pytest.mark.parametrize("res,text", [
    (good_resolution(ok=False, reasons=["the name leads to 203.0.113.5, which is not loopback"], addresses=["127.0.0.1", "203.0.113.5"]), "loopback"),
    (good_resolution(addresses=["127.0.0.1", "203.0.113.5"]), "loopback"),
    (good_resolution(addresses=[], sources=[]), "loopback"),
    (good_resolution(name="other.test"), "another name"),
    (good_resolution(ok=None), "loopback"),
])
def test_the_name_must_lead_only_to_loopback_from_adguard_homes_environment(session, dbox, res, text):
    ready(session, dbox)
    Dot.resolution = res
    with pytest.raises(up.Invalid, match=text):
        dpreview(session, dbox)
    assert FakeAG.writes == []


def test_an_unreachable_agent_is_a_refusal_not_a_fallback(session, dbox):
    ready(session, dbox)
    Dot.check = RuntimeError("connection refused")
    with pytest.raises(up.Invalid, match="could not measure"):
        dpreview(session, dbox)
    Dot.check = good_check()
    Dot.resolution = RuntimeError("timeout")
    with pytest.raises(up.Invalid, match="could not prove where"):
        dpreview(session, dbox)


def test_the_plain_dns_proof_is_still_required_for_a_dot_upstream(session, dbox):
    ready(session, dbox)
    Host.proof = good_proof()
    Host.proof["verification"]["ready"] = False
    with pytest.raises(up.Invalid, match="not proved ready"):
        dpreview(session, dbox)


def test_apply_tests_the_upstream_with_adguards_own_bootstrap_writes_and_records_the_transport(session, dbox):
    ready(session, dbox)
    pv = dpreview(session, dbox)
    out = dapply(session, dbox, pv)
    assert out["applied"] and out["verified"] and FakeAG.lists[dbox.id] == OPERATOR_LIST + [ENTRY]
    assert Dot.tested == [([ENTRY], ["9.9.9.9"])]
    assert Dot.calls["check"] == 2 and Dot.calls["resolution"] == 2        # fresh again at apply, not the preview's evidence
    st = state(session, dbox)
    assert st["mode"] == "add" and st["transport"] == "dot" and st["entries"] == [ENTRY]
    v = run(up.view(session, dbox))
    assert v["transport"] == "dot" and v["mode"] == "add"
    assert [w[1] for w in FakeAG.writes] == [{"upstream_dns": OPERATOR_LIST + [ENTRY]}]


def test_apply_is_stale_when_the_certificate_or_the_resolution_changed_after_the_preview(session, dbox):
    ready(session, dbox)
    pv = dpreview(session, dbox)
    Dot.check = good_check(certificate={"fingerprint": "cd" * 32, "not_after": (utcnow() + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"), "days_left": 30})
    with pytest.raises(up.Stale, match="certificate, name or the addresses"):
        dapply(session, dbox, pv)
    assert FakeAG.writes == [] and FakeAG.tests == []
    Dot.check = good_check()
    pv = dpreview(session, dbox)
    Dot.resolution = good_resolution(addresses=["::1"], sources=[{"kind": "hosts", "addresses": ["::1"]}])
    with pytest.raises(up.Stale):
        dapply(session, dbox, pv)
    assert FakeAG.writes == []


def test_apply_refuses_when_the_listener_fails_between_preview_and_apply(session, dbox):
    ready(session, dbox)
    pv = dpreview(session, dbox)
    Dot.check = good_check(listening=False, problems=["nothing listens on 127.0.0.1:8535"])
    with pytest.raises(up.Invalid, match="not proved ready"):
        dapply(session, dbox, pv)
    assert FakeAG.writes == [] and state(session, dbox).get("mode") in (None, "off")


def test_adguard_failing_the_upstream_test_writes_nothing(session, dbox):
    ready(session, dbox)
    pv = dpreview(session, dbox)
    FakeAG.test_answer = {ENTRY: "tls: failed to verify certificate: x509: certificate signed by unknown authority"}
    with pytest.raises(up.Invalid, match="did not answer OK"):
        dapply(session, dbox, pv)
    assert FakeAG.writes == []


def test_replace_needs_explicit_confirmation_and_keeps_the_list_for_restore(session, dbox):
    ready(session, dbox)
    with pytest.raises(up.Invalid, match="Confirm the replacement"):
        dpreview(session, dbox, action="replace")
    pv = dpreview(session, dbox, action="replace", confirm=True)
    dapply(session, dbox, pv)
    assert FakeAG.lists[dbox.id] == [ENTRY] and state(session, dbox)["previous"] == OPERATOR_LIST and state(session, dbox)["transport"] == "dot"


# =========================================================================== withdrawal and no silent switching
def integrate(session, box):
    ready(session, box)
    dapply(session, box, dpreview(session, box))


def test_disabling_dot_is_refused_while_adguard_home_uses_it_and_changes_nothing(session, dbox):
    integrate(session, dbox)
    writes = len(FakeAG.writes)
    with pytest.raises(dot.Conflict, match="still uses"):
        dot.set_desired(session, dbox, enabled=False, tls_name=None, min_remaining_hours=None, actor="t")
    assert dot.desired(dot_cfg(session, dbox))["enabled"] is True and len(FakeAG.writes) == writes
    assert run(dot.view(session, dbox))["can_disable"] is False
    with pytest.raises(dot.Conflict, match="cannot change underneath"):
        dot.set_desired(session, dbox, enabled=True, tls_name="other.unbound.fournine.ltd", min_remaining_hours=None, actor="t")


def test_the_coordinated_withdrawal_is_restore_first_then_disable(session, dbox):
    integrate(session, dbox)
    pv = run(up.preview(session, dbox, up.validate_request("restore", None, False, False), "tester"))
    assert pv["after"] == OPERATOR_LIST
    run(up.apply(session, dbox, pv["hash"], "tester"))
    assert FakeAG.lists[dbox.id] == OPERATOR_LIST and "transport" not in state(session, dbox) and state(session, dbox)["mode"] == "off"
    out = dot.set_desired(session, dbox, enabled=False, tls_name=None, min_remaining_hours=None, actor="t")
    assert out["changed"] is True and dot.desired(dot_cfg(session, dbox))["enabled"] is False
    assert dot.agent_spec(session, dot_cfg(session, dbox))["enabled"] is False


def test_an_open_dot_operation_also_blocks_disabling(session, dbox):
    ready(session, dbox)
    set_state(session, dbox, operation={"id": "x", "action": "add", "transport": "dot", "state": "ambiguous"})
    with pytest.raises(dot.Conflict):
        dot.set_desired(session, dbox, enabled=False, tls_name=None, min_remaining_hours=None, actor="t")


def test_when_the_listener_goes_away_adguard_home_is_never_switched_it_is_only_reported(session, dbox):
    integrate(session, dbox)
    writes = list(FakeAG.writes)
    cfg = dot_cfg(session, dbox)
    cfg.dot = {**cfg.dot, "status": {"listening": False, "problems": ["nothing listens on 127.0.0.1:8535"], "certificate": None}}
    session.add(cfg)
    session.commit()
    v = run(up.view(session, dbox))
    assert any(o["code"] == "dot_unavailable" for o in v["observations"]) and v["mode"] == "add" and v["can_restore"] is True
    encrypted.revoke(session, "dot")                                # the authorization ends: the agent withdraws DoT, still nothing is written here
    run(dot.view(session, dbox))
    assert FakeAG.writes == writes and FakeAG.lists[dbox.id] == OPERATOR_LIST + [ENTRY]


def test_the_c5_plain_flow_still_works_and_records_no_transport(session, dbox):
    pv = do_preview(session, dbox)
    run(up.apply(session, dbox, pv["hash"], "t"))
    assert FakeAG.lists[dbox.id][-1] == MINE and state(session, dbox)["transport"] == "plain"
    assert FakeAG.tests == [[MINE]] and Dot.tested == [([MINE], [])]


# =========================================================================== routes
def test_the_routes_are_admin_gated_audited_and_refuse_without_a_grant(client, session, dbox, admin_headers, viewer_headers):
    base = f"/api/servers/{dbox.id}/unbound/dot"
    assert client.get(base, headers=viewer_headers).status_code == 200
    assert client.put(base, json={"enabled": True, "tls_name": NAME}, headers=viewer_headers).status_code == 403
    r = client.put(base, json={"enabled": True, "tls_name": NAME}, headers=admin_headers)
    assert r.status_code == 409 and "not authorized" in r.json()["detail"]
    grant(session)
    r = client.put(base, json={"enabled": True, "tls_name": NAME, "min_remaining_hours": 1}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["desired"] == {"enabled": True, "tls_name": NAME, "min_remaining_hours": 1}
    assert r.json()["authorization"]["active"] is True and r.json()["entry"] == ENTRY
    live = client.get(base + "?live=true", headers=admin_headers).json()
    assert live["live"]["listening"] is True and live["live"]["certificate"]["fingerprint"] == FP
    session.expire_all()
    actions = [a.action for a in session.exec(select(AuditEntry)).all()]
    assert {"unbound.dot.refused", "unbound.dot.enable"} <= set(actions)
    pv = client.post(f"/api/servers/{dbox.id}/unbound/upstream/preview", json={"action": "add", "transport": "dot"}, headers=admin_headers)
    assert pv.status_code == 200 and pv.json()["entries"] == [ENTRY]
    r = client.post(f"/api/servers/{dbox.id}/unbound/upstream/apply", json={"preview_hash": pv.json()["hash"]}, headers=admin_headers)
    assert r.status_code == 200
    r = client.put(base, json={"enabled": False}, headers=admin_headers)
    assert r.status_code == 409 and "still uses" in r.json()["detail"]
    bad = client.post(f"/api/servers/{dbox.id}/unbound/upstream/preview", json={"action": "add", "transport": "doh"}, headers=admin_headers)
    assert bad.status_code == 409
