"""R6.3 C5: AdGuard Home upstream integration with the local Unbound (manager side).

AdGuard Home is a fake that holds an upstream list in memory and records every write; the manager's real module, real routes and real
database run against it. What is proved here: the default is off and nothing is ever written without a previewed, hash-bound action;
readiness is re-proved at apply time; add / replace / restore do exactly what their preview shows; restore keeps later operator edits; a
failing Unbound never moves AdGuard Home's upstreams. The same flow against a real AdGuard Home and a real Unbound is a live step that has
not been run (see docs/design/encrypted-dns-r63-c5.md).
"""
from __future__ import annotations

import asyncio
from datetime import timedelta

import pytest
from sqlmodel import select

from app import unbound, unbound_upstream as up
from app.adguard_client import AdGuardError
from app.models import AuditEntry, LoadBalancer, UnboundConfig, utcnow
from tests.test_c1_unbound import sample
from tests.test_hosts import make_agent, make_server

OPERATOR_LIST = ["https://dns.example.net/dns-query", "[/corp.lan/]10.0.0.53"]


class FakeAG:
    """One AdGuard Home. `lists` is keyed by server id so two servers never share a list."""
    lists: dict = {}
    writes: list = []
    tests: list = []
    test_answer: dict | None = None
    status_answer: dict = {"dns_port": 53, "dns_addresses": ["10.0.0.11"]}
    keep_write = True        # False: the server answers 200 but does not keep the list (read-back differs)
    read_error: Exception | None = None

    def __init__(self, server):
        self.sid = server.id

    @classmethod
    def reset(cls):
        cls.lists, cls.writes, cls.tests = {}, [], []
        cls.test_answer, cls.keep_write, cls.read_error = None, True, None
        cls.status_answer = {"dns_port": 53, "dns_addresses": ["10.0.0.11"]}

    async def dns_info(self):
        if FakeAG.read_error:
            raise FakeAG.read_error
        return {"upstream_dns": list(FakeAG.lists.setdefault(self.sid, list(OPERATOR_LIST))), "bootstrap_dns": ["9.9.9.9"]}

    async def status(self):
        return dict(FakeAG.status_answer)

    async def set_dns_config(self, cfg):
        FakeAG.writes.append((self.sid, cfg))
        if FakeAG.keep_write or cfg["upstream_dns"] == OPERATOR_LIST:
            FakeAG.lists[self.sid] = list(cfg["upstream_dns"])

    async def test_upstream_dns(self, upstreams):
        FakeAG.tests.append(list(upstreams))
        return FakeAG.test_answer if FakeAG.test_answer is not None else {u: "OK" for u in upstreams}

    async def aclose(self):
        return None


@pytest.fixture(autouse=True)
def fake_adguard(monkeypatch):
    FakeAG.reset()
    monkeypatch.setattr(up, "_client", lambda server: FakeAG(server))
    yield


def _managed(session, server, *, port=5335, ready=True, age=10, phase="ready", dns_checked=True):
    cfg = session.exec(select(UnboundConfig).where(UnboundConfig.server_id == server.id)).first() or UnboundConfig(server_id=server.id)
    cfg.state, cfg.managed = "managed", True
    checked = (utcnow() - timedelta(seconds=age)).isoformat()
    cfg.install = {"phase": phase, "intent": {"port": port, "ipv6": "auto"},
                   "agent": {"report": {"ready": ready, "checked_at": checked, "dns_checked": dns_checked}}}
    session.add(cfg)
    session.commit()
    return cfg


def _observe(session, server, *, checks="pass", state="discovered_unmanaged", port=5335, age=10, forward=None):
    p = sample()
    for name in ("config_valid", "process_running", "sockets_listening", "dns_resolution", "dnssec_validation"):
        p["checks"][name]["status"] = checks
    for lis in p["listeners"]:
        if lis["role"] == "plain":
            lis["port"] = port
    if forward:
        p["config"]["effective"][forward] = ["x"]
    row = unbound._record(session, server, ok=True, state=state, reason="", actor="t", payload=p)
    row.observed_at = utcnow() - timedelta(seconds=age)
    session.add(row)
    session.commit()
    return row


@pytest.fixture
def box(session, zone):
    agent = make_agent(session, zone=zone)
    server = make_server(session, "dns-a", zone, agent)
    _managed(session, server)
    return server


def run(coro):
    return asyncio.run(coro)


def req(action="add", port=5335, ipv6=False, confirm=False, ack=True):
    return up.validate_request(action, port, ipv6, confirm, ack)


def preview_apply(session, server, **kw):
    pv = run(up.preview(session, server, req(**kw), "tester"))
    return pv, run(up.apply(session, server, pv["hash"], "tester"))


def state(session, server):
    session.expire_all()
    return session.exec(select(UnboundConfig).where(UnboundConfig.server_id == server.id)).first().upstream or {}


# --------------------------------------------------------------------------- default off, nothing on its own
def test_the_default_is_off_and_reading_writes_nothing(session, box):
    v = run(up.view(session, box))
    assert v["mode"] == "off" and v["available"] and v["entries"] == [] and v["adguard"]["upstreams"] == OPERATOR_LIST
    assert FakeAG.writes == [] and FakeAG.tests == []
    assert state(session, box) == {}                          # the view stored nothing


def test_view_reports_every_readiness_fact_apart(session, box):
    v = run(up.view(session, box))
    r = v["readiness"]
    assert r["ready"] is True and r["source"] == "install_verification" and r["fresh"] is True
    assert set(r["checks"]) == {"install_phase", "verification_ready", "dns_checked", "unsafe"}
    assert v["targets"]["default_port"] == 5335


# --------------------------------------------------------------------------- refusals
def test_refused_on_a_load_balancer_a_disabled_server_and_when_the_manager_owns_the_list(session, zone):
    agent = make_agent(session, zone=zone, name="lb", address="10.0.0.21")
    server = make_server(session, "lb-host", zone, agent)
    session.add(LoadBalancer(name="lb", agent_id=agent.id, zone_id=zone.id))
    session.commit()
    assert up.refusal(session, server) == "load_balancer"
    a2 = make_agent(session, zone=zone, name="h2", address="10.0.0.22")
    s2 = make_server(session, "off", zone, a2, enabled=False)
    assert up.refusal(session, s2) == "disabled"
    a3 = make_agent(session, zone=zone, name="h3", address="10.0.0.23")
    s3 = make_server(session, "owned", zone, a3)
    _managed(session, s3)
    s3.manage_upstreams = True
    session.add(s3)
    session.commit()
    assert up.refusal(session, s3) == "manages_upstreams"
    with pytest.raises(up.Invalid, match="already manages"):
        run(up.preview(session, s3, req(), "t"))
    assert FakeAG.writes == []


def test_refused_when_there_is_no_unbound(session, zone):
    a = make_agent(session, zone=zone, name="h4", address="10.0.0.24")
    s = make_server(session, "none", zone, a)
    assert up.refusal(session, s) == "no_unbound"


@pytest.mark.parametrize("kw,reason", [
    ({"ready": False}, "verification_failed"),
    ({"age": 900}, "verification_stale"),
    ({"phase": "installing"}, "install_not_ready"),
    ({"dns_checked": False}, "verification_failed"),
])
def test_an_unverified_managed_unbound_is_never_ready_for_integration(session, box, kw, reason):
    _managed(session, box, **kw)
    r = up.readiness(session, box, up.unbound.get_config(session, box.id))
    assert r["ready"] is False and reason in r["reasons"]
    with pytest.raises(up.Invalid, match="not verified ready"):
        run(up.preview(session, box, req(), "t"))
    assert FakeAG.writes == []


def test_discovery_alone_cannot_prove_readiness_so_an_adopted_unbound_is_refused_with_the_reason(session, zone):
    a = make_agent(session, zone=zone, name="h5", address="10.0.0.25")
    s = make_server(session, "adopted", zone, a)
    _observe(session, s, checks="not_checked")
    cfg = unbound.get_config(session, s.id)
    cfg.state = "observed_only"
    session.add(cfg)
    session.commit()
    r = up.readiness(session, s, cfg)
    assert r["ready"] is False and "dns_resolution_not_checked" in r["reasons"] and "dnssec_validation_not_checked" in r["reasons"]
    with pytest.raises(up.Invalid, match="not verified ready"):
        run(up.preview(session, s, req(), "t"))


def test_a_discovery_that_did_pass_every_check_and_is_fresh_is_accepted_for_a_non_managed_unbound(session, zone):
    a = make_agent(session, zone=zone, name="h6", address="10.0.0.26")
    s = make_server(session, "passed", zone, a)
    _observe(session, s, checks="pass")
    cfg = unbound.get_config(session, s.id)
    cfg.state = "observed_only"
    session.add(cfg)
    session.commit()
    pv, out = preview_apply(session, s)
    assert out["verified"] and FakeAG.lists[s.id][-1] == "127.0.0.1:5335"


def test_the_port_must_have_been_seen_answering_on_loopback_udp_and_tcp(session, zone):
    a = make_agent(session, zone=zone, name="h7", address="10.0.0.27")
    s = make_server(session, "seen", zone, a)
    _observe(session, s, checks="pass", port=5353)
    cfg = unbound.get_config(session, s.id)
    cfg.state = "observed_only"
    session.add(cfg)
    session.commit()
    with pytest.raises(up.Invalid, match="not seen answering"):
        run(up.preview(session, s, req(port=5335), "t"))
    run(up.preview(session, s, req(port=5353), "t"))


def test_ipv6_is_offered_only_where_a_discovery_saw_it(session, box):
    with pytest.raises(up.Invalid, match=r"\[::1\]"):
        run(up.preview(session, box, req(ipv6=True), "t"))
    _observe(session, box, checks="pass", state="discovered_unmanaged")
    pv = run(up.preview(session, box, req(ipv6=True), "t"))
    assert pv["entries"] == ["127.0.0.1:5335", "[::1]:5335"]


# --------------------------------------------------------------------------- loops
def test_pointing_adguard_at_its_own_listener_is_refused(session, box):
    FakeAG.status_answer = {"dns_port": 5335, "dns_addresses": ["127.0.0.1"]}
    with pytest.raises(up.Invalid, match="loop"):
        run(up.preview(session, box, req(), "t"))


def test_forwarding_shown_in_the_effective_configuration_is_refused(session, box):
    _observe(session, box, checks="pass", forward="forward-addr")
    with pytest.raises(up.Invalid, match="loop"):
        run(up.preview(session, box, req(), "t"))


def test_the_operator_must_acknowledge_that_forwarding_is_not_visible(session, box):
    with pytest.raises(up.Invalid, match="does not forward"):
        run(up.preview(session, box, req(ack=False), "t"))
    assert FakeAG.writes == []


# --------------------------------------------------------------------------- add
def test_add_appends_one_tagged_entry_and_nothing_else_changes(session, box):
    pv, out = preview_apply(session, box)
    assert pv["added"] == ["127.0.0.1:5335"] and pv["removed"] == [] and pv["after"] == OPERATOR_LIST + ["127.0.0.1:5335"]
    assert FakeAG.writes == [(box.id, {"upstream_dns": OPERATOR_LIST + ["127.0.0.1:5335"]})]     # only upstream_dns was sent
    assert FakeAG.tests == [["127.0.0.1:5335"]]                                                    # AdGuard Home tested only ours
    st = state(session, box)
    assert st["mode"] == "add" and st["entries"] == ["127.0.0.1:5335"] and st["previous"] == OPERATOR_LIST
    assert out["verified"] and "preview" not in st


def test_an_operator_entry_equal_to_the_target_is_not_taken_over(session, box):
    FakeAG.lists[box.id] = OPERATOR_LIST + ["127.0.0.1:5335"]
    with pytest.raises(up.Invalid, match="operator entry"):
        run(up.preview(session, box, req(), "t"))


def test_add_twice_is_refused(session, box):
    preview_apply(session, box)
    with pytest.raises(up.Invalid, match="already integrated"):
        run(up.preview(session, box, req(), "t"))


# --------------------------------------------------------------------------- replace
def test_replace_needs_an_explicit_confirmation_that_is_part_of_the_hash(session, box):
    with pytest.raises(up.Invalid, match="Confirm the replacement"):
        run(up.preview(session, box, req("replace"), "t"))
    pv = run(up.preview(session, box, req("replace", confirm=True), "t"))
    assert pv["after"] == ["127.0.0.1:5335"] and pv["removed"] == OPERATOR_LIST and pv["confirm_replace"] is True
    assert any("removed" in w for w in pv["warnings"])
    other = run(up.preview(session, box, req("add"), "t"))
    assert other["hash"] != pv["hash"]


def test_replace_then_restore_returns_the_exact_previous_list(session, box):
    preview_apply(session, box, action="replace", confirm=True)
    assert FakeAG.lists[box.id] == ["127.0.0.1:5335"]
    pv, out = preview_apply(session, box, action="restore", port=None)
    assert FakeAG.lists[box.id] == OPERATOR_LIST and pv["after"] == OPERATOR_LIST
    st = state(session, box)
    assert st["mode"] == "off" and st["entries"] == [] and st["previous"] is None


def test_restore_after_add_removes_only_our_entry(session, box):
    preview_apply(session, box)
    pv, _ = preview_apply(session, box, action="restore", port=None)
    assert FakeAG.lists[box.id] == OPERATOR_LIST and pv["removed"] == ["127.0.0.1:5335"]


def test_restore_keeps_edits_the_operator_made_after_a_replace(session, box):
    preview_apply(session, box, action="replace", confirm=True)
    FakeAG.lists[box.id] = ["127.0.0.1:5335", "tls://later.example.net"]                  # the operator edits in AdGuard Home
    pv = run(up.preview(session, box, req("restore", port=None), "t"))
    assert pv["after"] == ["tls://later.example.net"] + OPERATOR_LIST and pv["warnings"]
    run(up.apply(session, box, pv["hash"], "t"))
    assert FakeAG.lists[box.id] == ["tls://later.example.net"] + OPERATOR_LIST


def test_restore_keeps_edits_the_operator_made_after_an_add(session, box):
    preview_apply(session, box)
    FakeAG.lists[box.id] = OPERATOR_LIST + ["127.0.0.1:5335", "tls://later.example.net"]
    pv = run(up.preview(session, box, req("restore", port=None), "t"))
    assert pv["after"] == OPERATOR_LIST + ["tls://later.example.net"]


def test_add_then_replace_keeps_the_original_list_for_restore(session, box):
    preview_apply(session, box)
    preview_apply(session, box, action="replace", confirm=True)
    assert state(session, box)["previous"] == OPERATOR_LIST and state(session, box)["mode"] == "replace"
    preview_apply(session, box, action="restore", port=None)
    assert FakeAG.lists[box.id] == OPERATOR_LIST


def test_restore_that_would_leave_no_upstream_is_refused(session, box):
    FakeAG.lists[box.id] = []
    FakeAG.lists[box.id] = ["127.0.0.1:5335"]
    cfg = unbound.get_config(session, box.id)
    cfg.upstream = {"mode": "add", "entries": ["127.0.0.1:5335"], "previous": [], "applied_list": ["127.0.0.1:5335"]}
    session.add(cfg)
    session.commit()
    with pytest.raises(up.Invalid, match="no upstream"):
        run(up.preview(session, box, req("restore", port=None), "t"))
    assert FakeAG.writes == []


def test_nothing_to_restore_when_never_integrated(session, box):
    with pytest.raises(up.Invalid, match="nothing to restore"):
        run(up.preview(session, box, req("restore", port=None), "t"))


# --------------------------------------------------------------------------- approval is bound to the exact preview
def test_a_wrong_hash_or_a_second_preview_cannot_apply(session, box):
    pv = run(up.preview(session, box, req(), "t"))
    with pytest.raises(up.Stale):
        run(up.apply(session, box, "0" * 64, "t"))
    pv2 = run(up.preview(session, box, req("replace", confirm=True), "t"))
    with pytest.raises(up.Stale):
        run(up.apply(session, box, pv["hash"], "t"))              # superseded
    assert FakeAG.writes == []
    run(up.apply(session, box, pv2["hash"], "t"))


def test_a_changed_adguard_list_after_the_preview_is_stale_and_nothing_is_written(session, box):
    pv = run(up.preview(session, box, req(), "t"))
    FakeAG.lists[box.id] = OPERATOR_LIST + ["1.1.1.1"]
    with pytest.raises(up.Stale, match="changed after the preview"):
        run(up.apply(session, box, pv["hash"], "t"))
    assert FakeAG.writes == [] and "preview" not in state(session, box)


def test_an_old_preview_expires(session, box):
    pv = run(up.preview(session, box, req(), "t"))
    cfg = unbound.get_config(session, box.id)
    st = dict(cfg.upstream)
    st["preview"] = {**st["preview"], "created_at": (utcnow() - timedelta(minutes=31)).isoformat()}
    cfg.upstream = st
    session.add(cfg)
    session.commit()
    with pytest.raises(up.Stale, match="30 minutes"):
        run(up.apply(session, box, pv["hash"], "t"))
    assert FakeAG.writes == []


def test_a_tampered_stored_preview_is_refused(session, box):
    pv = run(up.preview(session, box, req(), "t"))
    cfg = unbound.get_config(session, box.id)
    st = dict(cfg.upstream)
    body = dict(st["preview"]["_body"])
    body["after"] = ["8.8.8.8"]
    st["preview"] = {**st["preview"], "_body": body}
    cfg.upstream = st
    session.add(cfg)
    session.commit()
    with pytest.raises(up.Stale, match="does not match its hash"):
        run(up.apply(session, box, pv["hash"], "t"))
    assert FakeAG.writes == []


def test_readiness_is_proved_again_at_apply_time(session, box):
    pv = run(up.preview(session, box, req(), "t"))
    _managed(session, box, ready=False)
    with pytest.raises(up.Invalid, match="no longer verified ready"):
        run(up.apply(session, box, pv["hash"], "t"))
    assert FakeAG.writes == []


def test_adguard_home_must_resolve_through_the_new_upstream_first(session, box):
    pv = run(up.preview(session, box, req(), "t"))
    FakeAG.test_answer = {"127.0.0.1:5335": "dial udp 127.0.0.1:5335: i/o timeout"}
    with pytest.raises(up.Invalid, match="could not resolve"):
        run(up.apply(session, box, pv["hash"], "t"))
    assert FakeAG.writes == []


def test_a_write_that_does_not_read_back_is_put_back_and_reported(session, box):
    pv = run(up.preview(session, box, req(), "t"))
    FakeAG.keep_write = False
    with pytest.raises(up.Invalid, match="did not keep the list"):
        run(up.apply(session, box, pv["hash"], "t"))
    assert FakeAG.lists[box.id] == OPERATOR_LIST
    assert state(session, box).get("mode", "off") == "off"
    assert [w[1]["upstream_dns"] for w in FakeAG.writes][-1] == OPERATOR_LIST                    # the previous list was written back


def test_an_unreadable_adguard_home_changes_nothing(session, box):
    FakeAG.read_error = AdGuardError("connection refused")
    with pytest.raises(up.Invalid, match="could not be read"):
        run(up.preview(session, box, req(), "t"))
    assert FakeAG.writes == []


# --------------------------------------------------------------------------- no silent failover
def test_when_unbound_fails_later_the_manager_reports_and_changes_nothing(session, box):
    preview_apply(session, box)
    written = len(FakeAG.writes)
    _managed(session, box, ready=False)
    v = run(up.view(session, box))
    assert {o["code"] for o in v["observations"]} == {"unbound_not_ready"}
    assert len(FakeAG.writes) == written and FakeAG.lists[box.id][-1] == "127.0.0.1:5335"


def test_an_entry_removed_by_the_operator_is_reported_not_repaired(session, box):
    preview_apply(session, box)
    FakeAG.lists[box.id] = list(OPERATOR_LIST)
    written = len(FakeAG.writes)
    v = run(up.view(session, box))
    assert "entries_missing" in {o["code"] for o in v["observations"]} and len(FakeAG.writes) == written


def test_later_edits_are_reported_as_such(session, box):
    preview_apply(session, box)
    FakeAG.lists[box.id] = FakeAG.lists[box.id] + ["tls://x.example.net"]
    assert "edited_since" in {o["code"] for o in run(up.view(session, box))["observations"]}


# --------------------------------------------------------------------------- API
def test_the_routes_are_admin_only_audited_and_map_refusals_to_409(client, session, box, admin_headers, viewer_headers):
    base = f"/api/servers/{box.id}/unbound/upstream"
    assert client.get(base, headers=viewer_headers).status_code == 200                              # reading is open to any signed-in user
    body = {"action": "add", "port": 5335, "acknowledge_loop_check": True}
    assert client.post(base + "/preview", json=body, headers=viewer_headers).status_code == 403
    r = client.post(base + "/preview", json={**body, "acknowledge_loop_check": False}, headers=admin_headers)
    assert r.status_code == 409 and "does not forward" in r.json()["detail"]
    r = client.post(base + "/preview", json=body, headers=admin_headers)
    assert r.status_code == 200
    h = r.json()["hash"]
    assert client.post(base + "/apply", json={"preview_hash": h}, headers=viewer_headers).status_code == 403
    assert FakeAG.writes == []
    r = client.post(base + "/apply", json={"preview_hash": h}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["mode"] == "add"
    r = client.post(base + "/apply", json={"preview_hash": h}, headers=admin_headers)
    assert r.status_code == 409                                                                       # the preview was consumed
    actions = [a.action for a in session.exec(select(AuditEntry)).all()]
    assert "unbound.upstream.preview" in actions and "unbound.upstream.add" in actions and "unbound.upstream.refused" in actions
    r = client.post(base + "/preview", json={"action": "restore"}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["after"] == OPERATOR_LIST
    r = client.post(base + "/preview/cancel", json={"preview_hash": r.json()["hash"]}, headers=admin_headers)
    assert r.status_code == 200 and r.json() == {"cancelled": True}


def test_validate_request_bounds():
    with pytest.raises(up.Invalid):
        up.validate_request("explode", 5335, False, False, True)
    with pytest.raises(up.Invalid):
        up.validate_request("add", 80, False, False, True)
    with pytest.raises(up.Invalid):
        up.validate_request("add", None, False, False, True)
    assert up.validate_request("restore", None, False, False, False)["action"] == "restore"


def test_the_integration_never_touches_unbound_or_other_adguard_settings(session, box):
    preview_apply(session, box)
    preview_apply(session, box, action="restore", port=None)
    assert all(set(w[1]) == {"upstream_dns"} for w in FakeAG.writes)
