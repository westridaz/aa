"""R6.3 C5 and C5-R1: AdGuard Home upstream integration with a managed Unbound (manager side).

AdGuard Home is a fake that holds an upstream list in memory and records every call; the host's proof is a fake agent answer in the agent's
own document shape. The manager's real module, routes and database run against them. What is proved here is the manager's judgement and
its handling of failure; the same flow against a real AdGuard Home, a real agent and a real Unbound is the live acceptance (see
docs/design/encrypted-dns-r63-c5.md), which has not been run.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from sqlmodel import select

from app import unbound, unbound_upstream as up
from app.adguard_client import AdGuardError
from app.agent_client import AgentError
from app.models import AuditEntry, LoadBalancer, UnboundConfig, utcnow
from tests.test_hosts import make_agent, make_server

ORIGINAL_FETCH = up.fetch_proof
OPERATOR_LIST = ["https://dns.example.net/dns-query", "[/corp.lan/]10.0.0.53"]
MINE = "127.0.0.1:5335"


class FakeAG:
    """One AdGuard Home per server id. Class state, reset for every test."""
    lists: dict = {}
    files: dict = {}
    writes: list = []
    tests: list = []
    reads = 0
    test_answer = None          # None: OK for every requested entry
    status_answer: dict = {}
    keep_write = True
    write_error: Exception | None = None
    write_lands = True          # with write_error: did the write reach AdGuard Home before the answer was lost?
    read_error: Exception | None = None
    read_fail_after_writes = False
    on_first_read = None
    on_test = None
    on_write = None
    on_final_read = None
    after_write = None
    on_status = None

    def __init__(self, server):
        self.sid = server.id

    @classmethod
    def reset(cls):
        cls.lists, cls.files, cls.writes, cls.tests, cls.reads = {}, {}, [], [], 0
        cls.test_answer, cls.keep_write, cls.write_error, cls.write_lands, cls.read_error = None, True, None, True, None
        cls.read_fail_after_writes = False
        cls.on_first_read = cls.on_test = cls.on_write = cls.after_write = cls.on_final_read = cls.on_status = None
        cls.status_answer = {"dns_port": 53, "dns_addresses": ["10.0.0.11"]}

    async def dns_info(self):
        FakeAG.reads += 1
        if FakeAG.read_error:
            raise FakeAG.read_error
        if FakeAG.read_fail_after_writes and FakeAG.writes:
            raise AdGuardError("connection refused")
        if FakeAG.on_first_read and FakeAG.reads == 1:
            FakeAG.on_first_read()
        return {"upstream_dns": list(FakeAG.lists.setdefault(self.sid, list(OPERATOR_LIST))), "upstream_dns_file": FakeAG.files.get(self.sid, ""),
                "bootstrap_dns": ["9.9.9.9"]}

    async def status(self):
        if FakeAG.on_status:
            FakeAG.on_status()
        return dict(FakeAG.status_answer)

    async def set_dns_config(self, cfg):
        FakeAG.writes.append((self.sid, cfg))
        if FakeAG.on_write:
            FakeAG.on_write()
        landed = FakeAG.write_error is None or FakeAG.write_lands
        if landed and (FakeAG.keep_write or cfg["upstream_dns"] == OPERATOR_LIST):
            FakeAG.lists[self.sid] = list(cfg["upstream_dns"])
        if FakeAG.after_write:
            FakeAG.after_write(self.sid)
        if FakeAG.write_error:
            raise FakeAG.write_error

    async def test_upstream_dns(self, upstreams):
        FakeAG.tests.append(list(upstreams))
        if FakeAG.on_test:
            FakeAG.on_test()
        return FakeAG.test_answer if FakeAG.test_answer is not None else {u: "OK" for u in upstreams}

    async def aclose(self):
        return None


def good_proof(port=5335, ipv6=False, **over):
    """The agent's GET /v1/unbound/upstream-proof answer for a healthy managed Unbound that forwards nowhere."""
    checks = [{"id": i, "group": "x", "status": "passed"} for i in up.REQUIRED_CHECKS + ("package_installed", "enabled_at_boot", "resolver_preserved")]
    listeners = [{"proto": p, "addr": a, "port": port, "process": "unbound"} for p in ("tcp", "udp") for a in (["127.0.0.1"] + (["::1"] if ipv6 else []))]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    proof = {"checked_at": now, "verification": {"checks": checks, "ready": True, "dns_checked": True, "checked_at": now},
             "listeners": listeners,
             "zones": {"complete": True, "config_valid": True, "issues": [], "files": 3, "config_sha256": "c" * 64, "zones": [], "auth_zones": 0, "views": 0}}
    for k, v in over.items():
        proof[k] = v
    return proof


class Host:
    """The fake agent: what the next proof says, and how many were asked for."""
    proof: dict | Exception = {}
    calls = 0
    on_call = None          # called while the host is being asked: the moment a request is waiting on the agent


@pytest.fixture(autouse=True)
def fakes(monkeypatch):
    FakeAG.reset()
    Host.proof, Host.calls, Host.on_call = good_proof(), 0, None

    async def fetch(session, server):
        Host.calls += 1
        if Host.on_call:
            Host.on_call()
        if isinstance(Host.proof, Exception):
            raise up.Invalid(f"The host could not prove Unbound ready right now ({Host.proof}). Nothing was changed.")
        import copy
        return copy.deepcopy(Host.proof)

    monkeypatch.setattr(up, "_client", lambda server: FakeAG(server))
    monkeypatch.setattr(up, "fetch_proof", fetch)
    yield


def _managed(session, server, *, port=5335, state="managed", managed=True):
    cfg = session.exec(select(UnboundConfig).where(UnboundConfig.server_id == server.id)).first() or UnboundConfig(server_id=server.id)
    cfg.state, cfg.managed = state, managed
    cfg.install = {"phase": "ready", "intent": {"port": port, "ipv6": "auto"}, "agent": {"report": {"ready": True, "checked_at": utcnow().isoformat(), "dns_checked": True}}}
    session.add(cfg)
    session.commit()
    return cfg


def _agent(session, zone, name="host-a", address="10.0.0.11", caps=(up.CAP_PROOF,)):
    a = make_agent(session, name=name, address=address, zone=zone)
    a.info = {"capabilities": list(caps)}
    session.add(a)
    session.commit()
    return a


@pytest.fixture
def box(session, zone):
    agent = _agent(session, zone)
    server = make_server(session, "dns-a", zone, agent)
    _managed(session, server)
    return server


def run(coro):
    return asyncio.run(coro)


def req(action="add", port=5335, ipv6=False, confirm=False):
    return up.validate_request(action, port, ipv6, confirm)


def do_preview(session, server, **kw):
    return run(up.preview(session, server, req(**kw), "tester"))


def preview_apply(session, server, **kw):
    pv = do_preview(session, server, **kw)
    return pv, run(up.apply(session, server, pv["hash"], "tester"))


def state(session, server):
    session.expire_all()
    return session.exec(select(UnboundConfig).where(UnboundConfig.server_id == server.id)).first().upstream or {}


def set_state(session, server, **changes):
    session.expire_all()
    cfg = session.exec(select(UnboundConfig).where(UnboundConfig.server_id == server.id)).first()
    st = dict(cfg.upstream or {})
    st.update(changes)
    cfg.upstream = st
    session.add(cfg)
    session.commit()


def mark(proof, check, status="failed"):
    for c in proof["verification"]["checks"]:
        if c["id"] == check:
            c["status"] = status
    return proof


# =========================================================================== default off, refusals
def test_the_default_is_off_and_reading_writes_nothing(session, box):
    v = run(up.view(session, box))
    assert v["mode"] == "off" and v["available"] and v["entries"] == [] and v["adguard"]["upstreams"] == OPERATOR_LIST
    assert FakeAG.writes == [] and FakeAG.tests == [] and Host.calls == 0
    assert state(session, box) == {}


def test_the_view_labels_its_readiness_as_the_last_report_not_a_proof(session, box):
    r = run(up.view(session, box))["readiness"]
    assert r["source"] == "last_report" and r["ready"] is True


def test_refused_on_a_load_balancer_a_disabled_server_and_when_the_manager_owns_the_list(session, zone):
    a1 = _agent(session, zone, "lb", "10.0.0.21")
    s1 = make_server(session, "lb-host", zone, a1)
    session.add(LoadBalancer(name="lb", agent_id=a1.id, zone_id=zone.id))
    session.commit()
    _managed(session, s1)
    assert up.refusal(session, s1) == "load_balancer"
    a2 = _agent(session, zone, "h2", "10.0.0.22")
    s2 = make_server(session, "off", zone, a2, enabled=False)
    _managed(session, s2)
    assert up.refusal(session, s2) == "disabled"
    a3 = _agent(session, zone, "h3", "10.0.0.23")
    s3 = make_server(session, "owned", zone, a3)
    _managed(session, s3)
    s3.manage_upstreams = True
    session.add(s3)
    session.commit()
    assert up.refusal(session, s3) == "manages_upstreams"
    with pytest.raises(up.Invalid, match="already manages"):
        do_preview(session, s3)
    assert FakeAG.writes == []


def test_refused_without_unbound_for_a_non_managed_unbound_and_without_the_agent_capability(session, zone):
    a = _agent(session, zone, "h4", "10.0.0.24")
    s = make_server(session, "none", zone, a)
    assert up.refusal(session, s) == "no_unbound"
    for state_name in ("observed_only", "adopted_fragment", "discovered_unmanaged"):
        _managed(session, s, state=state_name, managed=False)
        assert up.refusal(session, s) == "not_managed"
    with pytest.raises(up.Invalid, match="not installed by AdGuard Admin"):
        do_preview(session, s)
    a5 = _agent(session, zone, "h5", "10.0.0.25", caps=())
    s5 = make_server(session, "oldagent", zone, a5)
    _managed(session, s5)
    assert up.refusal(session, s5) == "no_proof_capability"


# =========================================================================== finding 1: a fresh proof, never a cached report
def test_the_cached_report_is_never_consulted_the_host_is_asked_at_preview_and_again_at_apply(session, box):
    cfg = unbound.get_config(session, box.id)
    cfg.install = {**cfg.install, "agent": {"report": {"ready": False, "checked_at": "2020-01-01T00:00:00+00:00", "dns_checked": False}}}   # stale, failing cache
    session.add(cfg)
    session.commit()
    pv = do_preview(session, box)                              # succeeds: the cache does not matter
    assert Host.calls == 1
    run(up.apply(session, box, pv["hash"], "t"))
    assert Host.calls == 2 and FakeAG.lists[box.id][-1] == MINE


@pytest.mark.parametrize("check", list(up.REQUIRED_CHECKS))
def test_every_required_check_must_have_passed_now(session, box, check):
    for status in ("failed", "not_checked"):
        Host.proof = mark(good_proof(), check, status)
        with pytest.raises(up.Invalid, match="not proved ready"):
            do_preview(session, box)
    p = good_proof()
    p["verification"]["checks"] = [c for c in p["verification"]["checks"] if c["id"] != check]
    Host.proof = p
    with pytest.raises(up.Invalid, match="not proved ready"):
        do_preview(session, box)
    assert FakeAG.writes == []


@pytest.mark.parametrize("change", [
    lambda p: p["verification"].update(ready=False),
    lambda p: p["verification"].update(dns_checked=False),
    lambda p: p["verification"].update(unsafe="udp 0.0.0.0:53"),
    lambda p: p["verification"].pop("checks"),
    lambda p: p.update(verification=None),
    lambda p: p["verification"]["checks"].append({"id": "extra", "status": "failed"}),
    lambda p: p.update(listeners=[x for x in p["listeners"] if x["proto"] != "tcp"]),
    lambda p: p.update(listeners=[]),
    lambda p: p["verification"].update(checked_at="2020-01-01T00:00:00Z"),
])
def test_a_proof_that_is_not_all_clear_refuses(session, box, change):
    p = good_proof()
    change(p)
    Host.proof = p
    with pytest.raises(up.Invalid, match="not proved ready"):
        do_preview(session, box)
    assert FakeAG.writes == []


def test_the_port_must_be_a_socket_the_host_just_listed(session, box):
    with pytest.raises(up.Invalid, match="not listening on tcp 127.0.0.1:5353"):
        do_preview(session, box, port=5353)
    Host.proof = good_proof(ipv6=False)
    with pytest.raises(up.Invalid, match=r"not listening on tcp ::1:5335"):
        do_preview(session, box, ipv6=True)
    Host.proof = good_proof(ipv6=True)
    assert do_preview(session, box, ipv6=True)["entries"] == [MINE, "[::1]:5335"]


def test_an_unreachable_agent_or_a_missing_proof_changes_nothing(session, box):
    Host.proof = AgentError("timed out")
    with pytest.raises(up.Invalid, match="could not prove"):
        do_preview(session, box)
    assert FakeAG.writes == [] and state(session, box).get("operation") is None


def test_the_proof_must_still_hold_at_apply_time(session, box):
    pv = do_preview(session, box)
    Host.proof = mark(good_proof(), "dnssec_valid")
    with pytest.raises(up.Invalid, match="no longer proved ready"):
        run(up.apply(session, box, pv["hash"], "t"))
    assert FakeAG.writes == [] and state(session, box).get("operation") is None       # refused before any operation was started
    Host.proof = AgentError("down")
    with pytest.raises(up.Invalid, match="could not prove"):
        run(up.apply(session, box, pv["hash"], "t"))
    assert FakeAG.writes == []


def test_a_configuration_that_changed_after_the_preview_is_stale(session, box):
    pv = do_preview(session, box)
    p = good_proof()
    p["zones"]["config_sha256"] = "d" * 64
    Host.proof = p
    with pytest.raises(up.Stale, match="configuration changed"):
        run(up.apply(session, box, pv["hash"], "t"))
    assert FakeAG.writes == []


# =========================================================================== finding 2: loop prevention rests on evidence
def zone(kind="forward", name=".", addrs=(), hosts=(), tls=False):
    return {"kind": kind, "name": name, "file": "/etc/unbound/unbound.conf.d/x.conf", "addrs": list(addrs), "hosts": list(hosts), "tls": tls}


def with_zones(*zones, **over):
    p = good_proof()
    p["zones"].update(zones=list(zones), **over)
    Host.proof = p


def test_no_acknowledgement_exists_and_clean_evidence_is_what_allows_the_change(session, box):
    pv = do_preview(session, box)
    assert pv["proof"]["forwarding"] == [] and pv["proof"]["config_sha256"] == "c" * 64
    assert "acknowledge_loop_check" not in pv


@pytest.mark.parametrize("zones", [
    {"complete": False, "issues": ["/etc/unbound/x.conf: not read (contains_key_material_ignored)"]},
    {"config_valid": False},
])
def test_incomplete_evidence_is_no_evidence(session, box, zones):
    p = good_proof()
    p["zones"].update(zones)
    Host.proof = p
    with pytest.raises(up.Invalid, match="cannot be ruled out|cannot rule"):
        do_preview(session, box)
    p["zones"] = None
    with pytest.raises(up.Invalid, match="cannot be ruled out"):
        do_preview(session, box)
    assert FakeAG.writes == []


@pytest.mark.parametrize("target,why", [
    ("127.0.0.1@53", "loop"),                     # loopback on AdGuard Home's own port
    ("10.0.0.11", "loop"),                        # this server's own address
    ("10.0.0.11@53#dns.lan", "loop"),
    ("10.0.0.12", "loop"),                        # another AdGuard Home of the fleet
])
def test_a_forward_to_an_adguard_home_of_the_fleet_is_a_loop(session, zone, box, target, why):
    a2 = _agent(session, zone, "other", "10.0.0.12")
    make_server(session, "dns-b", zone, a2)
    with_zones(zone_("forward", ".", [target]))
    with pytest.raises(up.Invalid, match="That is a loop"):
        do_preview(session, box)


def zone_(kind="forward", name=".", addrs=(), hosts=(), tls=False):
    return zone(kind, name, addrs, hosts, tls)


def test_stub_zones_count_too(session, box):
    with_zones(zone_("stub", "corp.lan", ["10.0.0.11@53"]))
    with pytest.raises(up.Invalid, match="stub-zone"):
        do_preview(session, box)


@pytest.mark.parametrize("zones,match", [
    ([{"kind": "forward", "name": ".", "addrs": [], "hosts": ["resolver.lan"]}], "host name"),
    ([{"kind": "forward", "name": ".", "addrs": ["not-an-ip"], "hosts": []}], "cannot be read"),
    ([{"kind": "forward", "name": ".", "addrs": ["10.0.0.9@99999"], "hosts": []}], "cannot be read"),
])
def test_what_cannot_be_read_or_resolved_is_refused(session, box, zones, match):
    p = good_proof()
    p["zones"]["zones"] = zones
    Host.proof = p
    with pytest.raises(up.Invalid, match=match):
        do_preview(session, box)


def test_views_are_refused(session, box):
    with_zones(views=1)
    with pytest.raises(up.Invalid, match="views"):
        do_preview(session, box)


def test_a_forward_to_an_ordinary_upstream_is_not_a_loop_and_is_shown(session, box):
    with_zones(zone_("forward", ".", ["9.9.9.9@853#dns.quad9.net"], tls=True), zone_("forward", "lab.lan", ["127.0.0.1@5353"]))
    pv = do_preview(session, box)
    rows = pv["proof"]["forwarding"]
    assert [r["verdict"] for r in rows] == ["ok", "ok"] and rows[0]["targets"] == ["9.9.9.9:853"]


def test_pointing_adguard_at_its_own_listener_is_refused_before_the_host_is_asked(session, box):
    FakeAG.status_answer = {"dns_port": 5335, "dns_addresses": ["127.0.0.1"]}
    with pytest.raises(up.Invalid, match="own DNS listener"):
        do_preview(session, box)
    assert Host.calls == 0


# =========================================================================== add / replace / restore
def test_add_appends_one_entry_and_nothing_else_changes(session, box):
    pv, out = preview_apply(session, box)
    assert pv["added"] == [MINE] and pv["removed"] == [] and pv["after"] == OPERATOR_LIST + [MINE]
    assert FakeAG.writes == [(box.id, {"upstream_dns": OPERATOR_LIST + [MINE]})]
    assert FakeAG.tests == [[MINE]]
    st = state(session, box)
    assert st["mode"] == "add" and st["entries"] == [MINE] and st["previous"] == OPERATOR_LIST and "preview" not in st
    assert st["operation"]["state"] == "applied" and out["verified"]


def test_an_operator_entry_equal_to_the_target_is_not_taken_over_and_add_twice_is_refused(session, box):
    FakeAG.lists[box.id] = OPERATOR_LIST + [MINE]
    with pytest.raises(up.Invalid, match="operator entry"):
        do_preview(session, box)
    FakeAG.lists[box.id] = list(OPERATOR_LIST)
    preview_apply(session, box)
    with pytest.raises(up.Invalid, match="already integrated"):
        do_preview(session, box)


def test_replace_needs_a_confirmation_that_is_part_of_the_hash(session, box):
    with pytest.raises(up.Invalid, match="Confirm the replacement"):
        do_preview(session, box, action="replace")
    pv = do_preview(session, box, action="replace", confirm=True)
    assert pv["after"] == [MINE] and pv["removed"] == OPERATOR_LIST and any("removed" in w for w in pv["warnings"])
    assert do_preview(session, box)["hash"] != pv["hash"]


def test_replace_then_restore_returns_the_exact_previous_list(session, box):
    preview_apply(session, box, action="replace", confirm=True)
    assert FakeAG.lists[box.id] == [MINE]
    pv, _ = preview_apply(session, box, action="restore", port=None)
    assert FakeAG.lists[box.id] == OPERATOR_LIST and pv["after"] == OPERATOR_LIST
    st = state(session, box)
    assert st.get("mode", "off") == "off" and st["entries"] == [] and st["previous"] is None


def test_restore_after_add_removes_only_our_entry(session, box):
    preview_apply(session, box)
    pv, _ = preview_apply(session, box, action="restore", port=None)
    assert FakeAG.lists[box.id] == OPERATOR_LIST and pv["removed"] == [MINE]


# =========================================================================== finding 5: edits survive every transition
def test_restore_keeps_edits_the_operator_made_after_a_replace(session, box):
    preview_apply(session, box, action="replace", confirm=True)
    FakeAG.lists[box.id] = [MINE, "tls://later.example.net"]
    pv = do_preview(session, box, action="restore", port=None)
    assert pv["after"] == ["tls://later.example.net"] + OPERATOR_LIST and pv["warnings"]
    run(up.apply(session, box, pv["hash"], "t"))
    assert FakeAG.lists[box.id] == ["tls://later.example.net"] + OPERATOR_LIST


def test_restore_keeps_edits_the_operator_made_after_an_add(session, box):
    preview_apply(session, box)
    FakeAG.lists[box.id] = OPERATOR_LIST + [MINE, "tls://later.example.net"]
    assert do_preview(session, box, action="restore", port=None)["after"] == OPERATOR_LIST + ["tls://later.example.net"]


def test_edits_made_between_an_add_and_a_replace_come_back_on_restore(session, box):
    preview_apply(session, box)
    FakeAG.lists[box.id] = OPERATOR_LIST + [MINE, "tls://between.example.net"]
    pv = do_preview(session, box, action="replace", confirm=True)
    assert "tls://between.example.net" in pv["removed"]
    run(up.apply(session, box, pv["hash"], "t"))
    assert state(session, box)["previous"] == OPERATOR_LIST + ["tls://between.example.net"]
    preview_apply(session, box, action="restore", port=None)
    assert FakeAG.lists[box.id] == OPERATOR_LIST + ["tls://between.example.net"]


def test_withdrawal_needs_neither_a_ready_unbound_nor_an_unbound_nor_an_enabled_server(session, box):
    preview_apply(session, box)
    Host.proof = AgentError("unbound is gone")
    cfg = unbound.get_config(session, box.id)
    cfg.state, cfg.managed = "not_installed", False                      # Unbound disappeared
    session.add(cfg)
    box.enabled = False
    session.add(box)
    session.commit()
    calls = Host.calls
    assert run(up.view(session, box))["can_restore"] is True
    pv, _ = preview_apply(session, box, action="restore", port=None)
    assert FakeAG.lists[box.id] == OPERATOR_LIST and Host.calls == calls          # the host was never asked


def test_withdrawal_is_refused_only_when_the_manager_owns_the_whole_list(session, box):
    preview_apply(session, box)
    box.manage_upstreams = True
    session.add(box)
    session.commit()
    with pytest.raises(up.Invalid, match="next sync"):
        do_preview(session, box, action="restore", port=None)


def test_withdrawing_when_the_operator_already_removed_the_entry_only_clears_the_record(session, box):
    preview_apply(session, box)
    FakeAG.lists[box.id] = list(OPERATOR_LIST)
    writes = len(FakeAG.writes)
    pv, out = preview_apply(session, box, action="restore", port=None)
    assert pv["noop"] and any("only clears" in w for w in pv["warnings"])
    assert len(FakeAG.writes) == writes and state(session, box).get("mode", "off") == "off"


def test_restore_that_would_leave_no_upstream_is_refused_and_nothing_to_restore_is_said(session, box):
    with pytest.raises(up.Invalid, match="nothing to restore"):
        do_preview(session, box, action="restore", port=None)
    FakeAG.lists[box.id] = [MINE]
    set_state(session, box, mode="add", entries=[MINE], previous=[], applied_list=[MINE])
    with pytest.raises(up.Invalid, match="no upstream"):
        do_preview(session, box, action="restore", port=None)
    assert FakeAG.writes == []


# =========================================================================== finding 6: file-based upstreams, per-endpoint results
def test_file_based_upstreams_are_refused_at_preview_at_apply_and_for_restore(session, box):
    FakeAG.files[box.id] = "/etc/adguard/upstreams.txt"
    with pytest.raises(up.Invalid, match="takes its upstreams from a file"):
        do_preview(session, box)
    FakeAG.files[box.id] = ""
    pv = do_preview(session, box)
    FakeAG.files[box.id] = "/etc/adguard/upstreams.txt"
    with pytest.raises(up.Invalid, match="takes its upstreams from a file"):
        run(up.apply(session, box, pv["hash"], "t"))
    assert FakeAG.writes == [] and state(session, box)["operation"]["state"] == "failed"
    assert "file_based" in {o["code"] for o in run(up.view(session, box))["observations"]}
    FakeAG.files[box.id] = ""
    preview_apply(session, box)
    FakeAG.files[box.id] = "/etc/adguard/upstreams.txt"
    with pytest.raises(up.Invalid, match="takes its upstreams from a file"):
        do_preview(session, box, action="restore", port=None)


@pytest.mark.parametrize("answer", [{}, {"other": "OK"}, {MINE: "dial udp: i/o timeout"}, {MINE: ""}, {MINE: None}, [], "OK"])
def test_every_new_endpoint_needs_an_ok_by_name(session, box, answer):
    pv = do_preview(session, box)
    FakeAG.test_answer = answer
    with pytest.raises(up.Invalid, match="did not answer OK"):
        run(up.apply(session, box, pv["hash"], "t"))
    assert FakeAG.writes == [] and state(session, box)["operation"]["state"] == "failed"


def test_one_failing_endpoint_of_two_refuses_the_whole_change(session, box):
    Host.proof = good_proof(ipv6=True)
    pv = do_preview(session, box, ipv6=True)
    FakeAG.test_answer = {MINE: "OK", "[::1]:5335": "refused"}
    with pytest.raises(up.Invalid, match=r"\[::1\]:5335: refused"):
        run(up.apply(session, box, pv["hash"], "t"))
    FakeAG.test_answer = {MINE: "OK"}                                   # the second one is missing altogether
    with pytest.raises(up.Stale):                                       # (the first failure used the preview up)
        run(up.apply(session, box, pv["hash"], "t"))
    pv = do_preview(session, box, ipv6=True)
    with pytest.raises(up.Invalid, match="no result"):
        run(up.apply(session, box, pv["hash"], "t"))
    assert FakeAG.writes == []


# =========================================================================== finding 3: the operation record
def test_the_operation_is_recorded_before_adguard_home_is_touched_and_before_the_write(session, box):
    pv = do_preview(session, box)
    FakeAG.reads = 0
    seen = []
    FakeAG.on_first_read = lambda: seen.append(("first_read", state(session, box)["operation"]["state"]))
    FakeAG.on_write = lambda: seen.append(("write", state(session, box)["operation"]["state"]))
    run(up.apply(session, box, pv["hash"], "t"))
    assert seen == [("first_read", "started"), ("write", "writing")]
    op = state(session, box)["operation"]
    assert op["state"] == "applied" and op["before"] == OPERATOR_LIST and op["after"] == OPERATOR_LIST + [MINE] and op["id"]


def test_a_lost_answer_for_a_write_that_landed_is_settled_by_reading_and_never_sent_again(session, box):
    pv = do_preview(session, box)
    FakeAG.write_error, FakeAG.write_lands = TimeoutError("read timed out"), True
    out = run(up.apply(session, box, pv["hash"], "t"))
    assert out["applied"] and len(FakeAG.writes) == 1
    st = state(session, box)
    assert st["mode"] == "add" and st["operation"]["state"] == "applied" and "reading" in st["operation"]["note"]


def test_a_lost_answer_for_a_write_that_did_not_land_is_reported_and_never_sent_again(session, box):
    pv = do_preview(session, box)
    FakeAG.write_error, FakeAG.write_lands = TimeoutError("read timed out"), False
    with pytest.raises(up.Invalid, match="not confirmed"):
        run(up.apply(session, box, pv["hash"], "t"))
    assert len(FakeAG.writes) == 1 and FakeAG.lists[box.id] == OPERATOR_LIST
    st = state(session, box)
    # C5-R2: an unchanged list after a lost answer is NOT proof that the write failed; the operation stays open
    assert st.get("mode", "off") == "off" and st["operation"]["state"] == "ambiguous" and st["operation"]["quiet"]["reads"] == 1
    with pytest.raises(up.Invalid, match="still being settled"):
        do_preview(session, box)
    assert len(FakeAG.writes) == 1


def test_an_unreadable_adguard_home_after_a_lost_answer_leaves_the_operation_open_and_blocks_new_changes(session, box):
    pv = do_preview(session, box)
    FakeAG.write_error, FakeAG.write_lands = TimeoutError("read timed out"), True
    FakeAG.read_fail_after_writes = True
    with pytest.raises(up.Invalid, match="not confirmed"):
        run(up.apply(session, box, pv["hash"], "t"))
    assert state(session, box)["operation"]["state"] == "ambiguous"
    with pytest.raises(up.Invalid, match="still being settled"):
        do_preview(session, box)
    FakeAG.read_fail_after_writes = False                                    # AdGuard Home answers again: a read settles it
    assert run(up.reconcile(session, box)) is None
    st = state(session, box)
    assert st["operation"]["state"] == "applied" and st["mode"] == "add" and len(FakeAG.writes) == 1


def old(session, box, seconds=600):
    st = state(session, box)
    op = dict(st["operation"])
    op["updated_at"] = op["started_at"] = (utcnow() - timedelta(seconds=seconds)).isoformat()
    set_state(session, box, operation=op)


@pytest.mark.parametrize("op_state", ["started", "writing"])
@pytest.mark.parametrize("what,outcome,mode", [("after", "applied", "add"), ("other", "diverged", "off")])
def test_after_a_manager_restart_an_open_operation_is_settled_by_reading_only(session, box, op_state, what, outcome, mode):
    pv = do_preview(session, box)
    claimed = {}
    FakeAG.on_write = lambda: (_ for _ in ()).throw(SystemExit)          # the manager "dies" at the write
    with pytest.raises(SystemExit):
        run(up.apply(session, box, pv["hash"], "t"))
    FakeAG.on_write = None
    set_state(session, box, operation={**state(session, box)["operation"], "state": op_state})
    FakeAG.lists[box.id] = {"after": OPERATOR_LIST + [MINE], "before": list(OPERATOR_LIST), "other": ["tls://x.example.net"]}[what]
    writes = len(FakeAG.writes)
    old(session, box)
    assert run(up.reconcile(session, box)) is None
    st = state(session, box)
    assert st["operation"]["state"] == outcome and st.get("mode", "off") == mode
    assert len(FakeAG.writes) == writes                                        # reading only
    assert FakeAG.lists[box.id] == {"after": OPERATOR_LIST + [MINE], "before": OPERATOR_LIST, "other": ["tls://x.example.net"]}[what]
    del claimed


def test_after_a_restart_a_never_written_operation_fails_at_once_but_a_possibly_written_one_waits(session, box):
    """C5-R2: `started` means nothing was ever sent, so an unchanged list is conclusive. `writing` means a request may be on its way."""
    for op_state, expect_open in (("started", False), ("writing", True)):
        FakeAG.reset()
        set_state(session, box, mode="off", operation=None, preview=None)
        pv = do_preview(session, box)
        FakeAG.on_write = lambda: (_ for _ in ()).throw(SystemExit)
        with pytest.raises(SystemExit):
            run(up.apply(session, box, pv["hash"], "t"))
        FakeAG.on_write = None
        FakeAG.lists[box.id] = list(OPERATOR_LIST)
        set_state(session, box, operation={**state(session, box)["operation"], "state": op_state})
        old(session, box)
        left = run(up.reconcile(session, box))
        assert (left is not None) == expect_open and len(FakeAG.writes) == 1
        assert state(session, box)["operation"]["state"] == ("ambiguous" if expect_open else "failed")


def test_an_operation_younger_than_its_lease_is_left_alone_and_blocks_a_second_change(session, box):
    pv = do_preview(session, box)
    FakeAG.on_write = lambda: (_ for _ in ()).throw(SystemExit)
    with pytest.raises(SystemExit):
        run(up.apply(session, box, pv["hash"], "t"))
    FakeAG.on_write = None
    assert run(up.reconcile(session, box))["state"] == "writing"
    with pytest.raises(up.Invalid, match="still being settled"):
        do_preview(session, box)
    assert len(FakeAG.writes) == 1


def test_the_periodic_hook_settles_open_operations(session, box):
    pv = do_preview(session, box)
    FakeAG.write_error, FakeAG.write_lands, FakeAG.read_fail_after_writes = TimeoutError("x"), True, True
    with pytest.raises(up.Invalid):
        run(up.apply(session, box, pv["hash"], "t"))
    FakeAG.read_fail_after_writes = False
    run(up.reconcile_agent(session, box.agent_id))
    assert state(session, box)["operation"]["state"] == "applied"


# =========================================================================== finding 4: revalidation, concurrency, no blind rollback
def test_a_changed_adguard_list_after_the_preview_is_stale_and_nothing_is_written(session, box):
    pv = do_preview(session, box)
    FakeAG.lists[box.id] = OPERATOR_LIST + ["1.1.1.1"]
    with pytest.raises(up.Stale, match="changed after the preview"):
        run(up.apply(session, box, pv["hash"], "t"))
    assert FakeAG.writes == [] and state(session, box)["operation"]["state"] == "failed"


def test_the_list_is_read_again_immediately_before_the_write(session, box):
    pv = do_preview(session, box)
    FakeAG.on_test = lambda: FakeAG.lists.__setitem__(box.id, OPERATOR_LIST + ["tls://during-the-test.example.net"])
    with pytest.raises(up.Stale, match="just before the write"):
        run(up.apply(session, box, pv["hash"], "t"))
    assert FakeAG.writes == [] and FakeAG.lists[box.id][-1] == "tls://during-the-test.example.net"


def test_a_failed_read_back_never_writes_the_previous_list_over_what_is_there(session, box):
    pv = do_preview(session, box)
    FakeAG.keep_write = False                                                   # AdGuard Home does not keep what it was sent
    with pytest.raises(up.Invalid, match="did not take effect"):
        run(up.apply(session, box, pv["hash"], "t"))
    assert len(FakeAG.writes) == 1 and state(session, box)["operation"]["state"] == "failed" and state(session, box).get("mode", "off") == "off"


def test_an_operator_edit_that_lands_after_our_write_is_never_overwritten(session, box):
    pv = do_preview(session, box)
    FakeAG.after_write = lambda sid: FakeAG.lists.__setitem__(sid, ["tls://operator.example.net"])
    with pytest.raises(up.Invalid, match="never written over"):
        run(up.apply(session, box, pv["hash"], "t"))
    assert len(FakeAG.writes) == 1 and FakeAG.lists[box.id] == ["tls://operator.example.net"]
    st = state(session, box)
    assert st["operation"]["state"] == "diverged" and st.get("mode", "off") == "off"


def test_a_list_that_keeps_our_entry_but_not_exactly_is_recorded_as_applied_unverified(session, box):
    pv = do_preview(session, box)
    FakeAG.after_write = lambda sid: FakeAG.lists.__setitem__(sid, OPERATOR_LIST + [MINE, "tls://x.example.net"])
    out = run(up.apply(session, box, pv["hash"], "t"))
    assert out["verified"] is False and state(session, box)["operation"]["state"] == "applied_unverified" and state(session, box)["mode"] == "add"
    assert state(session, box)["applied_list"] == OPERATOR_LIST + [MINE, "tls://x.example.net"]


def test_a_second_apply_of_the_same_preview_cannot_run_and_a_cancel_during_an_apply_finds_nothing(session, box):
    pv = do_preview(session, box)
    results = []

    def during():                                                        # a cancel arrives while the apply is between its test and its write
        try:
            up.cancel_preview(session, box, pv["hash"], "t")
            results.append("cancelled")
        except up.Invalid as exc:
            results.append(str(exc)[:40])

    FakeAG.on_test = during
    run(up.apply(session, box, pv["hash"], "t"))
    assert len(results) == 1 and results[0].startswith("That preview is not the current one")          # the apply had already taken the preview
    with pytest.raises(up.Stale):
        run(up.apply(session, box, pv["hash"], "t"))                    # and a second apply of it finds nothing
    assert len(FakeAG.writes) == 1 and state(session, box)["operation"]["state"] == "applied"


def test_the_document_is_changed_only_by_compare_and_set(session, box):
    from sqlmodel import Session
    from app.database import engine
    do_preview(session, box)
    with Session(engine) as other:                                       # a second request, holding the same read
        loser = up.Doc(other, box.id)
        winner = up.Doc(session, box.id)
        winner.state["history"] = []
        winner.save()                                                    # one writer wins
        assert winner.rev == loser.rev + 1
        loser.state["mode"] = "replace"
        with pytest.raises(up.Stale, match="same moment"):
            loser.save()                                                 # the other loses and changes nothing
    assert state(session, box).get("mode") is None


def test_preview_cancel_and_a_new_preview_follow_the_current_one(session, box):
    pv = do_preview(session, box)
    pv2 = do_preview(session, box, action="replace", confirm=True)
    with pytest.raises(up.Stale):
        run(up.apply(session, box, pv["hash"], "t"))                       # superseded
    assert up.cancel_preview(session, box, pv2["hash"], "t") == {"cancelled": True}
    with pytest.raises(up.Stale):
        run(up.apply(session, box, pv2["hash"], "t"))
    assert FakeAG.writes == []


def test_a_wrong_hash_an_old_preview_and_a_tampered_one_cannot_apply(session, box):
    pv = do_preview(session, box)
    with pytest.raises(up.Stale):
        run(up.apply(session, box, "0" * 64, "t"))
    st = state(session, box)
    body = dict(st["preview"]["_body"])
    body["after"] = ["8.8.8.8"]
    set_state(session, box, preview={**st["preview"], "_body": body})
    with pytest.raises(up.Stale, match="does not match its hash"):
        run(up.apply(session, box, pv["hash"], "t"))
    set_state(session, box, preview={**st["preview"], "created_at": (utcnow() - timedelta(minutes=31)).isoformat()})
    with pytest.raises(up.Stale, match="30 minutes"):
        run(up.apply(session, box, pv["hash"], "t"))
    assert FakeAG.writes == []


def test_an_unreadable_adguard_home_changes_nothing(session, box):
    FakeAG.read_error = AdGuardError("connection refused")
    with pytest.raises(up.Invalid, match="could not be read"):
        do_preview(session, box)
    assert FakeAG.writes == [] and Host.calls == 0


# =========================================================================== no silent failover
def test_when_unbound_fails_later_the_manager_reports_and_changes_nothing(session, box):
    preview_apply(session, box)
    written = len(FakeAG.writes)
    cfg = unbound.get_config(session, box.id)
    cfg.install = {**cfg.install, "agent": {"report": {"ready": False, "checked_at": utcnow().isoformat(), "dns_checked": True}}}
    session.add(cfg)
    session.commit()
    v = run(up.view(session, box))
    assert "unbound_not_ready" in {o["code"] for o in v["observations"]} and v["can_restore"] is True
    assert len(FakeAG.writes) == written


def test_an_entry_removed_by_the_operator_and_later_edits_are_reported_not_repaired(session, box):
    preview_apply(session, box)
    FakeAG.lists[box.id] = FakeAG.lists[box.id] + ["tls://x.example.net"]
    assert "edited_since" in {o["code"] for o in run(up.view(session, box))["observations"]}
    FakeAG.lists[box.id] = list(OPERATOR_LIST)
    written = len(FakeAG.writes)
    assert "entries_missing" in {o["code"] for o in run(up.view(session, box))["observations"]} and len(FakeAG.writes) == written


# =========================================================================== API
def test_the_routes_are_admin_only_audited_and_map_refusals_to_409(client, session, box, admin_headers, viewer_headers):
    base = f"/api/servers/{box.id}/unbound/upstream"
    assert client.get(base, headers=viewer_headers).status_code == 200
    body = {"action": "add", "port": 5335}
    assert client.post(base + "/preview", json=body, headers=viewer_headers).status_code == 403
    FakeAG.files[box.id] = "/x"
    r = client.post(base + "/preview", json=body, headers=admin_headers)
    assert r.status_code == 409 and "file" in r.json()["detail"]
    FakeAG.files[box.id] = ""
    r = client.post(base + "/preview", json=body, headers=admin_headers)
    assert r.status_code == 200
    h = r.json()["hash"]
    assert client.post(base + "/apply", json={"preview_hash": h}, headers=viewer_headers).status_code == 403
    assert client.post(base + "/preview/cancel", json={"preview_hash": h}, headers=viewer_headers).status_code == 403
    assert FakeAG.writes == []
    r = client.post(base + "/apply", json={"preview_hash": h}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["mode"] == "add"
    assert client.post(base + "/apply", json={"preview_hash": h}, headers=admin_headers).status_code == 409
    actions = [a.action for a in session.exec(select(AuditEntry)).all()]
    assert {"unbound.upstream.preview", "unbound.upstream.add", "unbound.upstream.refused"} <= set(actions)
    r = client.post(base + "/preview", json={"action": "restore"}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["after"] == OPERATOR_LIST
    r = client.post(base + "/preview/cancel", json={"preview_hash": r.json()["hash"]}, headers=admin_headers)
    assert r.status_code == 200 and r.json() == {"cancelled": True}
    assert "operation" in client.get(base, headers=viewer_headers).json()


def test_validate_request_bounds():
    for bad in (("explode", 5335), ("add", 80), ("add", None)):
        with pytest.raises(up.Invalid):
            up.validate_request(bad[0], bad[1], False, False)
    assert up.validate_request("restore", None, True, True) == {"action": "restore", "port": None, "ipv6": False, "confirm_replace": False}


def test_the_integration_never_sends_anything_but_the_upstream_list(session, box):
    preview_apply(session, box)
    preview_apply(session, box, action="restore", port=None)
    assert all(set(w[1]) == {"upstream_dns"} for w in FakeAG.writes)


def test_the_real_agent_call_maps_a_failure_to_a_refusal_and_never_asks_an_agent_without_the_capability(session, zone, box, monkeypatch):
    from app.agent_client import AgentClient

    async def boom(self):
        raise AgentError("GET /v1/unbound/upstream-proof -> HTTP 409: there is no ready managed Unbound installation on this host", 409)

    monkeypatch.setattr(AgentClient, "unbound_upstream_proof", boom)
    with pytest.raises(up.Invalid, match="could not prove Unbound ready"):
        run(ORIGINAL_FETCH(session, box))

    async def odd(self):
        return ["not", "a", "document"]

    monkeypatch.setattr(AgentClient, "unbound_upstream_proof", odd)
    with pytest.raises(up.Invalid, match="not understood"):
        run(ORIGINAL_FETCH(session, box))

    async def never(self):
        raise AssertionError("asked an agent that does not list the capability")

    a = _agent(session, zone, "old", "10.0.0.31", caps=("resolver.unbound.config.v1",))
    s = make_server(session, "old-dns", zone, a)
    _managed(session, s)
    monkeypatch.setattr(AgentClient, "unbound_upstream_proof", never)
    with pytest.raises(up.Invalid, match="update the agent"):
        run(ORIGINAL_FETCH(session, s))


# =========================================================================== C5-R2
# Correction 3: the document is changed only by compare-and-set at the revision read BEFORE the first await. Two sessions on the same database,
# the second running in its own thread with its own event loop, act while the first is waiting for AdGuard Home or the agent.
import threading  # noqa: E402

from sqlmodel import Session  # noqa: E402


def concurrently(fn):
    """Run fn(session, server) in another thread with its own session, as a second request of the manager would, and return its result or exception."""
    from app.database import engine
    out: dict = {}

    def target():
        try:
            with Session(engine) as other:
                srv = other.get(type(box_server[0]), box_server[0].id)
                out["value"] = fn(other, srv)
        except BaseException as exc:  # noqa: BLE001
            out["error"] = exc
    t = threading.Thread(target=target)
    t.start()
    t.join(30)
    assert not t.is_alive(), "the competing request hung"
    if "error" in out:
        raise out["error"]
    return out.get("value")


box_server: list = []


@pytest.fixture(autouse=True)
def _remember_box(request):
    box_server.clear()
    if "box" in request.fixturenames:
        box_server.append(request.getfixturevalue("box"))
    yield


def _other_call(coro_fn):
    return lambda other, srv: asyncio.run(coro_fn(other, srv))


def test_a_delayed_preview_loses_to_a_concurrent_preview(session, box):
    seen = {}

    def during():
        FakeAG.on_status = None
        seen["p2"] = concurrently(_other_call(lambda o, s: up.preview(o, s, req(action="replace", confirm=True), "other")))
    FakeAG.on_status = during
    with pytest.raises(up.Stale, match="same moment"):
        do_preview(session, box)                                 # the first preview waited on AdGuard Home and the other one got in
    st = state(session, box)
    assert st["preview"]["hash"] == seen["p2"]["hash"] and st["preview"]["action"] == "replace"
    assert FakeAG.writes == []


def test_a_delayed_preview_cannot_resurrect_a_state_that_an_apply_already_moved_on(session, box):
    pv = do_preview(session, box)
    done = {}

    def during():
        Host.on_call = None
        done["applied"] = concurrently(_other_call(lambda o, s: up.apply(o, s, pv["hash"], "other")))
    Host.on_call = during                                        # a second preview waits for the agent; meanwhile the first one is applied
    with pytest.raises(up.Invalid):
        run(up.preview(session, box, req(action="add", port=5336), "t"))
    assert done["applied"]["applied"] is True
    st = state(session, box)
    assert st["mode"] == "add" and st["operation"]["state"] == "applied" and st.get("preview") is None
    assert len(FakeAG.writes) == 1


def test_a_delayed_apply_loses_to_a_concurrent_cancel_and_sends_nothing(session, box):
    pv = do_preview(session, box)
    seen = {}

    def during():
        Host.on_call = None
        seen["c"] = concurrently(lambda o, s: up.cancel_preview(o, s, pv["hash"], "other"))
    Host.on_call = during
    with pytest.raises(up.Stale, match="same moment"):
        run(up.apply(session, box, pv["hash"], "t"))
    assert seen["c"] == {"cancelled": True}
    assert FakeAG.writes == [] and FakeAG.tests == []
    st = state(session, box)
    assert st.get("operation") is None and st.get("preview") is None and st.get("mode", "off") == "off"


def test_two_concurrent_applies_of_one_preview_write_once(session, box):
    pv = do_preview(session, box)
    seen = {}

    def during():
        Host.on_call = None
        seen["second"] = concurrently(_other_call(lambda o, s: up.apply(o, s, pv["hash"], "other")))
    Host.on_call = during
    with pytest.raises(up.Stale):
        run(up.apply(session, box, pv["hash"], "t"))             # the first was waiting for the agent; the second finished meanwhile
    assert seen["second"]["applied"] is True
    assert len(FakeAG.writes) == 1 and state(session, box)["mode"] == "add"


def test_a_delayed_cancel_cannot_erase_an_operation_record(session, box):
    pv = do_preview(session, box)
    real_save = up.Doc.save
    armed = {"on": True}

    def save(self):
        if armed["on"]:
            armed["on"] = False
            concurrently(_other_call(lambda o, s: up.apply(o, s, pv["hash"], "other")))    # the apply wins while the cancel is between read and save
        return real_save(self)
    up.Doc.save = save
    try:
        with pytest.raises(up.Stale, match="same moment"):
            up.cancel_preview(session, box, pv["hash"], "t")
    finally:
        up.Doc.save = real_save
    st = state(session, box)
    assert st["operation"]["state"] == "applied" and st["mode"] == "add"       # the cancel's stale copy (no operation) was not written


def test_a_discovery_touching_the_row_is_not_a_conflict(session, box):
    pv = do_preview(session, box)

    def during():
        Host.on_call = None
        from app.database import engine
        with Session(engine) as other:                           # what every discovery and the other Unbound features do
            cfg = unbound.get_config(other, box.id)
            cfg.updated_at = utcnow()
            other.add(cfg)
            other.commit()
    Host.on_call = during
    assert run(up.apply(session, box, pv["hash"], "t"))["applied"] is True


def test_every_save_moves_the_revision_by_one_and_only_the_document_moves_it(session, box):
    def rev():
        session.expire_all()
        return unbound.get_config(session, box.id).upstream_rev
    r0 = rev()
    pv = do_preview(session, box)
    assert rev() == r0 + 1
    up.cancel_preview(session, box, pv["hash"], "t")
    assert rev() == r0 + 2
    cfg = unbound.get_config(session, box.id)
    cfg.updated_at = utcnow()
    session.add(cfg)
    session.commit()
    assert rev() == r0 + 2


# Correction 2: an unchanged list after a lost answer is not proof; recovery records survive; a file-based list settles nothing.
def age_quiet(session, box, seconds=400):
    st = state(session, box)
    op = dict(st["operation"])
    shift = (utcnow() - timedelta(seconds=seconds)).isoformat()
    op["started_at"], op["write_at"] = shift, shift
    q = dict(op.get("quiet") or {})
    if q:
        q["first"] = shift
    op["quiet"] = q
    op["updated_at"] = shift
    set_state(session, box, operation=op)


def lost_write(session, box, lands=False):
    pv = do_preview(session, box)
    FakeAG.write_error, FakeAG.write_lands = TimeoutError("read timed out"), lands
    with pytest.raises(up.Invalid, match="not confirmed"):
        run(up.apply(session, box, pv["hash"], "t"))
    FakeAG.write_error = None
    return pv


def test_an_unchanged_list_is_only_settled_as_failed_after_a_quiet_period_on_several_reads(session, box):
    lost_write(session, box)
    assert run(up.reconcile(session, box)) is not None                      # a second read, immediately: still not enough
    op = state(session, box)["operation"]
    assert op["state"] == "ambiguous" and op["quiet"]["reads"] == 2
    age_quiet(session, box, 400)                                            # long after the attempt and the reads are far apart
    assert run(up.reconcile(session, box)) is None
    st = state(session, box)
    assert st["operation"]["state"] == "failed" and st["operation"]["late_write_possible"] is True
    assert st["recovery"][-1]["kind"] == "late_write_possible" and st["recovery"][-1]["after"] == OPERATOR_LIST + [MINE]
    assert len(FakeAG.writes) == 1                                          # never sent again


def test_one_unchanged_read_long_after_the_attempt_is_still_not_enough(session, box):
    lost_write(session, box)
    age_quiet(session, box, 4000)
    op = dict(state(session, box)["operation"])
    op["quiet"] = {}
    set_state(session, box, operation=op)
    assert run(up.reconcile(session, box)) is not None                      # the first read of the quiet period: only one
    assert state(session, box)["operation"]["state"] == "ambiguous"


def test_a_write_that_arrives_while_the_list_was_unchanged_is_applied_not_failed(session, box):
    lost_write(session, box)
    FakeAG.lists[box.id] = OPERATOR_LIST + [MINE]                           # it arrived late, before the operation was given up on
    assert run(up.reconcile(session, box)) is None
    st = state(session, box)
    assert st["operation"]["state"] == "applied" and st["mode"] == "add"


def test_a_write_that_arrives_after_it_was_recorded_as_failed_is_noticed_and_the_record_follows(session, box):
    lost_write(session, box)
    run(up.reconcile(session, box))
    age_quiet(session, box, 400)
    assert run(up.reconcile(session, box)) is None and state(session, box)["operation"]["state"] == "failed"
    FakeAG.lists[box.id] = OPERATOR_LIST + [MINE]                           # very late
    v = run(up.view(session, box))
    st = state(session, box)
    assert v["mode"] == "add" and st["operation"]["state"] == "applied_unverified" and st["entries"] == [MINE]
    assert st["previous"] == OPERATOR_LIST and all(r["resolved_at"] for r in st["recovery"])
    assert len(FakeAG.writes) == 1


def test_a_diverged_outcome_keeps_a_recovery_record_that_later_operations_do_not_drop(session, box):
    pv = do_preview(session, box)
    FakeAG.after_write = lambda sid: FakeAG.lists.__setitem__(sid, ["tls://someone-else.example.net"])       # the operator changed it at that moment
    with pytest.raises(up.Invalid, match="recovery record"):
        run(up.apply(session, box, pv["hash"], "t"))
    FakeAG.after_write = None
    rec = state(session, box)["recovery"][-1]
    assert rec["kind"] == "diverged" and rec["before"] == OPERATOR_LIST and rec["after"] == OPERATOR_LIST + [MINE]
    assert rec["observed"] == ["tls://someone-else.example.net"] and rec["resolved_at"] is None
    FakeAG.lists[box.id] = list(OPERATOR_LIST)
    preview_apply(session, box)                                              # later operations replace the operation record ...
    st = state(session, box)
    assert st["operation"]["state"] == "applied" and [r["kind"] for r in st["recovery"]] == ["diverged"]      # ... but not the recovery one
    assert run(up.view(session, box))["recovery"][0]["kind"] == "diverged"


def test_an_incomplete_restore_is_kept_with_the_list_that_should_have_come_back(session, box):
    preview_apply(session, box, action="replace", confirm=True)
    pv = do_preview(session, box, action="restore")
    FakeAG.after_write = lambda sid: FakeAG.lists.__setitem__(sid, [OPERATOR_LIST[0]])                    # one previous entry did not come back
    with pytest.raises(up.Invalid):
        run(up.apply(session, box, pv["hash"], "t"))
    FakeAG.after_write = None
    st = state(session, box)
    rec = st["recovery"][-1]
    assert st["operation"]["state"] == "diverged" and rec["kind"] == "incomplete_restore"
    assert rec["previous"] == OPERATOR_LIST and st["mode"] == "replace"       # the integration is still recorded: the restore can be tried again
    assert rec["after"] == OPERATOR_LIST and rec["observed"] == [OPERATOR_LIST[0]]
    FakeAG.lists[box.id] = [MINE]                                            # the withdrawal that finishes the job resolves it
    preview_apply(session, box, action="restore")
    st = state(session, box)
    assert st["mode"] == "off" and st["recovery"][-1]["resolved_at"]


def test_a_restore_that_leaves_one_of_our_entries_behind_is_incomplete(session, box):
    Host.proof = good_proof(ipv6=True)
    pv = do_preview(session, box, ipv6=True)
    run(up.apply(session, box, pv["hash"], "t"))
    pv = do_preview(session, box, action="restore")
    FakeAG.after_write = lambda sid: FakeAG.lists.__setitem__(sid, OPERATOR_LIST + ["[::1]:5335"])
    with pytest.raises(up.Invalid):
        run(up.apply(session, box, pv["hash"], "t"))
    FakeAG.after_write = None
    assert state(session, box)["recovery"][-1]["kind"] == "incomplete_restore"


def test_reconciliation_rechecks_file_based_upstreams_and_settles_nothing_from_the_list(session, box):
    lost_write(session, box, lands=False)
    reads_before = state(session, box)["operation"]["quiet"]["reads"]
    FakeAG.files[box.id] = "/etc/agh/upstreams.txt"                         # AdGuard Home was switched to a file after the write
    age_quiet(session, box, 4000)
    assert run(up.reconcile(session, box)) is not None                      # an unchanged list would otherwise start settling it as failed
    st = state(session, box)
    assert st["operation"]["state"] == "ambiguous" and "file" in st["operation"]["note"] and st.get("mode", "off") == "off"
    with pytest.raises(up.Invalid, match="still being settled"):
        do_preview(session, box)
    assert st["operation"]["quiet"]["reads"] == reads_before                 # a read of a list AdGuard Home does not use counts for nothing
    FakeAG.files[box.id] = ""                                                # the setting is removed ...
    FakeAG.lists[box.id] = OPERATOR_LIST + [MINE]                            # ... and the delayed write has arrived: the next read settles it
    assert run(up.reconcile(session, box)) is None
    assert state(session, box)["operation"]["state"] == "applied"


def test_a_file_that_appears_between_the_write_and_the_read_back_leaves_the_outcome_open(session, box):
    pv = do_preview(session, box)
    FakeAG.after_write = lambda sid: FakeAG.files.__setitem__(sid, "/etc/agh/upstreams.txt")
    with pytest.raises(up.Invalid, match="from a file"):
        run(up.apply(session, box, pv["hash"], "t"))
    assert state(session, box)["operation"]["state"] == "ambiguous" and len(FakeAG.writes) == 1
