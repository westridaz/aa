"""R6.3 C1: read-only Unbound discovery on the manager.

The agent side is exercised in agent/internal/unbounddisc; the sample observation used here (tests/golden/unbound_ubuntu2604.json) is
produced by that code from a fixture of the existing TEST-DNS host (Ubuntu 26.04, Unbound 1.24.2), so the two sides share a contract.
These tests never start a managed role: they assert that discovery cannot.
"""
from __future__ import annotations

import copy
import json
import pathlib

import pytest
from sqlalchemy import create_engine
from sqlmodel import Session, SQLModel, select

from app import unbound
from app.agent_client import AgentError
from app.models import AuditEntry, Server, UnboundConfig, UnboundObservation
from tests.test_hosts import make_agent, make_server

GOLDEN = pathlib.Path(__file__).parent / "golden" / "unbound_ubuntu2604.json"
CAP = unbound.CAP_UNBOUND_DISCOVERY


def sample() -> dict:
    return json.loads(GOLDEN.read_text())


class FakeAgent:
    """Stands in for AgentClient: records which routes the manager called."""
    info_answer: object = {"agent_version": "0.6.0-rc1-dev.x", "capabilities": [CAP]}
    discovery_answer: object = None
    calls: list = []

    def __init__(self, url, **kw):
        self.url = url

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return None

    async def info(self):
        FakeAgent.calls.append("info")
        if isinstance(FakeAgent.info_answer, Exception):
            raise FakeAgent.info_answer
        return FakeAgent.info_answer

    async def unbound_discovery(self):
        FakeAgent.calls.append("unbound_discovery")
        if isinstance(FakeAgent.discovery_answer, Exception):
            raise FakeAgent.discovery_answer
        return copy.deepcopy(FakeAgent.discovery_answer)


@pytest.fixture(autouse=True)
def fake_agent(monkeypatch):
    monkeypatch.setattr(unbound, "AgentClient", FakeAgent)
    FakeAgent.info_answer = {"agent_version": "0.6.0-rc1-dev.x", "capabilities": [CAP]}
    FakeAgent.discovery_answer = sample()
    FakeAgent.calls = []
    unbound.reset_throttle()
    yield


@pytest.fixture
def host(session, zone):
    agent = make_agent(session, zone=zone)
    agent.info = {"agent_version": "0.6.0-rc1-dev.x", "capabilities": [CAP]}
    agent.version = "0.6.0-rc1-dev.x"
    session.add(agent)
    session.commit()
    return make_server(session, "test-dns", zone, agent=agent)


def url(server, tail=""):
    return f"/api/servers/{server.id}/unbound{tail}"


# ------------------------------------------------------------------ the observation contract
def test_golden_observation_is_accepted_and_keeps_its_facts():
    obs = unbound.sanitize(sample())
    assert obs["state"] == "discovered_unmanaged" and obs["package"]["version"] == "1.24.2"
    assert obs["settings"]["threads"] == 2 and obs["settings"]["msg_cache_bytes"] == 134217728
    assert {(x["address"], x["proto"]) for x in obs["listeners"]} >= {("127.0.0.1", "udp"), ("::1", "tcp")}
    assert obs["checks"]["dns_resolution"]["status"] == "not_checked"
    assert obs["checks"]["dnssec_validation"]["status"] == "not_checked"
    assert obs["certificates"][0]["key_match"] == "not_verified"
    assert unbound.derive_state(obs) == ("discovered_unmanaged", "distribution_package")


def test_unknown_fields_are_dropped_not_stored():
    raw = sample()
    raw["secret_token"] = "abc"
    raw["config"]["files"][0]["content"] = "server: password: hunter2"
    raw["certificates"][0]["private_exponent"] = "12345"
    text = json.dumps(unbound.sanitize(raw))
    assert "hunter2" not in text and "secret_token" not in text and "private_exponent" not in text


@pytest.mark.parametrize("marker", ["-----BEGIN PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN CERTIFICATE-----", "BEGIN OPENSSH"])
def test_key_or_certificate_material_is_refused_without_repeating_it(marker):
    raw = sample()
    raw["config"]["include_issues"] = ["x " + marker + " MIIE-TOP-SECRET"]
    with pytest.raises(unbound.Rejected) as e:
        unbound.sanitize(raw)
    assert "TOP-SECRET" not in str(e.value) and marker not in str(e.value)


def test_bad_shapes_are_refused():
    for bad in (None, [], "x", {}, {"schema_version": 2}, {**sample(), "listeners": "nope"}):
        with pytest.raises(unbound.Rejected):
            unbound.sanitize(bad)
    big = sample()
    big["config"]["include_issues"] = ["y" * 190] * 20000
    with pytest.raises(unbound.Rejected):
        unbound.sanitize(big)


def test_effective_options_are_bounded():
    raw = sample()
    raw["config"]["effective"] = {f"opt{i}": ["v" * 20] * 70 for i in range(50)}
    eff = unbound.sanitize(raw)["config"]["effective"]
    assert len(eff) == 40 and all(len(v) == 64 for v in eff.values())
    raw["config"]["effective"] = {"interface": ["v" * 400] * 3}
    assert all(len(x) == 200 for x in unbound.sanitize(raw)["config"]["effective"]["interface"])
    raw["config"]["effective"] = {f"opt{i}": ["v" * 500] * 200 for i in range(100)}
    with pytest.raises(unbound.Rejected):    # and an answer that is simply too large is refused whole
        unbound.sanitize(raw)


def test_support_matrix_separates_tested_from_planned_and_unsupported():
    assert unbound.support_for("ubuntu", "26.04", "amd64")["status"] == "reference_host"
    assert unbound.support_for("ubuntu", "24.04", "amd64")["status"] == "tested_partial"
    assert unbound.support_for("debian", "13", "arm64")["arch_status"] == "unverified"
    assert unbound.support_for("fedora", "41", "amd64")["status"] == "unsupported"
    for key, entry in unbound.SUPPORT_MATRIX.items():
        assert entry["unverified"], f"{key} claims nothing is unverified"
    # none of the gaps the operator named may be reported as passed
    assert "local signed-zone DNSSEC harness" in unbound.SUPPORT_MATRIX[("ubuntu", "24.04")]["unverified"]
    assert "real-root DNSSEC" in unbound.SUPPORT_MATRIX[("ubuntu", "22.04")]["unverified"]
    assert "real systemd behaviour" in unbound.SUPPORT_MATRIX[("debian", "12")]["unverified"]


def test_unsupported_operating_system_is_a_distinct_state():
    raw = sample()
    raw["host"]["os_id"], raw["host"]["version_id"] = "debian", "11"
    obs = unbound.sanitize(raw)
    assert unbound.derive_state(obs) == ("existing_unsupported", "operating_system_not_in_support_matrix")
    raw["state"], raw["state_reason"] = "not_installed", "x"
    assert unbound.derive_state(unbound.sanitize(raw))[0] == "not_installed"


# ------------------------------------------------------------------ the API
def test_discovery_records_an_observation_and_never_activates_the_role(client, admin_headers, session, host):
    before = {c.name: getattr(session.get(Server, host.id), c.name) for c in Server.__table__.columns}
    r = client.post(url(host, "/discover"), headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["config"]["state"] == "discovered_unmanaged"
    assert body["config"]["managed"] is False and body["config"]["desired"] is None and body["config"]["desired_hash"] is None
    assert body["config"]["observed_hash"] == sample()["discovery_hash"]
    assert body["mode"] == "read_only"
    assert body["actions"] == {"discover": True, "adopt": False, "install": False, "apply": False, "restart": False}
    assert body["observation"]["package"]["version"] == "1.24.2"
    assert body["support"]["status"] == "reference_host" and body["support"]["arch_status"] == "tested"
    assert body["capability"] == {**body["capability"], "name": CAP, "status": "listed"}
    assert FakeAgent.calls == ["info", "unbound_discovery"]
    session.expire_all()
    after = {c.name: getattr(session.get(Server, host.id), c.name) for c in Server.__table__.columns}
    assert before == after, "a discovery changed the server record"
    cfg = session.exec(select(UnboundConfig)).one()
    assert cfg.managed is False and cfg.desired is None and cfg.state == "discovered_unmanaged"


def test_older_agent_is_never_asked(client, admin_headers, session, host):
    FakeAgent.info_answer = {"agent_version": "0.5.0"}   # no capabilities key at all
    r = client.post(url(host, "/discover"), headers=admin_headers)
    assert r.status_code == 200
    assert FakeAgent.calls == ["info"], "the discovery route was called on an agent that does not list it"
    body = r.json()
    assert body["latest"]["ok"] is False and body["latest"]["reason"] == "agent_lacks_capability" and body["latest"]["state"] == "unknown"
    assert CAP in body["latest"]["error"] and body["observation"] is None
    # a newer version number is not proof either
    FakeAgent.info_answer = {"agent_version": "99.0.0", "capabilities": []}
    unbound.reset_throttle()
    client.post(url(host, "/discover"), headers=admin_headers)
    assert "unbound_discovery" not in FakeAgent.calls


def test_unreachable_agent_keeps_the_last_good_observation(client, admin_headers, host):
    assert client.post(url(host, "/discover"), headers=admin_headers).status_code == 200
    unbound.reset_throttle()
    FakeAgent.info_answer = AgentError("GET /v1/info failed: connection refused")
    body = client.post(url(host, "/discover"), headers=admin_headers).json()
    assert body["config"]["state"] == "unreachable"
    assert body["latest"]["ok"] is False and body["latest"]["state"] == "unreachable"
    assert body["observation"]["package"]["version"] == "1.24.2", "the last good observation must stay visible, labelled by its own time"
    assert body["observation_meta"]["ok"] is True


def test_http_failure_of_the_route_is_unknown_not_unreachable(client, admin_headers, host):
    FakeAgent.discovery_answer = AgentError("GET /v1/resolver/unbound -> HTTP 500", status_code=500)
    body = client.post(url(host, "/discover"), headers=admin_headers).json()
    assert body["config"]["state"] == "unknown" and body["latest"]["reason"] == "discovery_failed"


def test_a_rejected_observation_is_not_stored(client, admin_headers, session, host):
    raw = sample()
    raw["service"]["fragment_path"] = "-----BEGIN PRIVATE KEY----- AAAA-TOP-SECRET"
    FakeAgent.discovery_answer = raw
    body = client.post(url(host, "/discover"), headers=admin_headers).json()
    assert body["latest"]["ok"] is False and body["latest"]["reason"] == "observation_rejected" and body["observation"] is None
    row = session.exec(select(UnboundObservation)).one()
    assert row.payload is None and "TOP-SECRET" not in json.dumps(row.error) and "PRIVATE" not in (row.error or "")


def test_not_installed_and_unsupported_states_are_recorded(client, admin_headers, host):
    raw = sample()
    raw["state"], raw["state_reason"] = "not_installed", "no_binary_unit_or_configuration"
    FakeAgent.discovery_answer = raw
    assert client.post(url(host, "/discover"), headers=admin_headers).json()["config"]["state"] == "not_installed"
    unbound.reset_throttle()
    raw = sample()
    raw["state"], raw["state_reason"] = "existing_unsupported", "binary_without_distribution_package"
    FakeAgent.discovery_answer = raw
    assert client.post(url(host, "/discover"), headers=admin_headers).json()["config"]["state"] == "existing_unsupported"


def test_repeated_discovery_is_stable_pruned_and_throttled(client, admin_headers, session, host):
    first = client.post(url(host, "/discover"), headers=admin_headers).json()
    assert client.post(url(host, "/discover"), headers=admin_headers).status_code == 429
    for _ in range(unbound.KEEP_OBSERVATIONS + 5):
        unbound.reset_throttle()
        again = client.post(url(host, "/discover"), headers=admin_headers).json()
    assert again["config"]["observed_hash"] == first["config"]["observed_hash"]
    assert len(session.exec(select(UnboundObservation)).all()) == unbound.KEEP_OBSERVATIONS
    assert len(client.get(url(host, "/observations"), headers=admin_headers).json()) == unbound.KEEP_OBSERVATIONS
    assert session.exec(select(UnboundConfig)).all().__len__() == 1


def test_manager_observation_persists_across_a_new_session(client, admin_headers, host):
    client.post(url(host, "/discover"), headers=admin_headers)
    from app.database import engine
    with Session(engine) as fresh:
        row = unbound.latest(fresh, host.id, ok_only=True)
        assert row and row.payload["host"]["version_id"] == "26.04" and row.discovery_hash == sample()["discovery_hash"]
        assert unbound.get_config(fresh, host.id).last_observed_at is not None


def test_server_without_an_agent_and_unknown_server(client, admin_headers, session, zone):
    plain = make_server(session, "plain", zone)
    assert client.post(url(plain, "/discover"), headers=admin_headers).status_code == 409
    v = client.get(url(plain), headers=admin_headers).json()
    assert v["agent_managed"] is False and v["actions"]["discover"] is False and v["config"]["state"] == "unknown"
    assert client.get("/api/servers/99999/unbound", headers=admin_headers).status_code == 404
    assert client.post("/api/servers/99999/unbound/discover", headers=admin_headers).status_code == 404


# ------------------------------------------------------------------ authorization and audit
def test_authorization(client, admin_headers, editor_headers, viewer_headers, host):
    assert client.get(url(host)).status_code == 401
    assert client.post(url(host, "/discover")).status_code == 401
    assert client.get(url(host), headers=viewer_headers).status_code == 200
    assert client.get(url(host, "/preview"), headers=viewer_headers).status_code == 200
    assert client.get(url(host, "/observations"), headers=viewer_headers).status_code == 200
    assert client.post(url(host, "/discover"), headers=viewer_headers).status_code == 403
    assert FakeAgent.calls == []
    assert client.post(url(host, "/discover"), headers=admin_headers).status_code == 200


def test_audit_records_who_and_the_outcome_but_not_the_observation(client, admin_headers, session, host):
    client.post(url(host, "/discover"), headers=admin_headers)
    e = session.exec(select(AuditEntry).where(AuditEntry.action == "unbound.discover")).one()
    assert e.actor == "admin-user" and e.target == "test-dns"
    assert "state=discovered_unmanaged" in e.detail and "hash=" in e.detail
    for leak in ("fournine", "/etc/unbound", "localhost", sample()["certificates"][0]["sha256_fingerprint"]):
        assert leak not in e.detail


def test_stored_payload_holds_no_secret_shapes(client, admin_headers, session, host):
    client.post(url(host, "/discover"), headers=admin_headers)
    text = json.dumps(session.exec(select(UnboundObservation)).one().payload)
    for bad in ("PRIVATE KEY", "BEGIN", "password", "hunter2"):
        assert bad not in text


# ------------------------------------------------------------------ nothing here can change anything
def test_no_route_can_change_unbound_configuration(client, admin_headers, host):
    # R6.3 C2 (modified historical assertion): the approval-gated installation flow adds these routes. None of them can adopt,
    # edit or apply configuration of an existing Unbound; the C1 routes themselves are unchanged.
    allowed = {("GET", ""), ("GET", "/preview"), ("GET", "/observations"), ("POST", "/discover"),
               ("GET", "/install"), ("PUT", "/install"), ("DELETE", "/install"), ("POST", "/install/approve"), ("POST", "/install/retry"),
               # R6.3 C3 (modified historical assertion): the explicit, previewed, hash-bound adoption of an existing Unbound. No route edits
               # a file, restarts Unbound or accepts a path or command; see tests/test_c3_unbound_adopt.py.
               ("GET", "/adopt"), ("POST", "/adopt/preview"), ("POST", "/adopt/apply"), ("POST", "/adopt/rollback"), ("POST", "/adopt/release"),
               # R6.3 C4 (modified historical assertion): the managed configuration. Previewed, approved against a hash and revision, run by the
               # agent and watched with GET requests; no route restarts Unbound, edits an operator file or accepts a path or command. See
               # tests/test_c4_unbound_config.py.
               ("GET", "/config"), ("POST", "/config/refresh"), ("POST", "/config/preview"), ("POST", "/config/apply"), ("GET", "/config/operations/{op_id}"),
               # R6.3 C4-R1 (modified historical assertion): withdraws a stored, not yet approved preview by its hash. Authenticated, manager-only,
               # audited; it changes nothing on the host and accepts no path or command. See tests/test_c4_unbound_config.py.
               ("POST", "/config/preview/cancel"),
               # R6.3 C5 (modified historical assertion): the explicit, previewed, hash-bound AdGuard Home upstream integration. These routes
               # write only AdGuard Home's upstream_dns list (never Unbound, a listener, a certificate or the resolver), are admin-only and
               # audited, and a read is a GET. See tests/test_c5_unbound_upstream.py.
               ("GET", "/upstream"), ("POST", "/upstream/preview"), ("POST", "/upstream/preview/cancel"), ("POST", "/upstream/apply"),
               # R6.3 C6 (modified historical assertion): the local DoT listener's wish and status. PUT only records the operator's wish (off by
               # default, needs a live DoT authorization, refused while AdGuard Home uses it); the agent does the work. No route takes a path
               # or a command. See tests/test_c6_unbound_dot.py.
               ("GET", "/dot"), ("PUT", "/dot"),
               # R6.4.4 (modified historical assertion): AdGuard Home's trust in the private DoT CA. Previewed, bound to the preview's hash, admin-only,
               # audited, needs an explicit approval of the restart and runs on one host at a time. No route takes a path or a command. See
               # tests/test_r644_dot.py.
               ("POST", "/dot/trust/preview"), ("POST", "/dot/trust/apply"),
               # R6.3 C7 (modified historical assertion): the operator-controlled lifecycle of a MANAGED Unbound: update check, update of the Unbound
               # packages only, release, removal of the managed fragment and uninstall. Every action is previewed, bound to the preview's hash, admin-only,
               # audited and run by the agent; no route takes a path, a command or a package name, and none is reached by convergence.
               # See tests/test_c7_unbound_life.py.
               ("GET", "/lifecycle"), ("POST", "/lifecycle/refresh"), ("POST", "/lifecycle/check-updates"), ("POST", "/lifecycle/preview"),
               ("POST", "/lifecycle/preview/cancel"), ("POST", "/lifecycle/withdraw"), ("POST", "/lifecycle/resume"), ("POST", "/lifecycle/apply"),
               ("GET", "/lifecycle/operations/{op_id}")}
    from app.main import app
    routes = {(m, r.path.removeprefix("/api/servers/{server_id}/unbound")) for r in app.routes if getattr(r, "path", "").startswith("/api/servers/{server_id}/unbound") for m in r.methods}
    assert routes == allowed
    for method in ("put", "patch", "delete"):
        assert getattr(client, method)(url(host), headers=admin_headers).status_code == 405
    for tail in ("/apply", "/restart", "/enable", "/config"):
        assert client.post(url(host, tail), headers=admin_headers).status_code in (404, 405)
    assert FakeAgent.calls == []


def test_preview_is_a_statement_that_nothing_can_be_applied(client, admin_headers, host):
    client.post(url(host, "/discover"), headers=admin_headers)
    p = client.get(url(host, "/preview"), headers=admin_headers).json()
    assert p["available"] is False and p["would_change"] == [] and p["defaults_applied"] is False and p["desired"] is None
    assert p["bound_to"]["discovery_hash"] == sample()["discovery_hash"]


def test_existing_installation_defaults_are_not_applied_or_called_drift(client, admin_headers, session, host):
    client.post(url(host, "/discover"), headers=admin_headers)
    cfg = session.exec(select(UnboundConfig)).one()
    # the observed 128 MiB / 256 MiB caches stay observed values; nothing in the model holds a "fresh install default" to compare against
    assert cfg.desired is None and not hasattr(cfg, "drift")
    v = client.get(url(host), headers=admin_headers).json()
    assert v["observation"]["settings"]["msg_cache_bytes"] == 134217728 and "drift" not in json.dumps(v)


# ------------------------------------------------------------------ database migration
def test_migration_adds_the_tables_and_keeps_existing_data(tmp_path):
    eng = create_engine(f"sqlite:///{tmp_path}/old.db")
    new = {UnboundConfig.__table__.name, UnboundObservation.__table__.name}
    old_tables = [t for t in SQLModel.metadata.sorted_tables if t.name not in new]
    SQLModel.metadata.create_all(eng, tables=old_tables)
    with Session(eng) as s:
        s.add(Server(name="kept", url="http://x:3000"))
        s.commit()
    SQLModel.metadata.create_all(eng)   # what init_db does on every start
    SQLModel.metadata.create_all(eng)   # and it is idempotent
    with Session(eng) as s:
        assert s.exec(select(Server)).one().name == "kept"
        assert s.exec(select(UnboundConfig)).all() == [] and s.exec(select(UnboundObservation)).all() == []
