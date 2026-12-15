"""R6.1/R6.3: per-zone encrypted DNS settings, operator authorization and the staged gate.

The gate decides from what the hosts report right now; nothing here turns a protocol on by itself,
and a zone nobody configured keeps its exact legacy specification.
"""
from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from sqlmodel import select

from app import encrypted as enc
from app import hosts
from app.capabilities import CAP_IPVS_DOH, CAP_IPVS_DOT_PROBE, CAP_IPVS_SERVICES, KIND_CAPABILITY
from app.models import Agent, EncryptedActivation, EncryptedZoneConfig, SyncStatus
from tests.test_legacy_spec_golden import ipvs_lb, zone_with

NOW = datetime(2026, 12, 15, 12, 0, 0)
HOST = "dns.example.net"


def grant(proto, days=7):
    return EncryptedActivation(protocol=proto, enabled=True, scope="test", grant_id="g", authorized_by="op",
                               authorized_at=NOW, expires_at=NOW + timedelta(days=days))


def cfg(proto="dot", **kw):
    base = dict(zone_id=1, protocol=proto, enabled=True, service_hostname=HOST, port=0, cert_warn_days=14, cert_critical_days=5, environment="test")
    base.update(kw)
    return EncryptedZoneConfig(**base)


def cert(days=60, names=(HOST,), **extra):
    return {"certificates": {"certificate": {"not_after": (NOW + timedelta(days=days)).isoformat() + "Z", "fingerprint": "ab:cd",
                                             "names": list(names), **extra}}}


def runtime(role="master", *, gate="eligible", v4=None, v6=None, at=None, families=("ipv4", "ipv6")):
    """A fresh agent runtime observation (R6.2). By default a healthy MASTER owning both VIPs."""
    own = role == "master"
    return {"checked_at": (at or NOW).isoformat(), "keepalived_active": role != "stopped",
            "vip": {f: {"configured": f in families, "owner": (own if (v4 if f == "ipv4" else v6) is None else (v4 if f == "ipv4" else v6)) and f in families}
                    for f in ("ipv4", "ipv6")},
            "eligibility": {"state": gate, "reason": "" if gate == "eligible" else "the standalone gate failed", "source": "standalone-process"},
            "vrrp_state": role, "vrrp_state_source": "derived"}


def host(name, proto="dot", *, granted=True, online=True, caps=None, serving=(), gate=True, adguard=None, encrypted=None, rt="auto"):
    # R6.2 (modified fixture): a director now also carries fresh runtime evidence. By default it is derived from
    # the historical `gate` flag as a healthy MASTER (gate True) or a FAULT director with no VIPs (gate False).
    if rt == "auto":
        rt = runtime("master") if gate is True else runtime("fault", gate="ineligible") if gate is False else None
    info = {"capabilities": [CAP_IPVS_SERVICES, KIND_CAPABILITY[proto]] if caps is None else caps,
            "activation": [{"kind": proto}] if granted else []}
    return {"name": name, "online": online, "info": info, "serving": list(serving), "gate_ok": gate, "runtime": rt,
            "adguard": adguard if adguard is not None else {"state": "ready", "tls_listeners": True, "doh_backend": True},
            "encrypted": encrypted if encrypted is not None else cert()}


def stage(res, name):
    return next(s for s in res["stages"] if s["name"] == name)["state"]


def ev(c, obs_dirs, obs_backs, grants=None):
    return enc.evaluate(c, grants if grants is not None else {c.protocol: grant(c.protocol)},
                        enc.Observed(directors=obs_dirs, backends=obs_backs), NOW)


# ------------------------------------------------------------------ validation
@pytest.mark.parametrize("host_,ok", [("dns.example.net", True), ("DNS.Example.NET", True), ("", False), ("192.0.2.1", False),
                                      ("2001:db8::1", False), ("*.example.net", False), ("dns.example.net.", False),
                                      ("bad_name.example", False), ("a" * 64 + ".net", False), ("-x.net", False)])
def test_hostname_rules(host_, ok):
    if ok:
        assert enc.validate_hostname(host_) == host_.lower()
    else:
        with pytest.raises(ValueError):
            enc.validate_hostname(host_)


@pytest.mark.parametrize("proto,port,why", [("doq", 8530, "stays on port 853"), ("dot", 53, "plain DNS or a management"),
                                            ("doh", 3000, "plain DNS or a management"), ("dot", 70000, "between 1 and 65535"),
                                            ("dot", 3001, "management")])
def test_ports_that_would_expose_management_or_break_dns_are_refused(proto, port, why):
    with pytest.raises(ValueError, match=why):
        enc.validate_config(proto, hostname=HOST, port=port, warn_days=14, critical_days=5)


def test_the_zones_own_management_ports_are_refused():
    with pytest.raises(ValueError, match="management"):
        enc.validate_config("doh", hostname=HOST, port=9999, warn_days=14, critical_days=5, management_ports={9999})
    assert enc.validate_config("doh", hostname=HOST, port=0, warn_days=14, critical_days=5)["port"] == 443
    assert enc.validate_config("dot", hostname=HOST, port=0, warn_days=14, critical_days=5)["port"] == 853


@pytest.mark.parametrize("warn,crit", [(5, 14), (5, 5), (0, 0), (400, 5), (14, 0)])
def test_thresholds_must_be_ordered_and_bounded(warn, crit):
    with pytest.raises(ValueError):
        enc.validate_config("dot", hostname=HOST, port=0, warn_days=warn, critical_days=crit)


def test_listener_conflicts_between_protocols_are_found():
    a, b = cfg("dot"), cfg("doh", port=853)
    assert enc.check_conflicts([a, b]) and "tcp port 853" in enc.check_conflicts([a, b])[0]
    assert enc.check_conflicts([cfg("dot"), cfg("doq")]) == []        # tcp vs udp 853
    assert enc.check_conflicts([cfg("dot"), cfg("doh", enabled=False, port=853)]) == []


def test_certificate_classes_and_defaults():
    assert (enc.DEFAULT_WARN_DAYS, enc.DEFAULT_CRITICAL_DAYS) == (14, 5)
    cl = lambda d: enc.classify_cert(d, 14, 5)  # noqa: E731
    assert [cl(60), cl(14), cl(5), cl(0.5), cl(-1), cl(None)] == ["ok", "warning", "critical", "critical", "expired", "unknown"]
    assert enc.classify_cert(10, 30, 10) == "critical"                 # thresholds are the operator's


# ------------------------------------------------------------------ authorization
def test_authorization_is_off_by_default_scoped_and_expiring(session):
    assert enc.active_grants(session) == {} and enc.agent_grants(session) == []
    with pytest.raises(ValueError):
        enc.authorize(session, "dot", scope="test", days=31, by="op")
    with pytest.raises(ValueError):
        enc.authorize(session, "dot", scope="release", days=366, by="op")
    with pytest.raises(ValueError):
        enc.authorize(session, "dot", scope="forever", days=1, by="op")
    with pytest.raises(ValueError):
        enc.authorize(session, "dot", scope="test", days=1, by=" ")
    with pytest.raises(ValueError):
        enc.authorize(session, "dnsx", scope="test", days=1, by="op")
    enc.authorize(session, "doq", scope="test", days=3, by="op", now=NOW)
    assert set(enc.active_grants(session, NOW)) == {"doq"}              # independent: dot and doh stay off
    assert enc.agent_grants(session, NOW)[0]["kind"] == "doq"
    assert enc.active_grants(session, NOW + timedelta(days=4)) == {}    # expired
    enc.revoke(session, "doq")
    assert enc.active_grants(session, NOW) == {}


# ------------------------------------------------------------------ staged gate (pure)
def test_a_fully_ready_zone_is_verified_and_only_then_may_directors_serve():
    c = cfg("dot")
    res = ev(c, [host("d1", serving=["dot"])], [host("b1")])
    assert res["state"] == "verified" and res["verified"] and enc.directors_may_serve(res)


@pytest.mark.parametrize("breaker,blocked_from", [
    (dict(grants={}), "activation"),
    (dict(backs=[host("b1", granted=False)]), "activation"),
    (dict(dirs=[host("d1", granted=False)]), "activation"),
    (dict(backs=[host("b1", encrypted={})]), "certificates"),
    (dict(backs=[host("b1", encrypted=cert(days=3))]), "certificates"),
    (dict(backs=[host("b1", encrypted=cert(days=-2))]), "certificates"),
    (dict(backs=[host("b1", encrypted=cert(names=("other.example",)))]), "certificates"),
    (dict(backs=[host("b1", adguard={"state": "error"})]), "backends"),
    (dict(backs=[host("b1", adguard={"state": "ready"})]), "backends"),
    (dict(backs=[host("b1", online=False)]), "readiness"),
])
def test_each_failed_prerequisite_keeps_the_directors_from_receiving_the_service(breaker, blocked_from):
    c = cfg("dot")
    res = ev(c, breaker.get("dirs", [host("d1")]), breaker.get("backs", [host("b1")]), breaker.get("grants"))
    assert not enc.directors_may_serve(res), res
    order = list(enc.STAGES)
    assert stage(res, blocked_from) in ("blocked", "pending")
    assert all(stage(res, s) == "blocked" for s in order[order.index(blocked_from) + 1:]), "later stages must not run"
    assert not res["verified"] and res["blockers"]


def test_a_missing_director_capability_or_unreachable_director_blocks_convergence():
    c = cfg("dot")
    for d in (host("d1", caps=[CAP_IPVS_SERVICES]), host("d1", online=False), host("d1", caps=[CAP_IPVS_DOH])):
        res = ev(c, [d], [host("b1")])
        assert enc.directors_may_serve(res)             # the backends are ready: the service may be sent...
        assert not res["verified"]                      # ...but nothing is verified until every director serves
        assert "directors" in " ".join(res["blockers"])
    res = ev(c, [host("d1", serving=["dot"]), host("d2", online=False)], [host("b1")])
    assert not res["verified"]


def test_verified_needs_every_director_serving_and_eligible():
    c = cfg("dot")
    assert ev(c, [host("d1", serving=["dot"]), host("d2")], [host("b1")])["state"] != "verified"
    assert ev(c, [host("d1", serving=["dot"]), host("d2", serving=["dot"], gate=False)], [host("b1")])["state"] != "verified"
    assert ev(c, [host("d1", serving=["dot"]), host("d2", serving=["dot"])], [host("b1")])["state"] == "verified"


def test_a_serving_zone_whose_prerequisite_regresses_is_degraded_not_verified():
    c = cfg("dot")
    res = ev(c, [host("d1", serving=["dot"])], [host("b1", encrypted=cert(days=2))])
    assert res["state"] == "degraded" and res["applied"] and not res["verified"]


def test_doh_needs_a_ready_gateway_with_a_clean_exposure_guard():
    c = cfg("doh")
    ok_gw = {"dohgateway": {"ready": True, "state": "ready"}, **cert()}
    assert enc.directors_may_serve(ev(c, [host("d1", "doh")], [host("b1", "doh", encrypted=ok_gw)]))
    for gw in ({"ready": False, "state": "starting"}, {"ready": True, "reasons": ["admin interface reachable through the gateway"]}, None):
        e = dict(cert())
        if gw is not None:
            e["dohgateway"] = gw
        res = ev(c, [host("d1", "doh")], [host("b1", "doh", encrypted=e)])
        assert not enc.directors_may_serve(res), gw
    res = ev(c, [host("d1", "doh")], [host("b1", "doh", adguard={"state": "ready"}, encrypted=ok_gw)])
    assert not enc.directors_may_serve(res)        # AdGuard not prepared for the gateway


def test_protocols_are_independent():
    dot = ev(cfg("dot"), [host("d1")], [host("b1")])
    doq = enc.evaluate(cfg("doq"), {"dot": grant("dot")}, enc.Observed([host("d1", "doq")], [host("b1", "doq")]), NOW)
    assert enc.directors_may_serve(dot) and not enc.directors_may_serve(doq)   # doq is not authorized


def test_disabling_reports_teardown_order_until_directors_stop():
    res = ev(cfg("dot", enabled=False), [host("d1", serving=["dot"])], [host("b1")])
    assert res["state"] == "draining" and res["teardown"] == "directors first" and not res["verified"]
    assert ev(cfg("dot", enabled=False), [host("d1")], [host("b1")])["state"] == "off"


def test_certificate_report_shows_expiry_fingerprint_failures_and_lkg():
    e = cert(days=10, renewal_failure={"reason": "validation failed"})
    res = ev(cfg("dot"), [host("d1")], [host("b1", encrypted=e)])
    row = res["certificates"][0]
    assert row["class"] == "warning" and row["fingerprint"] == "ab:cd" and row["lkg_retained"] is True
    assert row["renewal_failure"] == {"reason": "validation failed"} and row["days_left"] == pytest.approx(10, abs=0.1)
    assert enc.directors_may_serve(res)       # a warning does not stop service; critical does
    custom = cfg("dot", cert_warn_days=30, cert_critical_days=12)
    assert ev(custom, [host("d1")], [host("b1", encrypted=cert(days=10))])["certificates"][0]["class"] == "critical"


def test_plain_dns_risk_is_reported_not_hidden():
    r = enc.plain_dns_risk([{"name": "d1", "online": True, "gate_ok": True}, {"name": "d2", "online": True, "gate_ok": False}])
    assert not r["plain_dns_at_risk"] and r["ineligible"] == ["d2"] and "others" in r["note"]
    r = enc.plain_dns_risk([{"name": "d1", "online": True, "gate_ok": False}, {"name": "d2", "online": False, "gate_ok": True}])
    assert r["plain_dns_at_risk"] and "plain DNS" in r["note"]
    assert enc.plain_dns_risk([])["plain_dns_at_risk"] is False


# ------------------------------------------------------------------ database level
def prepared_zone(session, zone, *, proto="dot", backend_ready=True, authorize_proto=True):
    zone_with(session, zone, vip="192.0.2.53/24", vip6="2001:db8:0:1::53/64")
    agent, lb = ipvs_lb(session, zone, address6="2001:db8:0:1::11")
    agent.status = SyncStatus.online
    agent.info = {"ipv6_addresses": ["2001:db8:0:1::11"], "capabilities": [CAP_IPVS_SERVICES, KIND_CAPABILITY[proto]],
                  "activation": [{"kind": proto}], "desired_hashes": {}}
    agent.encrypted_state = {**cert(), "dohgateway": {"ready": True, "state": "ready"}} if backend_ready else {}
    session.add(agent)
    srv = session.exec(select(hosts.Server)).first()
    srv.agent_state = {"state": "ready", "tls_listeners": True, "doh_backend": True}
    session.add(srv)
    session.add(EncryptedZoneConfig(zone_id=zone.id, protocol=proto, enabled=True, service_hostname=HOST,
                                    cert_warn_days=14, cert_critical_days=5, environment="test"))
    if authorize_proto:
        enc.authorize(session, proto, scope="test", days=7, by="op")
    session.commit()
    return agent, lb


def test_a_zone_nobody_configured_keeps_its_legacy_specification(session, zone):
    zone_with(session, zone, vip="192.0.2.53/24")
    agent, lb = ipvs_lb(session, zone)
    plan = hosts._lb_plan(session, lb.id)
    assert "services" not in plan.keepalived["ipvs"] and "requires" not in plan.keepalived
    assert enc.director_services(session, zone) is None
    srv = session.exec(select(hosts.Server)).first()
    assert enc.backend_roles(session, zone, srv) == {}
    assert "tls_listeners" not in hosts.adguard_spec(srv, colocated=False, password="x", ipvs=True)


def test_configured_but_unauthorized_never_reaches_the_directors(session, zone):
    prepared_zone(session, zone, authorize_proto=False)
    assert enc.director_services(session, zone) is None
    assert enc.backend_roles(session, zone, session.exec(select(hosts.Server)).first()) == {}


def test_a_ready_authorized_zone_gets_dot_in_the_director_spec_with_plain_dns_kept(session, zone):
    agent, lb = prepared_zone(session, zone)
    services = enc.director_services(session, zone)
    assert [s["kind"] for s in services] == ["dns", "dns", "dot"] and services[-1]["tls_name"] == HOST
    spec = hosts._lb_plan(session, lb.id).keepalived
    assert CAP_IPVS_DOT_PROBE in spec["requires"] and spec["ipvs"]["services"][-1]["port"] == 853
    assert {(s["proto"], s["port"]) for s in spec["ipvs"]["services"] if s["kind"] == "dns"} == {("udp", 53), ("tcp", 53)}


def test_not_ready_backends_withhold_the_director_spec(session, zone):
    agent, lb = prepared_zone(session, zone, backend_ready=False)
    assert enc.director_services(session, zone) is None
    assert "services" not in hosts._lb_plan(session, lb.id).keepalived["ipvs"]
    # A revoked authorization withdraws it again at once.
    _agent2, _lb2 = None, None
    prepared = enc.revoke(session, "dot")
    assert prepared is None and enc.director_services(session, zone) is None


def test_doq_and_doh_are_sendable_only_when_authorized_and_ready(session, zone):
    for proto, port in (("doq", 853), ("doh", 443)):
        prepared_zone(session, zone, proto=proto)
        services = enc.director_services(session, zone)
        assert services and services[-1]["kind"] == proto and services[-1]["port"] == port
        for row in session.exec(select(EncryptedZoneConfig)).all():
            session.delete(row)
        for row in session.exec(select(EncryptedActivation)).all():
            session.delete(row)
        session.commit()
        zone.vip = None
        for o in session.exec(select(hosts.Server)).all():
            session.delete(o)
        for o in session.exec(select(hosts.LoadBalancer)).all():
            session.delete(o)
        for o in session.exec(select(Agent)).all():
            session.delete(o)
        session.commit()


def test_the_manager_still_refuses_doh_and_doq_without_the_gate():
    from app.capabilities import validate_services
    plain = [{"id": "dns-udp", "kind": "dns", "proto": "udp", "port": 53}, {"id": "dns-tcp", "kind": "dns", "proto": "tcp", "port": 53}]
    for svc in ({"id": "doq", "kind": "doq", "proto": "udp", "port": 853}, {"id": "doh", "kind": "doh", "proto": "tcp", "port": 443}):
        with pytest.raises(ValueError, match="not available"):
            validate_services(plain + [svc])
        assert validate_services(plain + [svc], frozenset({svc["kind"]}))


def test_backend_roles_follow_the_provisioning_order(session, zone):
    agent, lb = prepared_zone(session, zone, backend_ready=False)
    srv = session.exec(select(hosts.Server)).first()
    roles = enc.backend_roles(session, zone, srv)
    assert "certificates" in roles and "adguard_tls" not in roles, "listeners wait for a valid certificate"
    agent.encrypted_state = cert()
    session.add(agent)
    session.commit()
    roles = enc.backend_roles(session, zone, srv)
    assert roles["adguard_tls"]["tls_listeners"] == {"server_name": HOST, "dot_port": 853}
    assert roles["certificates"]["warn_days"] == 14 and roles["certificates"]["critical_days"] == 5


def test_teardown_keeps_backend_roles_while_a_director_still_serves(session, zone):
    agent, lb = prepared_zone(session, zone)
    lb.keepalived_state = {"service_model": "explicit", "applied_services": ["dns-udp", "dns-tcp", "dot"],
                           "service_verification": {"state": "verified"}}
    session.add(lb)
    row = session.exec(select(EncryptedZoneConfig)).first()
    row.enabled = False
    session.add(row)
    enc.revoke(session, "dot")
    session.commit()
    srv = session.exec(select(hosts.Server)).first()
    assert enc.director_services(session, zone) is None, "directors stop first"
    assert "adguard_tls" in enc.backend_roles(session, zone, srv), "the backend is untouched while a director serves"
    lb.keepalived_state = {"service_model": "explicit", "applied_services": ["dns-udp", "dns-tcp"], "service_verification": {"state": "verified"}}
    session.add(lb)
    session.commit()
    assert enc.backend_roles(session, zone, srv) == {}


def test_merge_adds_listeners_and_gateway_without_key_material(session, zone):
    agent, lb = prepared_zone(session, zone, proto="doh")
    srv = session.exec(select(hosts.Server)).first()
    plan = hosts._agent_plan(session, agent.id)
    spec = dict(plan.adguard)[srv.id]
    assert spec["doh_backend"] is True
    gw = plan.encrypted_roles["doh-gateway"]
    assert gw["web_bind"] == "127.0.0.1" and gw["port"] == 443 and "192.0.2.53" in " ".join(gw["addresses"])
    blob = repr(plan.encrypted_roles) + repr(plan.activation)
    assert not any(w in blob.lower() for w in ("privkey", "private", "begin ")), "no key material in any encrypted role spec"
    assert plan.activation["grants"][0]["kind"] == "doh"
