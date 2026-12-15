"""R6.2 defect 2: no false convergence.

Live TEST showed "Verified" with every stage green while the director sat in FAULT, both VIPs were
gone and client DoT queries timed out. The manager had trusted the agent's in-process verification.
Convergence is now decided from fresh runtime evidence gathered the way keepalived gathers it: the
standalone eligibility result, the VRRP state and per-family VIP ownership. These tests state what
each combination must report. They run against mocked observations: they prove the decision logic,
not the behaviour of a live zone, and no end-to-end client query is ever claimed.
"""
from __future__ import annotations

from datetime import timedelta

import pytest
from sqlmodel import select

from app import encrypted as enc
from app.models import EncryptedZoneConfig
from tests.test_r6_encrypted import NOW, cfg, ev, host, prepared_zone, runtime, stage  # noqa: F401


def d(name, role="master", gate=None, **kw):
    """A serving director whose standalone gate is `gate` (default: eligible unless in fault)."""
    gate = gate or ("ineligible" if role in ("fault", "stopped") else "eligible")
    return host(name, serving=["dot"], gate={"eligible": True, "ineligible": False}.get(gate),
                rt=kw.pop("rt", runtime(role, gate=gate, **kw)))


def run(dirs, **kw):
    return ev(cfg("dot"), dirs, [host("b1")], **kw)


def avail(dirs):
    return enc.zone_availability(enc.Observed(directors=dirs, backends=[host("b1")], families=("ipv4", "ipv6")), NOW)


# ---- the live defect
def test_a_single_director_in_fault_with_every_ipvs_service_present_is_an_outage_not_verified():
    res = run([d("d1", "fault")])
    assert not res["verified"] and res["state"] == "outage"
    assert stage(res, "directors") == "pending"
    av = res["availability"]
    assert av["state"] == "outage" and all(av["families"][f]["state"] == "unowned" for f in ("ipv4", "ipv6"))
    assert any("confirmed eligible owner" in b and "VIP" in b for b in res["blockers"])


def test_every_director_in_fault_is_an_outage():
    res = run([d("d1", "fault"), d("d2", "fault")])
    assert res["state"] == "outage" and not res["verified"]


def test_kernel_services_present_and_in_process_verification_ok_do_not_make_it_green():
    # The in-process view says everything is fine; the standalone gate disagrees.
    dirs = [host("d1", serving=["dot"], gate=False, rt=runtime("fault", gate="ineligible"))]
    dirs[0]["kernel_ok"] = True
    res = run(dirs)
    assert not res["verified"] and res["availability"]["directors"][0]["kernel_services_ok"] is True
    assert res["availability"]["directors"][0]["eligibility"] == "ineligible"


# ---- healthy shapes
def test_a_healthy_master_with_a_healthy_backup_is_verified_and_the_backup_need_not_own_the_vip():
    res = run([d("d1", "master"), d("d2", "backup")])
    assert res["verified"] and res["state"] == "verified"
    av = res["availability"]
    assert av["state"] == "available" and av["healthy_standby"] == ["d2"]
    assert av["families"]["ipv4"]["owners"] == ["d1"]


def test_a_healthy_master_with_an_incompatible_backup_is_not_verified_but_clients_are_still_served():
    bad = host("d2", serving=[], caps=["ipvs.services.v1"], rt=runtime("backup"))
    res = run([d("d1", "master"), bad])
    assert not res["verified"] and res["state"] == "degraded"
    assert res["availability"]["state"] in ("available", "degraded"), "the MASTER still owns the VIPs"
    assert not res["availability"]["state"] == "outage"


# ---- ownership
def test_no_confirmed_vip_owner_is_never_verified_even_if_all_directors_are_eligible_backups():
    res = run([d("d1", "backup"), d("d2", "backup")])
    assert not res["verified"] and res["availability"]["state"] == "outage"


def test_ipv4_present_ipv6_absent_is_partial_and_not_verified():
    res = run([d("d1", "master", v6=False)])
    av = res["availability"]
    assert av["state"] == "partial" and av["families"]["ipv4"]["state"] == "owned" and av["families"]["ipv6"]["state"] == "unowned"
    assert not res["verified"]


def test_ipv6_present_ipv4_absent_is_partial_and_not_verified():
    res = run([d("d1", "master", v4=False)])
    av = res["availability"]
    assert av["state"] == "partial" and av["families"]["ipv6"]["state"] == "owned" and av["families"]["ipv4"]["state"] == "unowned"
    assert not res["verified"]


def test_a_zone_without_an_ipv6_vip_only_requires_ipv4():
    obs = enc.Observed(directors=[d("d1", "master", families=("ipv4",))], backends=[host("b1")], families=("ipv4",))
    av = enc.zone_availability(obs, NOW)
    assert av["state"] == "available" and av["families"]["ipv6"]["state"] == "not_required"


# ---- freshness
def test_a_stale_director_status_is_unknown_not_healthy():
    old = runtime("master", at=NOW - timedelta(seconds=enc.RUNTIME_STALE_SECONDS + 60))
    res = run([host("d1", serving=["dot"], gate=True, rt=old)])
    av = res["availability"]
    assert not res["verified"] and av["state"] == "unknown"
    assert av["directors"][0]["vrrp_state"] == "stale" and av["directors"][0]["eligibility"] == "unknown"


def test_an_unreachable_director_is_unknown_not_an_outage_it_cannot_confirm():
    res = run([host("d1", online=False, serving=["dot"], gate=True, rt=runtime("master"))])
    av = res["availability"]
    assert av["state"] == "unknown" and av["directors"][0]["vrrp_state"] == "offline" and not res["verified"]


def test_an_agent_that_reports_no_runtime_evidence_is_unknown_never_eligible():
    res = run([host("d1", serving=["dot"], gate=None, rt=None)])
    assert not res["verified"] and res["availability"]["directors"][0]["eligibility"] == "unknown"


def test_a_confirmed_outage_needs_fresh_observations():
    # One fresh FAULT plus one stale director: the other might own the VIPs, so it is unknown.
    stale = host("d2", serving=["dot"], gate=True, rt=runtime("master", at=NOW - timedelta(hours=1)))
    assert avail([d("d1", "fault"), stale])["state"] == "unknown"


# ---- backend probes never stand in for the VIP
def test_backend_probes_succeeding_while_the_vip_is_unavailable_is_still_an_outage():
    res = run([d("d1", "fault")])
    assert stage(res, "backends") == "done" and stage(res, "readiness") == "done"
    assert res["availability"]["state"] == "outage" and not res["verified"]


# ---- recovery
def test_recovery_after_eligibility_and_vip_ownership_return():
    assert run([d("d1", "fault")])["state"] == "outage"
    back = run([d("d1", "master")])
    assert back["verified"] and back["state"] == "verified" and back["availability"]["state"] == "available"


# ---- the plain DNS warning
def test_the_plain_dns_outage_warning_persists_while_no_director_owns_the_vips_and_clears_on_recovery():
    dirs = [d("d1", "backup", gate="eligible")]
    risk = enc.plain_dns_risk(dirs, avail(dirs))
    assert risk["plain_dns_at_risk"] and risk["plain_dns_outage"] and "plain DNS is down" in risk["note"]
    dirs = [d("d1", "fault")]
    assert enc.plain_dns_risk(dirs, avail(dirs))["plain_dns_at_risk"]
    dirs = [d("d1", "master")]
    ok = enc.plain_dns_risk(dirs, avail(dirs))
    assert not ok["plain_dns_at_risk"] and not ok["plain_dns_outage"]


def test_unknown_ownership_raises_a_distinct_warning_not_a_green_state():
    dirs = [host("d1", online=False, serving=["dot"], gate=True, rt=runtime("master"))]
    r = enc.plain_dns_risk(dirs, avail(dirs))
    assert r["plain_dns_unknown"] and "cannot be confirmed" in r["note"]


# ---- through observe(): what the database holds is what the verdict uses
def test_observe_takes_eligibility_from_the_standalone_runtime_not_the_in_process_verification(session, zone):
    agent, lb = prepared_zone(session, zone)
    now = enc._now()
    rt = runtime("fault", gate="ineligible", at=now)
    lb.keepalived_state = {"service_model": "explicit", "applied_services": ["dns-udp", "dns-tcp", "dot"],
                           "service_verification": {"state": "verified"}, "runtime": rt}
    session.add(lb)
    session.commit()
    obs = enc.observe(session, zone)
    assert obs.directors[0]["gate_ok"] is False and obs.directors[0]["kernel_ok"] is True
    res = enc.evaluate(session.exec(select(EncryptedZoneConfig)).first(), enc.active_grants(session), obs)
    assert not res["verified"] and res["availability"]["state"] == "outage"


def test_observe_without_runtime_evidence_is_unknown(session, zone):
    agent, lb = prepared_zone(session, zone)
    lb.keepalived_state = {"service_model": "explicit", "applied_services": ["dot"], "service_verification": {"state": "verified"}}
    session.add(lb)
    session.commit()
    assert enc.observe(session, zone).directors[0]["gate_ok"] is None


def test_observe_reports_the_zones_required_families(session, zone):
    prepared_zone(session, zone)
    assert set(enc.observe(session, zone).families) == {f for f, v in (("ipv4", zone.vip), ("ipv6", zone.vip6)) if v}


def test_the_r11_hard_eligibility_gate_is_not_relaxed_by_a_green_availability():
    # Ineligible is ineligible even for a director that holds the VIPs.
    res = run([d("d1", "master", gate="ineligible")])
    assert not res["verified"]


def test_no_end_to_end_query_is_ever_claimed():
    av = run([d("d1", "master")])["availability"]
    assert av["end_to_end"]["measured"] is False and av["end_to_end"]["result"] is None


# ---- legacy AdGuard migration: the refusals are explained, never overridden
@pytest.mark.parametrize("message,needle", [
    ('the admin interface listens on "0.0.0.0:80": with the DoH gateway it must listen on a loopback address', "Expose web UI"),
    ("tls.port_https is set: AdGuard Home would serve its administration interface over HTTPS there; the agent does not change it", "tls.port_https to 0"),
])
def test_a_legacy_adguard_refusal_becomes_actionable_steps_and_the_zone_stays_blocked(message, needle):
    ag = {"state": "error", "message": message, "tls_listeners": False, "doh_backend": False}
    res = ev(cfg("doh"), [host("d1", "doh", serving=[])], [host("b1", "doh", adguard=ag)])
    assert stage(res, "backends") == "pending" and not res["verified"] and not enc.directors_may_serve(res)
    assert any(message in b for b in res["blockers"]), "the agent's own refusal is shown"
    assert any(needle in b and "what to do" in b for b in res["blockers"]), res["blockers"]


def test_an_unrelated_adguard_error_gets_no_invented_advice():
    assert enc.migration_hint("connection refused") is None and enc.migration_hint(None) is None
