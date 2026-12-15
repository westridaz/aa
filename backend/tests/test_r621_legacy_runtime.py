"""R6.2.1: runtime evidence for legacy plain DNS.

Live TEST: all encrypted protocols off, the director healthy (VIPs held, four plain IPVS services, gate
exit 0), yet the page showed "unknown" because the legacy configuration's status carried no `runtime`
object. The agent now reports it for every enabled director; these tests state what the manager does with
each shape of status, through the same observe()/API path the page uses. Older agents that genuinely
cannot report runtime evidence stay unknown (conservative): no cached `vip_owner` flag stands in for it.
"""
from __future__ import annotations

from datetime import timedelta

from sqlmodel import select

from app import encrypted as enc
from app.models import EncryptedZoneConfig
from tests.test_r6_encrypted import prepared_zone, runtime

BASE = "/api/encrypted-dns"


def legacy_status(rt=None, **flags):
    """What GET /v1/keepalived returns for the legacy plain-DNS IPVS configuration."""
    st = {"state": "ready", "vip_owner": flags.get("v4", True), "vip6_owner": flags.get("v6", True),
          "ipvs": {"present": True, "services": 4, "diagnostics": {"keepalived_running": True}},
          "config_transaction": {"result": "unchanged"}}
    if rt is not None:
        st["runtime"] = rt
    return st


def plain_zone(session, zone, state):
    agent, lb = prepared_zone(session, zone)
    cfg = session.exec(select(EncryptedZoneConfig)).first()
    cfg.enabled = False                      # all encrypted protocols off: legacy plain DNS
    session.add(cfg)
    enc.revoke(session, "dot")
    lb.keepalived_state = state
    session.add(lb)
    session.commit()
    return lb


def zone_view(client, zone, headers):
    return client.get(f"{BASE}/zones/{zone.id}", headers=headers).json()


def fresh(role="master", **kw):
    return runtime(role, at=enc._now(), **kw)


def test_legacy_plain_dns_with_both_vips_held_is_available_and_the_warning_is_gone(client, session, zone, admin_headers):
    plain_zone(session, zone, legacy_status(fresh("master")))
    z = zone_view(client, zone, admin_headers)
    assert z["availability"]["state"] == "available"
    assert z["plain_dns"]["plain_dns_at_risk"] is False and z["plain_dns"]["plain_dns_unknown"] is False
    d = z["directors"][0]
    assert d["eligible"] is True and d["runtime"]["vrrp_state"] == "master" and d["runtime"]["fresh"] is True
    assert d["runtime"]["vip_owner"] == {"ipv4": True, "ipv6": True}


def test_legacy_plain_dns_with_neither_vip_held_is_a_confirmed_outage(client, session, zone, admin_headers):
    plain_zone(session, zone, legacy_status(fresh("backup"), v4=False, v6=False))
    z = zone_view(client, zone, admin_headers)
    assert z["availability"]["state"] == "outage" and z["plain_dns"]["plain_dns_outage"] is True


def test_a_healthy_backup_beside_a_healthy_master_is_available(session, zone):
    obs = enc.Observed(directors=[{"name": "d1", "online": True, "runtime": fresh("master"), "serving": []},
                                  {"name": "d2", "online": True, "runtime": fresh("backup"), "serving": []}],
                       backends=[], families=("ipv4", "ipv6"))
    av = enc.zone_availability(obs)
    assert av["state"] == "available" and av["healthy_standby"] == ["d2"]


def test_stopped_keepalived_is_not_available_even_though_the_old_flags_say_owner(client, session, zone, admin_headers):
    st = legacy_status(fresh("stopped", gate="ineligible", v4=False, v6=False))
    plain_zone(session, zone, st)
    z = zone_view(client, zone, admin_headers)
    assert z["availability"]["state"] == "outage" and z["directors"][0]["runtime"]["vrrp_state"] == "stopped"


def test_missing_ipvs_services_fault_the_director(client, session, zone, admin_headers):
    plain_zone(session, zone, legacy_status(fresh("fault", gate="ineligible", v4=False, v6=False)))
    z = zone_view(client, zone, admin_headers)
    assert z["availability"]["state"] == "outage" and z["plain_dns"]["plain_dns_at_risk"] is True


def test_partial_ownership_is_partial(client, session, zone, admin_headers):
    plain_zone(session, zone, legacy_status(fresh("master", v6=False)))
    z = zone_view(client, zone, admin_headers)
    assert z["availability"]["state"] == "partial"
    assert z["availability"]["families"]["ipv4"]["state"] == "owned" and z["availability"]["families"]["ipv6"]["state"] == "unowned"


def test_an_older_agent_without_runtime_evidence_stays_unknown_whatever_its_cached_flags_say(client, session, zone, admin_headers):
    plain_zone(session, zone, legacy_status(None))       # vip_owner / vip6_owner true, no runtime, as R6.2.0 agents sent
    z = zone_view(client, zone, admin_headers)
    assert z["availability"]["state"] == "unknown" and z["plain_dns"]["plain_dns_unknown"] is True
    assert z["directors"][0]["eligible"] is None
    assert z["availability"]["directors"][0]["vip_owner"] == {"ipv4": False, "ipv6": False}, "cached flags are never promoted to ownership"


def test_a_stale_observation_is_unknown_and_a_fresh_one_clears_the_warning(client, session, zone, admin_headers):
    old = runtime("master", at=enc._now() - timedelta(seconds=enc.RUNTIME_STALE_SECONDS + 30))
    lb = plain_zone(session, zone, legacy_status(old))
    assert zone_view(client, zone, admin_headers)["plain_dns"]["plain_dns_unknown"] is True
    lb.keepalived_state = legacy_status(fresh("master"))         # the next status collection
    session.add(lb)
    session.commit()
    z = zone_view(client, zone, admin_headers)           # Refresh: the page reads what the last collection stored
    assert z["plain_dns"]["plain_dns_unknown"] is False and z["availability"]["state"] == "available"


def test_repeated_refreshes_without_a_new_collection_do_not_invent_freshness(client, session, zone, admin_headers):
    old = runtime("master", at=enc._now() - timedelta(seconds=enc.RUNTIME_STALE_SECONDS + 30))
    plain_zone(session, zone, legacy_status(old))
    for _ in range(3):
        assert zone_view(client, zone, admin_headers)["availability"]["state"] == "unknown"


def test_plain_to_encrypted_and_back_keeps_the_evidence_and_the_verdict(client, session, zone, admin_headers):
    lb = plain_zone(session, zone, legacy_status(fresh("master")))
    assert zone_view(client, zone, admin_headers)["availability"]["state"] == "available"
    # encrypted: explicit model, same runtime evidence
    lb.keepalived_state = {**legacy_status(fresh("master")), "service_model": "explicit",
                           "applied_services": ["dns-udp", "dns-tcp", "dot"], "service_verification": {"state": "verified"}}
    session.add(lb)
    session.commit()
    z = zone_view(client, zone, admin_headers)
    assert z["availability"]["state"] == "available" and z["directors"][0]["kernel_services_verified"] is True
    # back to legacy plain DNS after disable / revocation
    lb.keepalived_state = legacy_status(fresh("master"))
    session.add(lb)
    session.commit()
    z = zone_view(client, zone, admin_headers)
    assert z["availability"]["state"] == "available" and z["directors"][0]["kernel_services_verified"] is None
    # and the encrypted-protocol verdict is still blocked on authorization, not on missing evidence
    dot = next(p for p in z["protocols"] if p["protocol"] == "dot")
    assert dot["status"]["state"] == "off"


def test_the_false_green_protection_is_intact_for_an_encrypted_zone_in_fault(session, zone):
    lb = plain_zone(session, zone, legacy_status(fresh("fault", gate="ineligible", v4=False, v6=False)))
    cfg = session.exec(select(EncryptedZoneConfig)).first()
    cfg.enabled = True
    session.add(cfg)
    from app.models import EncryptedActivation
    row = session.exec(select(EncryptedActivation)).first()
    row.enabled = True
    session.add(row)
    lb.keepalived_state = {**lb.keepalived_state, "service_model": "explicit", "applied_services": ["dns-udp", "dns-tcp", "dot"],
                           "service_verification": {"state": "verified"}}
    session.add(lb)
    session.commit()
    res = enc.evaluate(cfg, enc.active_grants(session), enc.observe(session, zone))
    assert not res["verified"] and res["availability"]["state"] == "outage"
