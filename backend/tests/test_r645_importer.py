"""R6.4.5, the manager's side of the certificate importer: its report, the alert when it fails or falls silent, and certificates of any lifetime.
The importer itself is tested in importer/ and, against this manager, in boundary_cert_importer.py."""
from __future__ import annotations

from datetime import timedelta

import pytest
from sqlmodel import select

from app import certdelivery, certmgr
from app.models import AuditEntry, Certificate, CertificateGeneration, CertificateSource, utcnow
from tests.test_r643_delivery import _on, w  # noqa: F401 - fixtures are used by name
from tests.synthetic_certs import fullchain, make_ca, make_leaf, pem_key
from tests.test_r642_certificates import _limiter, importer, make_source, push, root  # noqa: F401 - fixtures are used by name


def body(ca, days, since=0.0):
    leaf, key = make_leaf(ca, days=days, start_offset_days=since)
    return {"fullchain_pem": fullchain(leaf), "privkey_pem": pem_key(key)}


def report(c, src, token=None, **b):
    return c.post(f"/api/certificates/import/{src['id']}/report", json={"state": "unchanged", "ok": True, "failures": 0, "interval_seconds": 900, "version": "1.0", **b},
                  headers={"Authorization": f"Bearer {token or src['token']}"})


def view(client, headers):
    return client.get("/api/certificates/sources", headers=headers).json()[0]["importer"]


# =========================================================================== lifetimes
@pytest.mark.parametrize("days,warn,crit", [(6, 2, 1), (45, 14, 5), (90, 14, 5), (200, 14, 5), (398, 14, 5)])
def test_a_fresh_certificate_of_any_lifetime_is_fine_and_is_due_in_its_last_third(client, admin_headers, importer, root, session, days, warn, crit):  # noqa: F811
    src = make_source(client, admin_headers, root, warn_days=warn, critical_days=crit)
    assert push(importer, src, body(root, days)).status_code == 200
    e = client.get("/api/certificates", headers=admin_headers).json()["certificates"][0]["expiry"]
    assert e["state"] == "ok" and e["renewal_window"] is False and e["thresholds_fit"] is True
    g = session.exec(select(CertificateGeneration)).one()
    na, nb = certmgr._aware(g.not_after), certmgr._aware(g.not_before)

    def at(part):
        return certmgr.expiry(na, warn, crit, na - (na - nb) * part, nb)
    assert at(0.34)["renewal_window"] is False and at(0.33)["renewal_window"] is True
    assert at(0.01)["state"] == "critical" and certmgr.expiry(na, 14, 5, na, nb)["state"] == "expired"


def test_the_administrators_thresholds_count_as_set_and_a_lifetime_they_do_not_fit_is_said():
    now = utcnow()
    for left, want in ((15, "ok"), (13, "warning"), (4, "critical")):
        assert certmgr.expiry(now + timedelta(days=left), 14, 5, now, now - timedelta(days=90 - left))["state"] == want
    e = certmgr.expiry(now + timedelta(days=6), 14, 5, now, now)
    assert e["state"] == "warning" and e["thresholds_fit"] is False
    assert certmgr.expiry(now + timedelta(days=6), 2, 1, now, now)["thresholds_fit"] is True


def test_the_change_from_90_to_45_days_is_a_renewal_and_an_old_certificate_stays_stale(client, admin_headers, importer, root, session):  # noqa: F811
    src = make_source(client, admin_headers, root)
    old = body(root, 90, -20)                                   # ends in 70 days
    assert push(importer, src, old).json()["outcome"] == "created"
    r = push(importer, src, body(root, 45))                     # issued now, ends in 45: sooner, but newer
    assert r.status_code == 200 and r.json()["outcome"] == "renewal"
    assert push(importer, src, old).json()["outcome"] == "duplicate"
    session.expire_all()
    assert session.exec(select(Certificate)).one().current_generation_id == session.exec(select(CertificateGeneration).where(CertificateGeneration.number == 2)).one().id
    for stale in (body(root, 30, -5), body(root, 44, -0.02)):   # issued before, or not clearly later than, the current one
        r = push(importer, src, stale)
        assert r.status_code == 409 and r.json()["detail"] == "stale_generation"
    # a host is told that the earlier end date is meant; without an earlier, longer generation it is not
    cert = session.exec(select(Certificate)).one()
    gens = {g.number: g for g in session.exec(select(CertificateGeneration)).all()}
    assert certdelivery.ends_sooner(session, cert, gens[2]) is True and certdelivery.ends_sooner(session, cert, gens[1]) is False


def test_a_longer_lived_certificate_that_ends_sooner_is_not_a_renewal(client, admin_headers, importer, root):  # noqa: F811
    src = make_source(client, admin_headers, root)
    assert push(importer, src, body(root, 60, -1)).status_code == 200
    odd = body(root, 58, -0.0)                                  # shorter life, issued a day later: a change of lifetime
    assert push(importer, src, odd).status_code == 200
    assert push(importer, src, body(root, 90, -40)).status_code == 409


# =========================================================================== the report
def test_the_report_needs_the_import_token_and_changes_only_the_note(client, admin_headers, importer, root, session):  # noqa: F811
    src = make_source(client, admin_headers, root)
    assert view(client, admin_headers)["state"] == "never"
    assert report(importer, src, token="wrong").status_code == 401
    assert report(client, src).status_code == 403                # not from an allowed network
    assert client.post(f"/api/certificates/import/{src['id']}/report", json={}, headers=admin_headers).status_code == 401
    before = len(session.exec(select(AuditEntry)).all())
    assert report(importer, src).status_code == 200
    v = view(client, admin_headers)
    assert v["state"] == "ok" and v["interval_seconds"] == 900 and v["version"] == "1.0" and v["seen_at"]
    session.expire_all()
    assert len(session.exec(select(AuditEntry)).all()) == before and session.exec(select(Certificate)).all() == []
    client.post(f"/api/certificates/sources/{src['id']}/revoke", headers=admin_headers)
    assert report(importer, src).status_code == 401 and view(client, admin_headers)["state"] == "off"


def test_nothing_strange_in_a_report_is_kept(client, admin_headers, importer, root):  # noqa: F811
    src = make_source(client, admin_headers, root)
    key = "-----BEGIN PRIVATE KEY----- x"
    for bad in ({"state": key}, {"state": 5}, {"state": "A B"}, {"version": key}, {"failures": key, "ok": "yes"}, {"interval_seconds": 10**12}, {"interval_seconds": True}, {"extra": key}):
        assert report(importer, src, **bad).status_code == 200
        v = view(client, admin_headers)
        assert "PRIVATE" not in str(v) and v["interval_seconds"] <= 86400 and isinstance(v["failures"], int)
    assert importer.post(f"/api/certificates/import/{src['id']}/report", content=b"[1]", headers={"Authorization": f"Bearer {src['token']}"}).status_code == 422


def test_failing_and_silent_importers_are_told_once_and_a_single_failure_is_not(client, admin_headers, importer, root, session):  # noqa: F811
    src = make_source(client, admin_headers, root)
    st, ev = {}, {"cert_import_failed": True}

    def told(now=None):
        session.expire_all()
        return [m for _, k, m in certdelivery.notifications(session, st, ev, now) if k == "cert_import_failed"]
    assert told(utcnow() + timedelta(days=400)) == []           # never used: nothing is expected of it
    report(importer, src, ok=False, state="pair_mismatch", failures=1)
    assert view(client, admin_headers)["state"] == "trouble" and told() == []
    report(importer, src, ok=False, state="pair_mismatch", failures=3)
    first = told()
    assert len(first) == 1 and "3 times" in first[0] and "pair_mismatch" in first[0] and told() == []
    report(importer, src)
    assert told() == [] and view(client, admin_headers)["state"] == "ok"
    assert told(utcnow() + timedelta(minutes=59)) == []
    assert "no longer reports" in told(utcnow() + timedelta(minutes=61))[0]
    # a slow interval is not silence
    row = session.exec(select(CertificateSource)).one()
    report(importer, src, interval_seconds=6 * 3600)
    session.refresh(row)
    assert certmgr.importer_view(row, utcnow() + timedelta(hours=23))["state"] == "ok"
    assert certmgr.importer_view(row, utcnow() + timedelta(hours=25))["state"] == "silent"


def test_an_existing_database_gets_the_new_columns():
    from app.database import _ADDED_COLUMNS
    have = set(_ADDED_COLUMNS["certificatesource"])
    assert have == {f for f in CertificateSource.model_fields if f.startswith("importer_")}


def test_the_root_certificate_is_synthetic():
    assert "Synthetic" in make_ca().cert.subject.rfc4514_string()


# =========================================================================== found by the integrated rehearsal: a renewal while another host is away
def _two_hosts(session, zone_name="lab"):
    from app import encrypted as enc
    from app.models import Agent, EncryptedZoneConfig, Server, Zone
    zone = Zone(name=zone_name, slug=zone_name)
    session.add(zone)
    session.commit()
    session.add(EncryptedZoneConfig(zone_id=zone.id, protocol="dot", enabled=True, service_hostname="dns.test.invalid", port=853, environment="test"))
    exp = (utcnow() + timedelta(days=60)).isoformat()
    out = []
    for n in (1, 2):
        a = Agent(name=f"h{n}", url=f"https://10.0.0.{n}:8443", address=f"10.0.0.{n}", port=8443, cert_pem="x", zone_id=zone.id, status="online",
                  info={"activation": [{"kind": "dot"}]}, encrypted_state={"certificates": {"certificate": {"names": ["*.test.invalid"], "not_after": exp, "fingerprint": "f"}}})
        session.add(a)
        session.commit()
        s = Server(name=f"h{n}", url=f"http://10.0.0.{n}", agent_id=a.id, zone_id=zone.id, agent_state={"state": "ready"})
        session.add(s)
        session.commit()
        out.append((a, s))
    enc.authorize(session, "dot", scope="test", days=1, by="t")
    return enc, zone, out


def test_a_host_that_is_away_does_not_take_the_listener_from_another_one(session, monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "encrypted_dns_release_lock", False)
    enc, zone, [(a1, s1), (a2, s2)] = _two_hosts(session)
    full = enc.backend_roles(session, zone, s1)
    assert full["adguard_tls"]["tls_listeners"] == {"server_name": "dns.test.invalid", "dot_port": 853}
    # the second host loses its power: nothing is known about its certificate any more
    a2.status, a2.encrypted_state = "offline", None
    session.add(a2)
    session.commit()
    assert "adguard_tls" not in enc.backend_roles(session, zone, s1)          # a listener that is not there yet is not added: the gate is the zone's
    s1.agent_state = {"state": "ready", "tls_listeners": True}
    session.add(s1)
    session.commit()
    assert enc.backend_roles(session, zone, s1) == full                       # one that is there stays
    a1.encrypted_state = {"certificates": {"certificate": {**a1.encrypted_state["certificates"]["certificate"], "not_after": (utcnow() - timedelta(days=1)).isoformat()}}}
    assert "adguard_tls" in enc.backend_roles(session, zone, s1)              # even with an expired certificate: the renewal must reach it
    # and it goes when the operator says so, or when the host lost the grant
    a1.info = {"activation": []}
    assert "adguard_tls" not in enc.backend_roles(session, zone, s1)
    a1.info = {"activation": [{"kind": "dot"}]}
    enc.revoke(session, "dot")
    assert enc.backend_roles(session, zone, s1) == {}


def test_a_host_with_a_listener_that_only_stored_the_certificate_gets_it_once_more(w, session):  # noqa: F811
    from app.models import Server
    a = w.f.add("one", 1)
    w.push(60)
    w.authorise(a)
    verified, a.deliver_as = type(a).deliver, "stored"

    def deliver(body):
        verified(a, body)
        a.last["phase"] = a.deliver_as
    a.deliver = deliver
    w.rollout(canary=a)
    w.tick(4)
    assert w.state(a)["state"] == "stored" and len(a.received) == 1                    # no listener: stored is the whole truth, and it stays at one
    s = session.get(Server, a.server_id)
    s.agent_state = {"tls_listeners": True}
    session.add(s)
    session.commit()
    a.deliver_as = "verified"
    late = utcnow() + timedelta(minutes=6)
    w.tick(3, late)
    assert w.state(a)["state"] == "verified" and len(a.received) == 2
    # a host that keeps saying "stored" is not sent the key again and again
    a.deliver_as = "stored"
    w.push(70)
    w.rollout(canary=a)
    for n in range(12):
        w.tick(1, late + timedelta(minutes=6 * n))
    assert w.state(a)["state"] == "stored" and len(a.received) == 4
    assert w.view()["hosts"][0]["reason"] == "listener_added" and w.view()["rollout"]["state"] == "completed"
