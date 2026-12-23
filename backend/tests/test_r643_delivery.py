"""R6.4.3: staged certificate delivery, seen from the manager. Synthetic certificates; the host is a fake that answers like the real
agent's delivery endpoint (the real agent is exercised by tests/agent_delivery_e2e.py in its own CI step)."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app import alerts, certdelivery, certmgr
from app.agent_client import AgentError
from app.config import settings
from app.database import engine
from app.main import app
from app.models import (Agent, AuditEntry, Certificate, CertificateAssignment, CertificateGeneration, CertificateRollout, LbMode,
                        LoadBalancer, Server, Zone)
from app.routers import certificates as certs_router
from tests.synthetic_certs import bundle, make_ca

NAMES = ["*.test.invalid", "test.invalid"]
PEER = "10.9.0.5"


class Host:
    """One agent: it holds a store, and it can be told to misbehave."""

    def __init__(self, name):
        self.name, self.online, self.authorized, self.old = name, True, True, False
        self.live = self.last = None           # last: the last delivery's status
        self.fail = self.refuse = None         # a verification that fails; a refusal word
        self.slow = self.lose_answer = False
        self.received, self.polls = [], 0
        self.mirror = {"enabled": False, "state": "off", "leaf_fingerprint": "", "existing_leaf_fingerprint": ""}

    def status(self):
        s = {"authorized": self.authorized, "phase": "idle", **(self.last or {}), "mirror": self.mirror}
        s["live"] = self.live
        return s

    def deliver(self, body):
        self.received.append(body)
        if self.refuse:
            raise AgentError(f"POST /v1/certificates/delivery -> HTTP 409: {self.refuse}", status_code=409)
        exp = body["_not_after"]
        if self.live and not body["allow_older"] and self.live["not_after"] > exp:
            raise AgentError("POST /v1/certificates/delivery -> HTTP 409: older_than_live", status_code=409)
        ids = {k: body[k] for k in ("delivery_id", "generation", "leaf_fingerprint", "chain_fingerprint")}
        if self.fail:
            self.last = {**ids, "phase": "rolled_back", "reason": self.fail, "rollback_proven": True}
            return
        self.live = {"leaf_fingerprint": ids["leaf_fingerprint"], "chain_fingerprint": ids["chain_fingerprint"], "not_after": exp, "managed": True}
        self.last = {**ids, "phase": "verifying" if self.slow else "verified",
                     "checks": [{"protocol": "dot", "family": f, "ok": True, "result": "served", "private_key_pem": "never stored"} for f in ("ipv4", "ipv6")]}
        m = body["mirror"]
        self.mirror["enabled"] = m["enabled"]
        if not m["enabled"]:
            self.mirror["state"] = "off"
        elif self.mirror["existing_leaf_fingerprint"] in ("", self.mirror["leaf_fingerprint"], m["takeover_fingerprint"]):
            self.mirror.update(state="current", leaf_fingerprint=ids["leaf_fingerprint"], existing_leaf_fingerprint=ids["leaf_fingerprint"])
        else:
            self.mirror["state"] = "takeover_required"


class Fleet:
    def __init__(self, session):
        self.session, self.hosts, self.by_url = session, {}, {}

    def add(self, name, n, zone=None):
        a = Agent(name=name, url=f"https://10.0.0.{n}:8443", address=f"10.0.0.{n}", port=8443, cert_pem="x", zone_id=zone)
        self.session.add(a)
        self.session.commit()
        self.session.refresh(a)
        s = Server(name=name, url=f"http://10.0.0.{n}:3000", agent_id=a.id, zone_id=zone)
        self.session.add(s)
        self.session.commit()
        self.session.refresh(s)
        h = self.hosts[name] = self.by_url[a.url] = Host(name)
        h.server_id, h.agent_id = s.id, a.id
        return h

    def client(self, agent):
        fleet, host = self, self.by_url[agent.url]

        class C:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *_):
                return None

            async def cert_delivery_status(self):
                host.polls += 1
                if not host.online:
                    raise AgentError("GET /v1/certificates/delivery failed: timed out")
                if host.old:
                    raise AgentError("GET /v1/certificates/delivery -> HTTP 404: 404 page not found", status_code=404)
                return json.loads(json.dumps(host.status()))

            async def cert_deliver(self, body):
                with Session(engine) as s:
                    g = s.exec(select(CertificateGeneration).where(CertificateGeneration.leaf_fp == body["leaf_fingerprint"],
                                                                   CertificateGeneration.chain_fp == body["chain_fingerprint"])).one()
                    exp = certmgr._iso(g.not_after)
                host.deliver({**body, "_not_after": exp})
                if host.lose_answer:
                    host.lose_answer = False
                    raise AgentError("POST /v1/certificates/delivery failed: timed out")
                return host.status()
        del fleet
        return C()


@pytest.fixture(autouse=True)
def _on(monkeypatch):
    monkeypatch.setattr(settings, "encrypted_dns_release_lock", False)
    monkeypatch.setattr(settings, "certificate_delivery_enabled", True)
    monkeypatch.setattr(certdelivery, "_lock", None)
    certs_router.import_limiter.reset()


@pytest.fixture
def root():
    return make_ca()


class World:
    def __init__(self, client, headers, session, root, fleet):
        self.c, self.h, self.s, self.root, self.f = client, headers, session, root, fleet
        self.importer = TestClient(app, base_url="http://testserver", client=(PEER, 50000))
        r = client.post("/api/certificates/sources", headers=headers,
                        json={"name": "src", "ip_allow": ["10.9.0.0/24"], "name_allow": NAMES, "trust_anchors_pem": root.pem})
        self.src = r.json()

    def push(self, days):
        b = bundle(self.root, days=days)
        r = self.importer.post(f"/api/certificates/import/{self.src['id']}", json=b.body(), headers={"Authorization": f"Bearer {self.src['token']}"})
        assert r.status_code == 200, r.text
        self.cid = r.json()["certificate_id"]
        self.last_key = b.privkey_pem
        return r.json()["generation"]

    def authorise(self, *hosts):
        for h in hosts:
            r = self.c.post(f"/api/certificates/{self.cid}/assignments", headers=self.h, json={"server_id": h.server_id, "consumers": ["adguard_tls"]})
            assert r.status_code == 201, r.text
            h.assignment = r.json()["id"]

    def post(self, path, body=None, headers=None, method="post"):
        return getattr(self.c, method)(f"/api/certificates/{self.cid}{path}", json=body or {}, headers=headers or self.h)

    def rollout(self, canary=None, batch=1, **kw):
        body = {"batch_size": batch, **({"canary_server_id": canary.server_id} if canary else {"without_canary": True}), **kw}
        r = self.post("/rollout", body)
        assert r.status_code == 201, r.text
        return r.json()

    def tick(self, n=1, now=None):
        for _ in range(n):
            asyncio.run(certdelivery.run_once(now))

    def view(self):
        return self.c.get(f"/api/certificates/{self.cid}/delivery", headers=self.h).json()

    def state(self, h):
        return next(x for x in self.view()["hosts"] if x["server_id"] == h.server_id)

    def fp(self, gen):
        self.s.expire_all()
        return self.s.exec(select(CertificateGeneration).where(CertificateGeneration.number == gen)).one().leaf_fp


@pytest.fixture
def w(client, admin_headers, session, root, monkeypatch):
    fleet = Fleet(session)
    monkeypatch.setattr(certdelivery, "make_client", fleet.client)
    return World(client, admin_headers, session, root, fleet)


def three(w):
    hs = [w.f.add(n, 20 + i) for i, n in enumerate(("a", "b", "c"))]
    w.push(60)
    w.authorise(*hs)
    return hs


# --------------------------------------------------------------------------- #
# Locked by default
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("lock,switch", [(True, True), (True, False), (False, False)])
def test_nothing_is_sent_and_nothing_can_be_started_unless_both_switches_allow_it(w, monkeypatch, lock, switch):
    a, *_ = three(w)
    monkeypatch.setattr(settings, "encrypted_dns_release_lock", lock)
    monkeypatch.setattr(settings, "certificate_delivery_enabled", switch)
    for path, body, method in (("/rollout", {"without_canary": True}, "post"), ("/rollout/resume", {}, "post"), (f"/assignments/{a.assignment}/retry", {}, "post"),
                               (f"/assignments/{a.assignment}/mirror", {"enabled": True}, "put"), ("/delivery-policy", {"batch_size": 2}, "put")):
        r = w.post(path, body, method=method)
        assert r.status_code == 403 and r.json()["detail"] == "delivery_not_enabled", path
    w.s.add(CertificateRollout(certificate_id=w.cid, generation_id=1, stage="waves"))      # even one that is in the database already
    w.s.commit()
    w.tick(3)
    assert all(not h.received and h.polls == 0 for h in w.f.hosts.values())
    inv = w.c.get(f"/api/certificates/{w.cid}", headers=w.h).json()
    assert inv["delivery_enabled"] is False and inv["assignments"][0]["delivery"]["state"] == "not_enabled"


def test_the_shipped_defaults_are_off():
    from app.config import Settings
    assert Settings.model_fields["certificate_delivery_enabled"].default is False
    assert Settings.model_fields["encrypted_dns_release_lock"].default is True


def test_every_control_needs_an_administrator(w, editor_headers, viewer_headers):
    a, *_ = three(w)
    for h in (editor_headers, viewer_headers):
        for path, method in (("/rollout", "post"), ("/rollout/pause", "post"), ("/rollout/cancel", "post"), ("/delivery-policy", "put"),
                             (f"/assignments/{a.assignment}/retry", "post"), (f"/assignments/{a.assignment}/mirror", "put")):
            assert w.post(path, {}, headers=h, method=method).status_code == 403, path
    assert w.c.get(f"/api/certificates/{w.cid}/delivery", headers=viewer_headers).status_code == 200


# --------------------------------------------------------------------------- #
# Rollout
# --------------------------------------------------------------------------- #
def test_a_canary_goes_first_and_the_others_follow_in_waves(w):
    a, b, c = three(w)
    assert w.post("/rollout", {}).json()["detail"] == "canary_required"
    w.rollout(canary=b, batch=1)
    assert w.post("/rollout", {"without_canary": True}).json()["detail"] == "rollout_active"
    w.tick()
    assert [len(h.received) for h in (a, b, c)] == [0, 1, 0]
    w.tick(2)                                  # the canary is confirmed, then the first wave of one
    assert sorted(len(h.received) for h in (a, c)) == [0, 1]
    w.tick(6)
    v = w.view()
    assert v["rollout"]["state"] == "completed" and v["approved_generation"] == 1 and v["rollout"]["hosts_done"] == 3
    assert all(w.state(h)["state"] == "verified" and w.state(h)["fingerprint"] == w.fp(1) for h in (a, b, c))
    assert [len(h.received) for h in (a, b, c)] == [1, 1, 1]
    names = {e.action for e in w.s.exec(select(AuditEntry)).all()}
    assert {"cert.rollout.start", "cert.deliver", "cert.rollout.completed"} <= names


def test_distributing_the_same_generation_again_verifies_every_host_again(w):
    a, b, c = three(w)
    w.rollout()
    w.tick(8)
    b.fail = "not_served"
    w.rollout(canary=a, batch=5)
    w.tick(6)
    assert [len(h.received) for h in (a, b, c)] == [2, 2, 2] and w.state(b)["state"] == "failed" and w.view()["rollout"]["state"] == "paused"


def test_a_wave_waits_until_the_running_one_is_verified(w):
    a, b, c = three(w)
    for h in (a, b, c):
        h.slow = True
    w.rollout(batch=2)
    w.tick(4)
    assert [len(h.received) for h in (a, b, c)] == [1, 1, 0] and w.state(a)["state"] == "delivering"
    for h in (a, b):
        h.last["phase"] = "verified"
    c.slow = False
    w.tick(4)
    assert len(c.received) == 1 and w.view()["rollout"]["state"] == "completed"


def test_a_failing_canary_pauses_everything_and_the_others_get_nothing(w):
    a, b, c = three(w)
    b.fail = "not_served"
    w.rollout(canary=b)
    w.tick(5)
    v = w.view()
    assert v["rollout"]["state"] == "paused" and v["rollout"]["reason"] == "canary_failed" and v["approved_generation"] is None
    assert w.state(b)["reason"] == "not_served" and w.state(b)["report"]["rollback_proven"] is True
    assert not a.received and not c.received and len(b.received) == 1
    b.fail = None
    assert w.post("/rollout/resume").status_code == 200
    w.tick(8)
    assert w.view()["rollout"]["state"] == "completed" and len(b.received) == 2


def test_a_failure_in_a_wave_pauses_and_an_operator_can_pause_too(w):
    a, b, c = three(w)
    w.rollout(canary=a)
    assert w.post("/rollout/pause").json()["rollout"]["reason"] == "operator"
    w.tick(3)
    assert not a.received
    assert w.post("/rollout/pause").status_code == 200 and w.post("/rollout/resume").status_code == 200
    assert w.post("/rollout/resume").json()["detail"] == "not_paused"
    b.fail = "plain_dns_stopped"
    w.tick(6)
    v = w.view()
    assert v["rollout"]["state"] == "paused" and v["rollout"]["reason"] == "host_failed" and not c.received
    w.tick(3)
    assert len(b.received) == 1                # a failed host is never tried again by itself


def test_cancelling_returns_the_canary_to_the_approved_generation_and_keeps_the_receiver_from_undoing_it(w):
    a, b, c = three(w)
    w.rollout()
    w.tick(8)
    w.push(90)
    w.rollout(canary=a)
    w.tick()
    assert a.live["leaf_fingerprint"] == w.fp(2) and b.live["leaf_fingerprint"] == w.fp(1)
    assert w.post("/rollout/cancel").json()["rollout"]["state"] == "cancelled"
    w.tick(2)
    assert a.live["leaf_fingerprint"] == w.fp(1) and a.received[-1]["allow_older"] is True and a.received[-1]["withdrawn"] == [w.fp(2)]
    assert w.view()["approved_generation"] == 1 and w.state(a)["generation"] == 1
    assert w.post("/rollout/cancel").json()["detail"] == "no_active_rollout"


def test_an_approved_rollback_is_distributed_as_one(w):
    a, b, c = three(w)
    w.rollout()
    w.tick(8)
    w.push(90)
    w.rollout()
    w.tick(8)
    assert w.view()["approved_generation"] == 2 and not any(r["allow_older"] for r in a.received)
    assert w.post("/rollback", {"generation": 1, "confirm_fingerprint": w.fp(1)}).status_code == 200
    c.online = False
    w.tick(2)                                  # not distributed yet: hosts keep what they have, and nobody is given the withdrawn one
    assert a.live["leaf_fingerprint"] == w.fp(2)
    n = len(c.received)
    assert w.rollout(canary=a)["rollout"]["kind"] == "rollback"
    w.tick(8)
    v = w.view()
    assert v["approved_generation"] == 1 and v["rollout"]["state"] == "completed"
    assert a.received[-1]["allow_older"] is True and a.received[-1]["withdrawn"] == [w.fp(2)]
    c.online = True
    w.tick(1, datetime.now(timezone.utc) + timedelta(hours=2))
    assert len(c.received) == n + 1 and c.live["leaf_fingerprint"] == w.fp(1)


def test_a_generation_withdrawn_during_its_rollout_stops_it(w):
    a, b, c = three(w)
    w.rollout()
    w.tick(8)
    w.push(90)
    w.rollout(canary=a)
    w.post("/rollback", {"generation": 1, "confirm_fingerprint": w.fp(1)})
    w.tick(3)
    assert w.view()["rollout"]["state"] == "superseded" and {r["generation"] for h in (a, b, c) for r in h.received} == {1}


# --------------------------------------------------------------------------- #
# Automatic renewal
# --------------------------------------------------------------------------- #
def test_a_renewal_is_distributed_by_itself_only_when_asked_and_never_twice(w):
    a, b, c = three(w)
    assert w.post("/delivery-policy", {"auto_rollout": True}, method="put").json()["detail"] == "canary_required"
    assert w.post("/delivery-policy", {"canary_server_id": 9999}, method="put").json()["detail"] == "canary_not_authorised"
    assert w.post("/delivery-policy", {"auto_rollout": True, "canary_server_id": a.server_id, "batch_size": 5}, method="put").status_code == 200
    w.tick(3)
    assert not a.received                      # the first distribution is always an operator's decision
    w.rollout(canary=a)
    w.tick(6)
    w.push(90)
    w.tick(6)
    v = w.view()
    assert v["approved_generation"] == 2 and v["rollout"]["automatic"] is True and all(len(h.received) == 2 for h in (a, b, c))
    a.fail = "not_served"
    w.push(120)
    w.tick(4)
    assert w.view()["rollout"]["state"] == "paused"
    w.post("/rollout/cancel")
    w.tick(4)
    assert w.view()["rollout"]["state"] == "cancelled" and len(a.received) <= 4     # not started again for the same generation


def test_without_the_policy_a_renewal_waits_for_the_operator(w):
    a, *_ = three(w)
    w.rollout()
    w.tick(8)
    w.push(90)
    w.tick(3)
    assert len(a.received) == 1 and w.view()["current_generation"] == 2 and w.view()["approved_generation"] == 1


# --------------------------------------------------------------------------- #
# Offline hosts
# --------------------------------------------------------------------------- #
def test_an_offline_host_does_not_stop_the_others_and_later_gets_only_the_latest(w):
    a, b, c = three(w)
    c.online = False
    w.rollout(canary=a)
    w.tick(8)
    assert w.view()["rollout"]["state"] == "completed" and w.state(c)["state"] == "offline" and w.state(c)["offline_since"]
    for days in (90, 120):
        w.push(days)
        w.rollout(canary=a)
        w.tick(8)
    polls = c.polls
    w.tick(3)
    assert c.polls == polls                    # it is not hammered: the next attempt has a time
    c.online = True
    w.tick(1, datetime.now(timezone.utc) + timedelta(hours=2))
    assert [r["generation"] for r in c.received] == [3] and c.live["leaf_fingerprint"] == w.fp(3)
    w.tick()
    assert w.state(c)["state"] == "verified" and w.state(c)["offline_since"] is None


def test_an_offline_canary_waits_and_a_fleet_that_is_away_is_never_a_success(w):
    a, b, c = three(w)
    a.online = False
    w.rollout(canary=a)
    w.tick(4)
    v = w.view()
    assert v["rollout"]["state"] == "running" and v["rollout"]["stage"] == "canary" and not b.received
    w.post("/rollout/cancel")
    for h in (a, b, c):
        h.online = False
    w.rollout()
    w.tick(8)
    v = w.view()
    assert v["rollout"]["state"] == "running" and v["approved_generation"] is None and v["rollout"]["hosts_offline"] == 3


def test_a_lost_answer_is_settled_from_the_hosts_own_record(w):
    a, *_ = three(w)
    a.lose_answer = True
    w.rollout(canary=a)
    w.tick()
    assert w.state(a)["state"] == "offline"
    w.tick(1, datetime.now(timezone.utc) + timedelta(minutes=5))
    assert w.state(a)["state"] == "verified" and len(a.received) == 1        # read, not sent again


def test_a_delivery_that_never_ends_counts_as_failed(w):
    a, *_ = three(w)
    a.slow = True
    w.rollout(canary=a)
    w.tick(2)
    assert w.state(a)["state"] == "delivering"
    w.tick(1, datetime.now(timezone.utc) + timedelta(minutes=20))
    assert w.state(a)["reason"] == "stalled" and w.view()["rollout"]["state"] == "paused"


# --------------------------------------------------------------------------- #
# Who may receive a key
# --------------------------------------------------------------------------- #
def test_a_host_that_became_a_director_gets_nothing_although_it_was_authorised(w, session):
    a, b, c = three(w)
    z = Zone(name="z", slug="z")
    session.add(z)
    session.commit()
    session.refresh(z)
    session.add(LoadBalancer(name="lb", zone_id=z.id, agent_id=b.agent_id, mode=LbMode.ipvs))
    session.commit()
    w.rollout(canary=a, batch=5)
    w.tick(6)
    assert w.state(b) ["state"] == "blocked" and w.state(b)["reason"] == "director_host" and not b.received and b.polls == 0
    assert w.view()["rollout"]["state"] == "completed"


def test_no_key_is_sent_to_a_host_that_would_refuse_it_or_is_too_old_or_not_authorised_here(w):
    a, b, c = three(w)
    outsider = w.f.add("outsider", 40)
    a.authorized, b.old, c.refuse = False, True, "director_host"
    w.rollout(batch=5)
    w.tick(4)
    assert not a.received and w.state(a)["reason"] == "delivery_not_authorized"
    assert not b.received and w.state(b)["reason"] == "agent_too_old"
    assert w.state(c)["state"] == "blocked" and w.state(c)["reason"] == "director_host"
    assert outsider.polls == 0 and w.view()["rollout"]["state"] == "running"


def test_a_revoked_host_is_left_alone_and_a_later_authorised_one_gets_the_approved_generation(w):
    a, b, c = three(w)
    assert w.c.delete(f"/api/certificates/{w.cid}/assignments/{c.assignment}", headers=w.h).status_code == 200
    w.rollout()
    w.tick(8)
    assert w.view()["rollout"]["state"] == "completed" and not c.received and c.polls == 0
    d = w.f.add("d", 41)
    w.authorise(d)
    w.tick(2)
    assert w.state(d)["state"] == "verified" and w.post(f"/assignments/{c.assignment}/retry").status_code == 404


def test_a_newer_certificate_on_the_host_is_reported_and_not_overwritten(w):
    a, *_ = three(w)
    a.live = {"leaf_fingerprint": "f" * 64, "chain_fingerprint": "e" * 64, "not_after": "2099-01-01T00:00:00+00:00", "managed": False}
    w.rollout(canary=a)
    w.tick(2)
    assert w.state(a)["state"] == "host_newer" and w.view()["rollout"]["reason"] == "canary_host_newer" and a.live["leaf_fingerprint"] == "f" * 64


def test_drift_is_noticed_and_corrected(w):
    a, *_ = three(w)
    w.rollout()
    w.tick(8)
    a.live = {**a.live, "chain_fingerprint": "d" * 64}
    w.tick(1)
    assert len(a.received) == 1                # a host that was just asked is not asked again at once
    w.tick(2, datetime.now(timezone.utc) + timedelta(minutes=6))
    assert len(a.received) == 2 and a.live["chain_fingerprint"] != "d" * 64


# --------------------------------------------------------------------------- #
# The mirror
# --------------------------------------------------------------------------- #
def test_the_mirror_needs_a_confirmation_that_names_the_files_on_the_host(w):
    a, *_ = three(w)
    theirs = "a" * 64
    a.mirror["existing_leaf_fingerprint"] = theirs
    w.rollout(canary=a)
    w.tick(8)
    assert a.received[0]["mirror"] == {"enabled": False, "takeover_fingerprint": ""}
    path = f"/assignments/{a.assignment}/mirror"
    assert w.post(path, {"enabled": "yes"}, method="put").status_code == 422
    assert w.post(path, {"enabled": True, "takeover_fingerprint": "b" * 64}, method="put").json()["detail"] == "confirmation_mismatch"
    assert w.post(path, {"enabled": True}, method="put").status_code == 200
    w.tick(2)
    assert w.state(a)["report"]["mirror"]["state"] == "takeover_required" and w.state(a)["state"] == "verified"
    assert w.post(path, {"enabled": True, "takeover_fingerprint": theirs}, method="put").status_code == 200
    w.tick(2)
    assert a.mirror["state"] == "current" and a.received[-1]["mirror"]["takeover_fingerprint"] == theirs
    n = len(a.received)
    a.mirror["state"] = "foreign_writer"
    w.tick(3, datetime.now(timezone.utc) + timedelta(minutes=6))
    assert len(a.received) == n and w.state(a)["report"]["mirror"]["state"] == "foreign_writer"      # reported, never fought


# --------------------------------------------------------------------------- #
# The key
# --------------------------------------------------------------------------- #
def test_the_key_goes_to_the_host_and_nowhere_else(w, viewer_headers, caplog):
    caplog.set_level("DEBUG")
    a, *_ = three(w)
    w.rollout(canary=a)
    w.tick(8)
    assert a.received[0]["private_key_pem"] == w.last_key
    line = [x for x in w.last_key.splitlines() if x and "-----" not in x][0]
    w.s.expire_all()
    blob = "\n".join([json.dumps(w.view()), w.c.get(f"/api/certificates/{w.cid}", headers=viewer_headers).text]
                     + [json.dumps(e.model_dump(mode="json")) for t in (AuditEntry, CertificateAssignment, CertificateRollout, Certificate) for e in w.s.exec(select(t)).all()]
                     + [r.getMessage() for r in caplog.records])
    assert line not in blob and "PRIVATE KEY" not in blob and "never stored" not in blob


def test_the_service_name_of_the_zone_is_used_when_the_certificate_covers_it(w, session):
    from app.models import EncryptedZoneConfig
    z = Zone(name="z", slug="z")
    session.add(z)
    session.commit()
    session.refresh(z)
    h = w.f.add("a", 20, zone=z.id)
    srv = session.get(Server, h.server_id)
    assert certdelivery.tls_name(session, srv, NAMES) == "test.invalid" and certdelivery.tls_name(session, srv, ["*.x.invalid"]) == "probe.x.invalid"
    session.add(EncryptedZoneConfig(zone_id=z.id, protocol="dot", service_hostname="dns.test.invalid"))
    session.commit()
    assert certdelivery.tls_name(session, srv, NAMES) == "dns.test.invalid" and certdelivery.tls_name(session, srv, ["*.x.invalid"]) == "probe.x.invalid"


def test_the_approved_generation_keeps_its_key_for_hosts_that_return(w):
    a, b, c = three(w)
    w.rollout()
    w.tick(8)
    for d in (70, 80, 90, 100, 110):
        w.push(d)
    w.s.expire_all()
    kept = {g.number for g in w.s.exec(select(CertificateGeneration)).all() if g.key_enc}
    assert kept == {1, 4, 5, 6}


# --------------------------------------------------------------------------- #
# Notifications
# --------------------------------------------------------------------------- #
ALL = {k: True for k in alerts.EVENTS}


def _tell(st, now=None):
    with Session(engine) as s:
        return certdelivery.notifications(s, st, ALL, now)


def test_expiry_is_told_once_per_level_and_works_while_delivery_is_locked(w, monkeypatch):
    monkeypatch.setattr(settings, "encrypted_dns_release_lock", True)
    w.push(60)
    st, now = {}, datetime.now(timezone.utc)
    assert _tell(st, now) == [] and _tell(st, now + timedelta(days=40)) == []
    seen = [[i[1:] for i in _tell(st, now + timedelta(days=d))] for d in (47, 48, 55, 56, 61, 62)]
    assert [len(x) for x in seen] == [1, 0, 1, 0, 1, 0]
    assert "expires in" in seen[0][0][1] and "has expired" in seen[4][0][1] and all(x[0][0] == "cert_expiring" for x in seen if x)
    w.push(90)
    told = _tell(st, now)
    assert [i[:2] for i in told] == [("ok", "cert_renewed")]
    assert _tell(st, now) == []


def test_a_paused_rollout_a_foreign_writer_and_an_old_certificate_on_a_host_are_told_once(w):
    a, b, c = three(w)
    st = {}
    _tell(st)
    a.fail = "not_served"
    w.rollout(canary=a)
    w.tick(2)
    assert [i[1] for i in _tell(st)] == ["cert_delivery_failed"] and _tell(st) == []
    a.fail = None
    w.post("/rollout/resume")
    w.tick(8)
    c.online = False
    w.push(120)
    w.rollout(canary=a)
    w.tick(8)
    b.mirror.update(enabled=False, state="foreign_writer")
    w.tick(1, datetime.now(timezone.utc) + timedelta(minutes=6))
    kinds = [i[1] for i in _tell(st)]
    assert kinds == ["cert_renewed", "cert_foreign_writer"]
    told = _tell(st, datetime.now(timezone.utc) + timedelta(days=50))
    assert [i[1] for i in told] == ["cert_expiring"] and told[0][2].startswith("c still has an older certificate") and "offline" in told[0][2]


def test_an_automatic_rollout_that_cannot_start_is_told(w):
    a, *_ = three(w)
    w.post("/delivery-policy", {"auto_rollout": True, "canary_server_id": a.server_id}, method="put")
    w.rollout(canary=a)
    w.tick(8)
    st = {}
    _tell(st)
    w.c.delete(f"/api/certificates/{w.cid}/assignments/{a.assignment}", headers=w.h)
    w.push(90)
    w.tick(2)
    assert [i[1] for i in _tell(st)] == ["cert_renewed", "cert_delivery_failed"] and _tell(st) == []


def test_the_alert_check_keeps_the_certificate_state(w):
    w.push(10)
    cfg = {"events": ALL, "change_percent": 10}
    with Session(engine) as s:
        assert "cert_expiring" in [i[1] for i in alerts.collect(s, cfg)]
    with Session(engine) as s:
        assert "cert_expiring" not in [i[1] for i in alerts.collect(s, cfg)]


# --------------------------------------------------------------------------- #
# Upgrade
# --------------------------------------------------------------------------- #
def test_a_database_from_r642_gets_the_new_columns(tmp_path):
    import sqlite3
    import subprocess
    import sys
    db = tmp_path / "old.db"
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE certificate (id INTEGER PRIMARY KEY, source_id INTEGER, names_key TEXT, name TEXT, current_generation_id INTEGER, created_at TIMESTAMP)")
    c.execute("CREATE TABLE certificateassignment (id INTEGER PRIMARY KEY, certificate_id INTEGER, server_id INTEGER, consumers JSON, authorised_by TEXT, "
              "authorised_at TIMESTAMP, revoked_at TIMESTAMP, revoked_by TEXT, delivery_state TEXT, delivered_fp TEXT)")
    c.execute("INSERT INTO certificate VALUES (1, 1, 'x', 'x', 1, '2026-12-23 00:00:00')")
    c.execute("INSERT INTO certificateassignment VALUES (1, 1, 1, '[]', 'op', '2026-12-23 00:00:00', NULL, '', 'not_enabled', NULL)")
    c.commit()
    c.close()
    code = ("from app.database import init_db, engine; init_db(); from sqlmodel import Session; from app.models import Certificate, CertificateAssignment\n"
            "with Session(engine) as s:\n a = s.get(CertificateAssignment, 1); c = s.get(Certificate, 1)\n"
            " print(a.delivery_state, a.attempts, a.mirror_enabled, c.auto_rollout, c.batch_size, c.approved_generation_id)")
    import os
    out = subprocess.run([sys.executable, "-c", code], env={**os.environ, "DATABASE_URL": f"sqlite:///{db}"}, capture_output=True, text=True, check=True)
    assert out.stdout.strip().splitlines()[-1] == "not_enabled 0 False False 1 None"
