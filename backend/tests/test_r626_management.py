"""R6.2.6: secure management transport (manager side).

Real code throughout: the CAs and issuance policy (app.mgmt_pki), the per-host specification, the validation rules, the state
the page shows, and the reconcile step with a fake agent that implements the same request/install contract as the real one.
The real Go agent consumes what this code produces in the boundary job (.github/scripts/agent_decode_check.sh).
"""
from __future__ import annotations

import asyncio
import ipaddress

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app import hosts, management, mgmt_pki
from app.agent_client import AgentError
from app.models import ManagementCA, SyncStatus
from app.pki import PkiError, fingerprint
from tests.test_r624_management import CAPS, export, names, set_lan, set_vip, topology

V2 = [*CAPS, "admin-access.v2"]
TRUST = ("192.0.2.0/24", "2001:db8:0:1::/64")


def csr_for(key=None, *, extra_san=None, cn="whatever") -> tuple[str, object]:
    key = key or ec.generate_private_key(ec.SECP256R1())
    b = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
    if extra_san:
        b = b.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(i)) for i in extra_san]), critical=False)
    return b.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode(), key


def v2(session, *agents):
    for a in agents:
        a.info = {**(a.info or {}), "capabilities": V2}
        session.add(a)
    session.commit()


def secure_zone(session, zone, *, redirect=None, failover=False, lan=False, backends=1):
    d_agent, lb, bs = topology(session, zone, backends=backends)
    v2(session, d_agent, *[a for a, _ in bs])
    a, s = bs[0]
    set_vip(session, zone, s, trusted=TRUST, failover=failover)
    zone.mgmt_vip_scheme, zone.mgmt_hop_secure, zone.mgmt_vip_redirect_port = "https", True, redirect
    session.add(zone)
    if lan:
        set_lan(session, s, scheme="https")
    session.commit()
    return d_agent, lb, bs


# ------------------------------------------------------------------ certificate authorities and the issuance policy
def test_the_management_and_hop_cas_are_separate_and_never_the_agent_ca(session):
    from app.pki import ensure_ca as agent_ca
    m, h, a = mgmt_pki.ensure_ca(session, "management"), mgmt_pki.ensure_ca(session, "hop"), agent_ca(session)
    fps = {fingerprint(m.cert_pem), fingerprint(h.cert_pem), fingerprint(a.ca_cert_pem)}
    assert len(fps) == 3, "three independent CAs"
    for row in (m, h):
        c = x509.load_pem_x509_certificate(row.cert_pem.encode())
        assert c.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length == 0
        assert "PRIVATE" not in row.key_enc and row.key_enc != "", "keys are encrypted at rest"
    assert mgmt_pki.ensure_ca(session, "management").id == m.id, "created once"


def test_only_the_public_management_ca_is_ever_offered(session):
    ca = mgmt_pki.public_ca(session, "management")
    assert ca["fingerprint"] == fingerprint(ca["pem"]) and "PRIVATE" not in ca["pem"] and "KEY" not in ca["pem"]
    with pytest.raises(PkiError):
        mgmt_pki.public_ca(session, "hop")


def test_api_download_shows_fingerprint_audits_and_exposes_no_key(client, session, admin_headers, viewer_headers):
    r = client.get("/api/management/ca", headers=viewer_headers)
    assert r.status_code == 200 and set(r.json()) >= {"pem", "fingerprint", "not_after"}
    d = client.get("/api/management/ca.crt", headers=viewer_headers)
    assert d.status_code == 200 and d.headers["content-type"].startswith("application/x-x509-ca-cert")
    assert d.text == r.json()["pem"] and "PRIVATE" not in d.text and d.headers["cache-control"] == "no-store"
    assert client.get("/api/management/ca").status_code in (401, 403)
    log = client.get("/api/audit", headers=admin_headers).json()
    items = log["items"] if isinstance(log, dict) else log
    assert any(e["action"] == "management.ca.download" and r.json()["fingerprint"] in e["detail"] for e in items)


def sign(session, purpose, csr, names_):
    return mgmt_pki.sign(mgmt_pki.ca_material(session, mgmt_pki.CA_OF.get(purpose, "management")), csr, purpose, names_)


def parse(pem):
    return x509.load_pem_x509_certificate(pem.encode())


def test_a_server_certificate_names_exactly_the_authorized_ip_addresses_and_serves_only(session):
    csr, _ = csr_for(extra_san=["203.0.113.99", "192.0.2.1"], cn="attacker.example")  # the request asks for more
    got = sign(session, "server", csr, mgmt_pki.Names(("192.0.2.53", "2001:db8:0:1::53")))
    c = parse(got.cert_pem)
    san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert sorted(str(i) for i in san.get_values_for_type(x509.IPAddress)) == ["192.0.2.53", "2001:db8:0:1::53"], "request names ignored"
    assert c.subject.rfc4514_string() == "CN=aa-management-server", "the subject comes from the manager"
    assert [e.dotted_string for e in c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value] == [ExtendedKeyUsageOID.SERVER_AUTH.dotted_string]
    assert c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    assert (c.not_valid_after_utc - c.not_valid_before_utc).days <= 31, "short lived"
    c.verify_directly_issued_by(parse(mgmt_pki.ensure_ca(session, "management").cert_pem))


def test_hop_certificates_have_their_own_key_usage_and_uri_identities(session):
    cs, _ = csr_for()
    srv = sign(session, "hop-server", cs, mgmt_pki.Names(("192.0.2.20",), (mgmt_pki.backend_uri(7),)))
    cli = sign(session, "hop-client", csr_for()[0], mgmt_pki.Names((), (mgmt_pki.director_uri(3, 11),)))
    ekus = lambda pem: [e.dotted_string for e in parse(pem).extensions.get_extension_for_class(x509.ExtendedKeyUsage).value]  # noqa: E731
    assert ekus(srv.cert_pem) == [ExtendedKeyUsageOID.SERVER_AUTH.dotted_string]
    assert ekus(cli.cert_pem) == [ExtendedKeyUsageOID.CLIENT_AUTH.dotted_string], "a hop client cannot be used as a server"
    uris = parse(cli.cert_pem).extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier)
    assert uris == ["aa-mgmt-hop://zone/3/director/11"]
    hop_ca = parse(mgmt_pki.ensure_ca(session, "hop").cert_pem)
    parse(cli.cert_pem).verify_directly_issued_by(hop_ca)
    with pytest.raises(Exception):  # the browser-facing CA never vouches for hop identities and vice versa
        parse(cli.cert_pem).verify_directly_issued_by(parse(mgmt_pki.ensure_ca(session, "management").cert_pem))


@pytest.mark.parametrize("purpose,names_,why", [
    ("server", mgmt_pki.Names(), "nothing"),
    ("server", mgmt_pki.Names(("192.0.2.1",), ("aa-mgmt-hop://zone/1/director/1",)), "IP addresses only"),
    ("hop-server", mgmt_pki.Names(("192.0.2.1",)), "backend identity"),
    ("hop-server", mgmt_pki.Names(("192.0.2.1",), ("aa-mgmt-hop://zone/1/director/1",)), "backend identity"),
    ("hop-client", mgmt_pki.Names(("192.0.2.1",), ("aa-mgmt-hop://zone/1/director/1",)), "director"),
    ("hop-client", mgmt_pki.Names((), ("aa-mgmt-hop://backend/1",)), "director"),
    ("nonsense", mgmt_pki.Names(("192.0.2.1",)), "unknown purpose"),
])
def test_names_that_do_not_fit_the_purpose_are_never_signed(session, purpose, names_, why):
    with pytest.raises(PkiError):
        sign(session, purpose, csr_for()[0], names_)


def test_a_ca_signs_only_its_own_purposes_and_only_p256_keys_with_valid_signatures(session):
    ok_csr = csr_for()[0]
    with pytest.raises(PkiError, match="does not sign"):
        mgmt_pki.sign(mgmt_pki.ca_material(session, "hop"), ok_csr, "server", mgmt_pki.Names(("192.0.2.1",)))
    with pytest.raises(PkiError, match="P-256"):
        k = rsa.generate_private_key(65537, 2048)
        b = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(k, hashes.SHA256())
        sign(session, "server", b.public_bytes(serialization.Encoding.PEM).decode(), mgmt_pki.Names(("192.0.2.1",)))
    with pytest.raises(PkiError, match="invalid CSR"):
        sign(session, "server", "not a csr", mgmt_pki.Names(("192.0.2.1",)))


def test_there_is_no_route_that_issues_for_an_operator_supplied_address(client, admin_headers):
    for path in ("/api/management/certs", "/api/management/issue", "/api/management/ca/sign", "/api/management/csr"):
        for method in ("post", "put"):
            assert getattr(client, method)(path, headers=admin_headers, json={"address": "203.0.113.5"}).status_code in (404, 405)


# ------------------------------------------------------------------ authorized names come from the records
def test_authorized_names_follow_the_records_and_nothing_else(session, zone):
    d_agent, lb, [(a, s)] = secure_zone(session, zone, lan=True)
    from app.mgmt_pki import HOP_CLIENT, HOP_SERVER, SERVER
    d, b = management.wanted_identities(session, d_agent), management.wanted_identities(session, a)
    assert set(d) == {SERVER, HOP_CLIENT} and set(b) == {SERVER, HOP_SERVER}
    assert d[SERVER].ips == ("192.0.2.53", "2001:db8:0:1::53"), "the director is named for the VIPs it answers on"
    assert d[HOP_CLIENT].uris == (f"aa-mgmt-hop://zone/{zone.id}/director/{d_agent.id}",)
    assert b[HOP_SERVER].uris == (f"aa-mgmt-hop://backend/{a.id}",) and b[HOP_SERVER].ips == ("192.0.2.20",)
    assert set(b[SERVER].ips) == {"192.0.2.20", "2001:db8:0:1::11"}, "the backend's own LAN addresses"
    # an unrelated managed agent is authorized for nothing
    from tests.test_hosts import make_agent
    other = make_agent(session, "other-host", "192.0.2.77", zone)
    assert management.wanted_identities(session, other) == {}
    # http management needs no certificate at all
    zone.mgmt_vip_scheme, zone.mgmt_hop_secure = "http", False
    s.mgmt_lan_scheme = "http"
    session.add(zone)
    session.add(s)
    session.commit()
    assert management.wanted_identities(session, d_agent) == {} and management.wanted_identities(session, a) == {}


def test_directors_of_another_zone_get_another_zones_identity(session, zone):
    d_agent, lb, [(a, s)] = secure_zone(session, zone)
    ident = management.wanted_identities(session, d_agent)["hop-client"].uris
    assert all(f"zone/{zone.id}/" in u for u in ident) and not any("zone/9999/" in u for u in ident)
    spec = management.agent_spec(session, a)
    hop = names(spec)["hop-v4"]
    assert hop["hop_clients"] == [f"aa-mgmt-hop://zone/{zone.id}/director/{d_agent.id}"], "the backend allows its zone's directors only"


def test_failover_authorizes_a_hop_identity_on_every_candidate_backend_only_with_failover(session, zone):
    d_agent, lb, bs = secure_zone(session, zone, backends=2, failover=False)
    assert "hop-server" in management.wanted_identities(session, bs[0][0]) and "hop-server" not in management.wanted_identities(session, bs[1][0])
    zone.mgmt_vip_failover = True
    session.add(zone)
    session.commit()
    assert "hop-server" in management.wanted_identities(session, bs[1][0])


# ------------------------------------------------------------------ the specifications
def test_https_vip_with_the_secure_hop_and_redirect_spec(session, zone):
    d_agent, lb, [(a, s)] = secure_zone(session, zone, redirect=8097)
    d = management.agent_spec(session, d_agent)
    n = names(d)
    assert set(n) == {"vip-v4", "vip-v6", "vip-v4-redirect", "vip-v6-redirect"}
    v = n["vip-v4"]
    assert (v["scheme"], v["cert"], v["upstream_scheme"], v["upstream_mtls"], v["upstream_tls_name"]) == ("https", "management", "https", True, "192.0.2.20")
    assert v["upstream_identity"] == f"aa-mgmt-hop://backend/{a.id}"
    r = n["vip-v6-redirect"]
    assert (r["kind"], r["scheme"], r["port"], r["redirect_to"], r["bind"]) == ("redirect", "http", 8097, "vip-v6", n["vip-v6"]["bind"])
    assert r["trusted"] == n["vip-v6"]["trusted"] and "upstream" not in r
    hop = names(management.agent_spec(session, a))["hop-v4"]
    assert (hop["scheme"], hop["cert"], hop["trusted"]) == ("https", "hop", ["192.0.2.10/32"])
    assert management.spec_needs_v2(d) and management.spec_needs_v2({"listeners": [hop]})
    for k, spec in (("director", d), ("backend", management.agent_spec(session, a))):
        export(f"r626-secure-{k}", spec)


def test_http_management_is_unchanged_and_needs_no_v2(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    set_vip(session, zone, s, trusted=TRUST)
    set_lan(session, s)
    for ag in (d_agent, a):
        assert not management.spec_needs_v2(management.agent_spec(session, ag))
    assert all(x["scheme"] == "http" and "cert" not in x for x in names(management.agent_spec(session, d_agent)).values())


def test_lan_https_and_redirect_use_the_management_identity(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    v2(session, a)
    set_lan(session, s, scheme="https")
    s.mgmt_lan_redirect_port = 8089
    session.add(s)
    session.commit()
    n = names(management.agent_spec(session, a))
    assert n["lan-v4"]["cert"] == "management" and n["lan-v4-redirect"]["redirect_to"] == "lan-v4" and n["lan-v6-redirect"]["bind"] == n["lan-v6"]["bind"]
    export("r626-lan-https-redirect", management.agent_spec(session, a))


# ------------------------------------------------------------------ validation, no downgrade, capability gating
def test_https_on_the_vip_requires_the_authenticated_hop_and_cannot_be_downgraded(session, zone):
    d_agent, lb, [(a, s)] = secure_zone(session, zone)
    with pytest.raises(management.ManagementError, match="authenticated internal transport"):
        management.validate_zone_extras(session, zone, enabled=True, scheme="https", hop_secure=False, redirect_port=None, port=8099, hop_port=8098)
    with pytest.raises(management.ManagementError, match="turned off while VIP management is on"):
        management.validate_zone_extras(session, zone, enabled=True, scheme="http", hop_secure=False, redirect_port=None, port=8099, hop_port=8098)
    with pytest.raises(management.ManagementError, match="plain HTTP"):
        management.validate_zone_extras(session, zone, enabled=True, scheme="http", hop_secure=True, redirect_port=None, port=8099, hop_port=8098)
    zone.mgmt_vip_enabled = False   # explicit withdrawal first: then any setting is allowed again
    assert management.validate_zone_extras(session, zone, enabled=False, scheme="http", hop_secure=False, redirect_port=None, port=8099, hop_port=8098)[0] == "http"


def test_lan_https_cannot_be_turned_back_into_http_while_on(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    set_lan(session, s, scheme="https")
    with pytest.raises(management.ManagementError, match="plain HTTP"):
        management.validate_server_extras(session, s, enabled=True, scheme="http", redirect_port=None, port=8088)


def test_redirect_port_validation(session, zone):
    d_agent, lb, [(a, s)] = secure_zone(session, zone)
    ok = lambda **kw: management.validate_zone_extras(session, zone, enabled=True, scheme="https", hop_secure=True, port=8099, hop_port=8098, **kw)  # noqa: E731
    assert ok(redirect_port=8097)[2] == 8097 and ok(redirect_port=None)[2] is None
    for bad, why in ((8099, "differ from the HTTPS port"), (8098, "differ from the internal backend port"), (53, "reserved"), (80, "reserved"), (443, "reserved"), (500, "between")):
        with pytest.raises(management.ManagementError, match=why):
            ok(redirect_port=bad)
    zone.mgmt_vip_enabled = False   # (withdrawn: otherwise the no-downgrade rule answers first)
    with pytest.raises(management.ManagementError, match="needs the HTTPS scheme"):
        management.validate_zone_extras(session, zone, enabled=True, scheme="http", hop_secure=False, redirect_port=8097, port=8099, hop_port=8098)
    with pytest.raises(management.ManagementError, match="needs the HTTPS scheme"):
        management.validate_server_extras(session, s, enabled=True, scheme="http", redirect_port=8097, port=8088)
    with pytest.raises(management.ManagementError, match="reserved for AdGuard Home's own interface"):
        management.validate_server_extras(session, s, enabled=True, scheme="https", redirect_port=3000, port=8088)


def test_an_agent_without_v2_is_blocked_and_nothing_is_downgraded(session, zone):
    d_agent, lb, [(a, s)] = secure_zone(session, zone)
    a.info = {**a.info, "capabilities": CAPS}   # one component is still old
    session.add(a)
    session.commit()
    be = management.zone_view(session, zone)
    assert be["state"] == "blocked" and "admin-access.v2" in be["reason"] and "plaintext" in be["reason"]
    assert management.server_view(session, s) is not None
    spec = management.agent_spec(session, a)
    out = hosts.AgentOutcome(agent_id=a.id, name="x", status=SyncStatus.unknown, info={"capabilities": CAPS, "desired_hashes": {"admin_access": "old"}})
    puts = []

    class C:
        async def put_role(self, *a_): puts.append(a_)
        async def get_role(self, *a_): return {"state": "ready", "listeners": []}

    p = hosts.AgentPlan(agent_id=a.id, name="x", url="u", cert_pem="x", cert_not_after=None, admin_access=spec, mgmt_names={})
    asyncio.run(hosts._provision_admin_access(C(), p, out, {"admin_access": "old"}))
    assert puts == [] and out.admin_status["state"] == "blocked", "nothing is sent, and the listener the host runs is not replaced"


# ------------------------------------------------------------------ the reconcile step, with an agent that obeys the real contract
class FakeAgent:
    """Implements the agent's identity contract: keys stay here, certificates must match the pending request and purpose."""
    def __init__(self, held=None, fail_csr=False):
        self.held, self.puts, self.removed, self.pending, self.fail_csr = dict(held or {}), [], [], {}, fail_csr
        self.roles = {"admin-access": {"state": "ready", "enabled": True, "listeners": []}}

    async def get_role(self, role):
        return {**self.roles["admin-access"], "identities": list(self.held.values())}

    async def put_role(self, role, spec):
        self.puts.append(spec)

    async def mgmt_csr(self, purpose):
        if self.fail_csr:
            raise AgentError("POST /v1/admin-access/csr -> HTTP 500: disk full", status_code=500)
        csr, key = csr_for()
        self.pending[purpose] = key
        return csr

    async def mgmt_install(self, purpose, cert_pem, ca_pem):
        c = parse(cert_pem)
        assert c.public_key().public_numbers() == self.pending[purpose].public_key().public_numbers(), "the key never left the host"
        san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        self.held[purpose] = {"purpose": purpose, "state": "ok", "days_left": (c.not_valid_after_utc - mgmt_pki._now()).days,
                              "names": [str(i) for i in san.get_values_for_type(x509.IPAddress)],
                              "uris": san.get_values_for_type(x509.UniformResourceIdentifier), "ca_fingerprint": fingerprint(ca_pem)}
        return self.held[purpose]

    async def mgmt_remove(self, purpose):
        self.removed.append(purpose)
        self.held.pop(purpose, None)


def reconcile(session, agent, fake, held=None):
    plan = hosts._agent_plan(session, agent.id)
    out = hosts.AgentOutcome(agent_id=agent.id, name=agent.name, status=SyncStatus.unknown,
                             info={"capabilities": V2, "desired_hashes": {"admin_access": held}})
    asyncio.run(hosts._provision_admin_access(fake, plan, out, {"admin_access": held} if held else {}))
    return out


def test_identities_are_issued_before_the_spec_and_audited(session, zone, client, admin_headers):
    d_agent, lb, [(a, s)] = secure_zone(session, zone)
    fake = FakeAgent()
    out = reconcile(session, d_agent, fake)
    assert set(fake.held) == {"server", "hop-client"} and len(fake.puts) == 1 and out.admin_status["state"] == "ready"
    assert fake.held["server"]["names"] == ["192.0.2.53", "2001:db8:0:1::53"]
    log = client.get("/api/audit", headers=admin_headers).json()
    items = log["items"] if isinstance(log, dict) else log
    issued = [e for e in items if e["action"] == "management.cert.issue"]
    assert {e["detail"].split()[0] for e in issued} == {"purpose=server", "purpose=hop-client"}
    assert all("serial=" in e["detail"] and "names=" in e["detail"] and "PRIVATE" not in e["detail"] for e in issued)


def test_a_current_identity_is_not_reissued_and_a_changed_name_or_near_expiry_is(session, zone):
    d_agent, lb, [(a, s)] = secure_zone(session, zone)
    fake = FakeAgent()
    reconcile(session, d_agent, fake)
    before = dict(fake.held)
    reconcile(session, d_agent, fake)
    assert fake.held == before, "nothing to renew"
    fake.held["server"] = {**fake.held["server"], "days_left": 9}      # inside the renewal window
    reconcile(session, d_agent, fake)
    assert fake.held["server"]["days_left"] >= 29
    zone.mgmt_vip_trusted = ["192.0.2.0/24"]                          # no IPv6 networks: the IPv6 VIP name is no longer authorized
    session.add(zone)
    session.commit()
    reconcile(session, d_agent, fake)
    assert fake.held["server"]["names"] == ["192.0.2.53"]


def test_a_failed_issuance_blocks_the_spec_and_says_why(session, zone):
    d_agent, lb, [(a, s)] = secure_zone(session, zone)
    fake = FakeAgent(fail_csr=True)
    out = reconcile(session, d_agent, fake)
    assert fake.puts == [] and out.admin_status["state"] == "blocked" and "disk full" in out.admin_status["message"]


def test_identities_nothing_refers_to_any_more_are_retired(session, zone):
    d_agent, lb, [(a, s)] = secure_zone(session, zone)
    fake = FakeAgent()
    reconcile(session, d_agent, fake)
    zone.mgmt_vip_enabled = False
    session.add(zone)
    session.commit()
    reconcile(session, d_agent, fake, held="old")
    assert set(fake.removed) == {"server", "hop-client"} and fake.held == {}


def test_a_ca_change_replaces_every_identity_it_issued(session, zone):
    d_agent, lb, [(a, s)] = secure_zone(session, zone)
    fake = FakeAgent()
    reconcile(session, d_agent, fake)
    old = fake.held["server"]["ca_fingerprint"]
    row = mgmt_pki.ensure_ca(session, "management")
    from datetime import datetime, timezone
    row.retired_at = datetime.now(timezone.utc)
    session.add(row)
    session.commit()
    reconcile(session, d_agent, fake)
    assert fake.held["server"]["ca_fingerprint"] != old, "rotation reaches every host on the next pass"


# ------------------------------------------------------------------ what the page may call ready
def lst(name, **kw):
    return {"name": name, "state": "listening", "kind": kw.pop("kind", "vip"), "endpoint": "x", "scheme": "https", "trusted": [], "upstream": "x", **kw}


def report(session, agent, listeners, identities=()):
    from datetime import datetime, timezone
    agent.admin_state = {"status": {"state": "ready", "enabled": True, "listeners": listeners, "identities": list(identities)},
                         "collected_at": datetime.now(timezone.utc).isoformat()}
    session.add(agent)
    session.commit()


GOOD_TLS = {"source": "management", "state": "ok", "covers_bind": True, "days_left": 29, "names": ["192.0.2.53"]}


def test_https_is_never_ready_without_runtime_evidence_of_the_identity_and_the_handshake(session, zone):
    d_agent, lb, [(a, s)] = secure_zone(session, zone)
    ident = [{"purpose": "server", "state": "ok", "names": ["192.0.2.53", "2001:db8:0:1::53"], "days_left": 29}]
    be_ok = [lst("hop-v4", kind="direct", mtls={"client_required": True, "allowed_identities": 1}, tls={**GOOD_TLS, "source": "hop"})]
    report(session, a, be_ok, [{"purpose": "hop-server", "state": "ok", "names": ["192.0.2.20"], "days_left": 13}])

    def zv(listeners):
        report(session, d_agent, listeners, ident)
        return management.zone_view(session, zone)

    base = [lst(n, tls=GOOD_TLS, upstream_tls={"state": "verified", "identity": "x"}) for n in ("vip-v4", "vip-v6")]
    assert zv(base)["state"] == "ready"
    assert zv([lst(n, upstream_tls={"state": "verified"}) for n in ("vip-v4", "vip-v6")])["state"] == "pending", "no reported certificate"
    assert zv([lst(n, tls={**GOOD_TLS, "covers_bind": False}, upstream_tls={"state": "verified"}) for n in ("vip-v4", "vip-v6")])["state"] == "failed"
    assert zv([lst(n, tls={**GOOD_TLS, "state": "expired"}, upstream_tls={"state": "verified"}) for n in ("vip-v4", "vip-v6")])["state"] == "failed"
    assert zv([lst(n, tls=GOOD_TLS) for n in ("vip-v4", "vip-v6")])["state"] == "pending", "no handshake evidence"
    bad = zv([lst(n, tls=GOOD_TLS, upstream_tls={"state": "failed", "error": "unauthorized director"}) for n in ("vip-v4", "vip-v6")])
    assert bad["state"] == "failed" and "unauthorized director" in bad["reason"]
    # the backend that does not demand a client certificate is not a secure hop, whatever the spec says
    report(session, a, [lst("hop-v4", kind="direct", mtls={"client_required": False}, tls={**GOOD_TLS, "source": "hop"})])
    assert zv(base)["state"] == "failed"


def test_the_zone_view_reports_transport_identity_coverage_and_redirect(session, zone):
    d_agent, lb, [(a, s)] = secure_zone(session, zone, redirect=8097)
    ident = [{"purpose": "server", "state": "ok", "names": ["192.0.2.53"], "days_left": 20, "fingerprint": "ab", "ca_fingerprint": "cd"}]
    report(session, a, [lst("hop-v4", kind="direct", mtls={"client_required": True, "allowed_identities": 1}, tls={**GOOD_TLS, "source": "hop"})],
           [{"purpose": "hop-server", "state": "ok", "names": ["192.0.2.20"], "days_left": 10}])
    report(session, d_agent, [lst("vip-v4", tls=GOOD_TLS, upstream_tls={"state": "verified", "identity": f"aa-mgmt-hop://backend/{a.id}"}),
                              lst("vip-v4-redirect", kind="redirect", scheme="http", redirect_to="vip-v4")], ident)
    v = management.zone_view(session, zone)
    assert v["scheme"] == "https" and v["hop_secure"] is True and v["redirect_port"] == 8097
    assert [e["url"].split("://")[0] for e in v["endpoints"]] == ["https", "https"]
    t = v["transport"]
    assert t["mode"] == "mutual-tls" and t["backend"]["requires_client_certificate"] is True and t["backend"]["allowed_directors"] == 1
    d = v["directors"][0]
    cov = {c["address"]: c["covered"] for c in d["identity"]["coverage"]}
    assert cov == {"192.0.2.53": True, "2001:db8:0:1::53": False}, "IPv6 SAN coverage is reported per address"
    assert d["redirect"]["listeners"][0]["listening"] is True and d["agent_supports_https"] is True


def test_the_plaintext_zone_view_says_so(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    set_vip(session, zone, s, trusted=TRUST)
    v = management.zone_view(session, zone)
    assert v["scheme"] == "http" and v["transport"]["mode"] == "plaintext" and v["transport"]["authenticated"] is False


# ------------------------------------------------------------------ API
def test_api_sets_and_audits_the_secure_settings_and_refuses_downgrades(client, session, zone, admin_headers, editor_headers):
    d_agent, lb, [(a, s)] = topology(session, zone)
    v2(session, d_agent, a)
    body = {"enabled": True, "port": 8099, "hop_port": 8098, "server_id": s.id, "trusted": list(TRUST), "scheme": "https", "hop_secure": True, "redirect_port": 8097}
    assert client.put(f"/api/management/zones/{zone.id}", headers=admin_headers, json={**body, "hop_secure": False}).status_code == 422
    r = client.put(f"/api/management/zones/{zone.id}", headers=admin_headers, json=body)
    assert r.status_code == 200 and r.json()["scheme"] == "https" and r.json()["redirect_port"] == 8097 and r.json()["hop_secure"] is True
    down = client.put(f"/api/management/zones/{zone.id}", headers=admin_headers, json={**body, "scheme": "http", "redirect_port": None})
    assert down.status_code == 422 and "plain HTTP" in down.json()["detail"]
    nohop = client.put(f"/api/management/zones/{zone.id}", headers=admin_headers, json={**body, "hop_secure": False})
    assert nohop.status_code == 422
    assert client.put(f"/api/management/zones/{zone.id}", headers=admin_headers, json={**body, "enabled": False}).status_code == 200  # explicit withdrawal
    log = client.get("/api/audit", headers=admin_headers).json()
    items = log["items"] if isinstance(log, dict) else log
    assert any(e["action"] == "management.zone" and "scheme=https" in e["detail"] and "secure_hop=True" in e["detail"] for e in items)
    sv = client.put(f"/api/management/servers/{s.id}", headers=admin_headers, json={"enabled": True, "port": 8088, "scheme": "https", "trusted": list(TRUST), "redirect_port": 8089})
    assert sv.status_code == 200 and sv.json()["redirect_port"] == 8089 and sv.json()["scheme"] == "https"


def test_migration_defaults_keep_existing_http_deployments_exactly_as_they_were(session, zone):
    d_agent, lb, [(a, s)] = topology(session, zone)
    assert (zone.mgmt_vip_scheme, zone.mgmt_hop_secure, zone.mgmt_vip_redirect_port, s.mgmt_lan_redirect_port) == ("http", False, None, None)
    set_vip(session, zone, s, trusted=TRUST)
    n = names(management.agent_spec(session, d_agent))
    assert set(n) == {"vip-v4", "vip-v6"} and all(x["scheme"] == "http" for x in n.values())
    assert management.wanted_identities(session, d_agent) == {} and not session.exec(__import__("sqlmodel").select(ManagementCA)).all()
