"""R6.4.4, the manager's side: the private DoT CA, one name and one certificate per host, and AdGuard Home's trust as an approved step on one
host at a time. The agent is a fake here; the real agent is in boundary_unbound_dot.py and the real AdGuard Home and Unbound are in the agent's
realdot test."""
# ruff: noqa: F811
from __future__ import annotations

import ipaddress
from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from sqlmodel import select

from app import mgmt_pki, unbound_dot as dot
from app.agent_client import AgentError
from app.models import AuditEntry, InstallMethod, ManagementCA, utcnow
from app.pki import PkiError
from tests.test_c5_unbound_upstream import _agent, _managed, fakes, run  # noqa: F401 - the fixture is used by name
from tests.test_c6_unbound_dot import NAME, dbox, dot_cfg, dot_fakes, enable, grant, good_check, good_resolution, ready  # noqa: F401
from tests.test_hosts import make_server

NS = mgmt_pki.DOT_NAMESPACE


def request_for(*names, key=None):
    key = key or ec.generate_private_key(ec.SECP256R1())
    csr = (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "whatever")]))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False).sign(key, hashes.SHA256()))
    return csr.public_bytes(serialization.Encoding.PEM).decode(), key


class Host:
    """A fake agent for push and trust calls."""
    def __init__(self, session):
        self.ca = mgmt_pki.public_ca_fingerprint(session, "dot")
        self.identity = {"state": "none"}
        self.trust = {"supported": True, "installed": False, "active": False, "plain_dns_ok": True, "busy": False}
        self.log, self.answer, self.refusals, self.hash = [], {"action": "install", "outcome": "done"}, [], "h1"
        self.issued = None

    def client(self):
        host = self

        class Client:
            def __init__(self, url, timeout=0):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return None

            async def get_role(self, role):
                return {**good_check(), "identity": host.identity, "trust": host.trust}

            async def put_role(self, role, spec):
                host.log.append(("put", spec["enabled"], spec["tls_name"]))

            async def unbound_dot_csr(self, name):
                host.log.append(("csr", name))
                return request_for("dns.fournine.ltd", "*.fournine.ltd")[0]          # whatever the request names is ignored

            async def unbound_dot_install(self, cert, ca):
                host.issued = x509.load_pem_x509_certificate(cert.encode())
                host.log.append(("install",))
                host.identity = {"state": "valid", "name": host.log[-2][1], "fingerprint": "cd" * 32, "ca_fingerprint": host.ca, "days_left": 89}

            async def unbound_dot_trust_preview(self, action):
                return {"action": action, "ca_fingerprint": host.ca, "namespace": NS, "file": "/etc/x", "before": "", "after": "y", "hash": host.hash,
                        "refusals": host.refusals}

            async def unbound_dot_trust_apply(self, action, h):
                host.log.append(("trust", action, h))
                if isinstance(host.answer, Exception):
                    raise host.answer
                return host.answer
        return Client


@pytest.fixture
def host(session, monkeypatch):
    h = Host(session)
    monkeypatch.setattr(dot, "AgentClient", h.client())
    return h


@pytest.fixture
def second(session, zone):
    agent = _agent(session, zone, "dot-host-2", "10.0.0.41", caps=(dot.CAP_DOT,))
    s = make_server(session, "dns-two", zone, agent)
    s.install_method = InstallMethod.bare_metal
    session.add(s)
    session.commit()
    _managed(session, s)
    return s


# =========================================================================== the CA and what it signs
def test_the_dot_ca_can_vouch_for_one_namespace_only(session):
    row = mgmt_pki.ensure_ca(session, "dot")
    ca = x509.load_pem_x509_certificate(row.cert_pem.encode())
    nc = ca.extensions.get_extension_for_class(x509.NameConstraints)
    assert nc.critical and nc.value.permitted_subtrees == [x509.DNSName("unbound.fournine.ltd")]
    assert {str(n.value) for n in nc.value.excluded_subtrees} == {"0.0.0.0/0", "::/0"}
    bc = ca.extensions.get_extension_for_class(x509.BasicConstraints)
    assert bc.critical and bc.value.ca and bc.value.path_length == 0
    assert "PRIVATE" not in row.key_enc and mgmt_pki.ensure_ca(session, "dot").id == row.id
    # the other CAs are as they were, and no CA is shared
    others = [mgmt_pki.ensure_ca(session, p) for p in ("management", "hop")]
    for o in others:
        c = x509.load_pem_x509_certificate(o.cert_pem.encode())
        with pytest.raises(x509.ExtensionNotFound):
            c.extensions.get_extension_for_class(x509.NameConstraints)
    assert len({r.cert_pem for r in session.exec(select(ManagementCA)).all()}) == 3
    with pytest.raises(PkiError):
        mgmt_pki.public_ca(session, "dot")


def test_a_leaf_names_exactly_the_authorized_name_whatever_the_request_says(session):
    m = mgmt_pki.ca_material(session, "dot")
    csr, key = request_for("*.fournine.ltd", "dns.fournine.ltd")
    out = mgmt_pki.sign_dot(m, csr, NAME)
    c = x509.load_pem_x509_certificate(out.cert_pem.encode())
    san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert list(san) == [x509.DNSName(NAME)] and c.public_key() == key.public_key()
    assert list(c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == [ExtendedKeyUsageOID.SERVER_AUTH]
    assert not c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert 89 <= (c.not_valid_after_utc - utcnow().replace(tzinfo=c.not_valid_after_utc.tzinfo)).days <= 90
    c.verify_directly_issued_by(x509.load_pem_x509_certificate(m.cert_pem.encode()))
    for bad in ("dns.fournine.ltd", NS, "*." + NS, "a.b." + NS, "", "x" + NS, "-a." + NS, "a." + NS + "\n", "127.0.0.1"):
        with pytest.raises(PkiError):
            mgmt_pki.sign_dot(m, csr, bad)
    for purpose in ("management", "hop"):
        with pytest.raises(PkiError):
            mgmt_pki.sign_dot(mgmt_pki.ca_material(session, purpose), csr, NAME)
    with pytest.raises(PkiError):
        mgmt_pki.sign(m, csr, "server", mgmt_pki.Names(ips=(str(ipaddress.ip_address("10.0.0.1")),)))
    with pytest.raises(PkiError):
        mgmt_pki.sign_dot(m, "junk", NAME)


# =========================================================================== names
def test_every_host_has_a_name_of_its_own_below_the_namespace(session, dbox, second):
    grant(session)
    enable(session, dbox, name=None)
    first = dot.desired(dot_cfg(session, dbox))["tls_name"]
    assert first == f"dns-dot-{dbox.id}.{NS}"
    with pytest.raises(dot.Conflict, match="Another host"):
        enable(session, second, name=first)
    dot.set_desired(session, dbox, enabled=False, tls_name=None, min_remaining_hours=None, actor="t")
    with pytest.raises(dot.Conflict, match="Another host"):          # also while the other host has it switched off
        enable(session, second, name=first)
    for bad in ("unbound.example.net", "dns.fournine.ltd", NS, "a.b." + NS):
        with pytest.raises(dot.Invalid, match="directly below"):
            enable(session, second, name=bad)
    enable(session, second, name=None)
    assert dot.desired(dot_cfg(session, second))["tls_name"] != first


def test_a_container_is_refused_for_now(session, second):
    grant(session)
    second.install_method = InstallMethod.docker
    session.add(second)
    session.commit()
    with pytest.raises(dot.Invalid, match="native AdGuard Home only"):
        enable(session, second, name=None)


# =========================================================================== the host's own certificate
def test_a_pass_issues_the_certificate_before_the_listener_is_asked_for_and_renews_in_time(session, dbox, host):
    ready(session, dbox)
    run(dot.push_agent(session, dbox.agent_id))
    assert [e[0] for e in host.log] == ["csr", "install", "put"] and host.log[0][1] == NAME
    assert [n.value for n in host.issued.extensions.get_extension_for_class(x509.SubjectAlternativeName).value] == [NAME]
    host.log.clear()
    run(dot.push_agent(session, dbox.agent_id))
    assert "csr" not in [e[0] for e in host.log]
    for change in ({"days_left": 30}, {"state": "expired"}, {"name": "old." + NS}, {"ca_fingerprint": "00" * 32}):
        host.log.clear()
        host.identity = {**host.identity, "state": "valid", "name": NAME, "ca_fingerprint": host.ca, "days_left": 60, **change}
        run(dot.push_agent(session, dbox.agent_id))
        assert "install" in [e[0] for e in host.log], change
    host.identity = {**host.identity, "days_left": 31}
    host.log.clear()
    run(dot.push_agent(session, dbox.agent_id))
    assert "install" not in [e[0] for e in host.log]
    actions = [a.action for a in session.exec(select(AuditEntry)).all()]
    assert actions.count("unbound.dot.cert.issue") == 5


def test_a_host_without_an_authorization_gets_no_certificate(session, dbox, host):
    from app import encrypted
    ready(session, dbox)
    encrypted.revoke(session, "dot")
    run(dot.push_agent(session, dbox.agent_id))
    assert [e[0] for e in host.log] == ["put"] and host.log[0][1] is False


def test_a_failed_issue_is_reported_and_the_listener_is_not_asked_for(session, dbox, host, monkeypatch):
    ready(session, dbox)
    monkeypatch.setattr(mgmt_pki, "sign_dot", lambda *a, **k: (_ for _ in ()).throw(PkiError("no")))
    run(dot.push_agent(session, dbox.agent_id))
    assert [e[0] for e in host.log] == ["csr"] and dot_cfg(session, dbox).dot["push_error"] == "no"


# =========================================================================== the upstream needs both
@pytest.mark.parametrize("part,patch,text", [
    ("identity", {"state": "none"}, "certificate of its own"), ("identity", {"name": "other." + NS}, "certificate of its own"),
    ("identity", {"ca_fingerprint": "00" * 32}, "certificate of its own"), ("trust", {"active": False}, "does not trust"),
    ("trust", {"ca_fingerprint": "00" * 32}, "does not trust"), ("trust", None, "does not trust"), ("identity", None, "certificate of its own")])
def test_the_upstream_is_not_offered_without_the_own_certificate_and_the_trust(session, dbox, part, patch, text):
    ready(session, dbox)
    check = good_check()
    ok = dot.evaluate(session, dot_cfg(session, dbox), dot._clean_status(check), good_resolution(), [])
    assert ok["ready"], ok["reasons"]
    check[part] = {**check[part], **patch} if patch is not None else None
    ev = dot.evaluate(session, dot_cfg(session, dbox), dot._clean_status(check), good_resolution(), [])
    assert not ev["ready"] and any(text in r for r in ev["reasons"])


# =========================================================================== trust: approved, one host at a time
def apply(session, server, action="install", h="h1", ok=True):
    return run(dot.trust_apply(session, server, action, h, ok, "op"))


def state(session, server):
    return ((dot_cfg(session, server).dot or {}).get("trust_op") or {}).get("state")


def test_trust_needs_a_preview_its_hash_and_an_explicit_approval_of_the_restart(session, dbox, host):
    ready(session, dbox)
    pv = run(dot.trust_preview(session, dbox, "install"))
    assert pv["refusals"] == [] and pv["hash"] == "h1" and "restarts once" in pv["restart"]
    with pytest.raises(dot.Invalid, match="explicit approval"):
        apply(session, dbox, ok=False)
    with pytest.raises(dot.Conflict, match="Preview again"):
        apply(session, dbox, h="other")
    host.refusals = ["AdGuard Home runs in a container here"]
    with pytest.raises(dot.Conflict, match="container"):
        apply(session, dbox)
    host.refusals = []
    with pytest.raises(dot.Invalid):
        run(dot.trust_preview(session, dbox, "anything"))
    assert host.log == [] and state(session, dbox) is None
    assert apply(session, dbox)["outcome"] == "done" and state(session, dbox) == "done" and host.log == [("trust", "install", "h1")]


def test_a_certificate_from_another_ca_is_never_trusted(session, dbox, host):
    ready(session, dbox)
    host.ca = "00" * 32
    with pytest.raises(dot.Conflict, match="not from this manager"):
        apply(session, dbox)


def test_a_pass_never_changes_the_trust(session, dbox, host):
    ready(session, dbox)
    run(dot.push_agent(session, dbox.agent_id))
    assert "trust" not in [e[0] for e in host.log]


def test_only_one_host_at_a_time_and_a_doubtful_result_stops_the_next(session, dbox, second, host):
    ready(session, dbox)
    enable(session, second, name=None)
    # a lost answer: nobody knows yet whether it happened
    host.answer = AgentError("timed out")
    with pytest.raises(dot.Conflict, match="answer was lost"):
        apply(session, dbox)
    assert state(session, dbox) == "unknown"
    with pytest.raises(dot.Conflict, match="one at a time"):
        apply(session, second)
    with pytest.raises(dot.Conflict, match="one at a time"):
        apply(session, dbox)
    # the host's own report settles it, but not while it is still busy
    host.trust = {**host.trust, "busy": True}
    run(dot.push_agent(session, dbox.agent_id))
    assert state(session, dbox) == "unknown"
    host.trust = {**host.trust, "busy": False, "plain_dns_ok": False,
                  "last": {"action": "install", "outcome": "unproven", "reason": "x", "at": utcnow().strftime("%Y-%m-%dT%H:%M:%S.123456789Z")}}
    run(dot.push_agent(session, dbox.agent_id))
    assert state(session, dbox) == "unproven"
    with pytest.raises(dot.Conflict, match="not proved"):
        apply(session, second)
    host.trust = {**host.trust, "plain_dns_ok": True}
    run(dot.push_agent(session, dbox.agent_id))
    assert state(session, dbox) == "rolled_back"
    host.answer = {"action": "install", "outcome": "rolled_back", "reason": "plain DNS did not come back"}
    assert apply(session, second) == {"action": "install", "outcome": "rolled_back", "reason": "plain DNS did not come back"}
    # a change the host never began
    host.answer = AgentError("connection refused")
    with pytest.raises(dot.Conflict):
        apply(session, dbox)
    doc = dot_cfg(session, dbox)
    doc.dot = {**doc.dot, "trust_op": {**doc.dot["trust_op"], "at": (utcnow() + timedelta(hours=1)).isoformat()}}
    session.add(doc)
    session.commit()
    run(dot.push_agent(session, dbox.agent_id))
    assert state(session, dbox) == "not_done"
    host.answer = AgentError("refused", status_code=409)
    with pytest.raises(dot.Conflict, match="Nothing was changed"):
        apply(session, dbox)
    assert state(session, dbox) == "not_done" and dot.trust_blocker(session, second) is None


def test_trust_is_not_removed_while_adguard_home_uses_the_listener(session, dbox, host):
    ready(session, dbox)
    cfg = dot_cfg(session, dbox)
    cfg.upstream = {"mode": "add", "transport": "dot"}
    session.add(cfg)
    session.commit()
    with pytest.raises(dot.Conflict, match="still uses"):
        apply(session, dbox, "remove")
    assert host.log == []


def test_the_trust_routes_are_admin_only_and_audited(client, session, dbox, host, admin_headers, viewer_headers):
    ready(session, dbox)
    base = f"/api/servers/{dbox.id}/unbound/dot"
    for p in ("preview", "apply"):
        assert client.post(f"{base}/trust/{p}", json={"action": "install"}, headers=viewer_headers).status_code == 403
    pv = client.post(f"{base}/trust/preview", json={"action": "install"}, headers=admin_headers).json()
    assert client.post(f"{base}/trust/apply", json={"action": "install", "hash": pv["hash"]}, headers=admin_headers).status_code == 409
    r = client.post(f"{base}/trust/apply", json={"action": "install", "hash": pv["hash"], "approve_restart": True}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["outcome"] == "done"
    v = client.get(base, headers=viewer_headers).json()
    assert v["namespace"] == NS and v["trust_op"]["state"] == "done" and v["suggested_name"].endswith(NS) and "PRIVATE" not in str(v)
    session.expire_all()
    assert {"unbound.dot.trust", "unbound.dot.trust.refused"} <= {a.action for a in session.exec(select(AuditEntry)).all()}
