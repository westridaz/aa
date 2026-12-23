"""R6.4.4 boundary: the REAL manager gives the REAL agent binary its own DoT certificate over the real mutual-TLS API.

NOT collected by the normal test run (no ``test_`` prefix); see boundary_certificate_delivery.py. Isolated: loopback, a throwaway directory and
database, synthetic CA and certificates. No Unbound and no AdGuard Home run here: the listener itself and AdGuard Home's trust are proved by the
agent's realdot test with the real programs.
"""
import json
import pathlib
import subprocess

from cryptography import x509

from app import mgmt_pki, unbound_dot
from app.agent_client import AgentError
from app.config import settings
from app.models import InstallMethod, Server, UnboundConfig
from tests.boundary_certificate_delivery import agent  # noqa: F401 - the fixture is used by name
from tests.test_c5_unbound_upstream import run
from tests.test_c6_unbound_dot import grant

import pytest


def test_the_real_agent_gets_and_renews_its_own_certificate(session, agent, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "encrypted_dns_release_lock", False)
    monkeypatch.setattr(unbound_dot, "refusal", lambda *a: None)          # no Unbound is installed on this machine
    server = session.get(Server, agent.server_id)
    server.install_method = InstallMethod.bare_metal
    session.add(server)
    session.add(UnboundConfig(server_id=server.id, state="managed", managed=True))
    row = agent.row
    row.info = agent.call("get_role", "unbound-dot") and {"capabilities": [unbound_dot.CAP_DOT]}
    session.add(row)
    session.commit()
    assert unbound_dot.CAP_DOT in agent.call("info")["capabilities"]
    name = unbound_dot.suggested_name(server)
    with pytest.raises(AgentError):                                      # the agent itself refuses without the operator's grant
        agent.call("unbound_dot_csr", name)
    agent.grant()
    grant(session)
    unbound_dot.set_desired(session, server, enabled=True, tls_name=None, min_remaining_hours=None, actor="t")
    run(unbound_dot.push_agent(session, row.id))

    ident = agent.call("get_role", "unbound-dot")["identity"]
    ca = mgmt_pki.public_ca_fingerprint(session, "dot")
    assert ident["state"] == "valid" and ident["name"] == name and ident["ca_fingerprint"] == ca and ident["namespace"] == mgmt_pki.DOT_NAMESPACE
    assert ident["days_left"] >= 89
    run(unbound_dot.push_agent(session, row.id))                         # nothing is due: the same certificate
    assert agent.call("get_role", "unbound-dot")["identity"]["fingerprint"] == ident["fingerprint"]

    # the key: on the host, root only, never in what the host says or logs
    keys = [p for p in pathlib.Path(agent.dir / "state").rglob("*") if p.is_file() and b"PRIVATE KEY" in p.read_bytes()]
    assert keys and all(p.stat().st_mode & 0o077 == 0 for p in keys)
    assert "PRIVATE" not in json.dumps(agent.call("get_role", "unbound-dot")) and "PRIVATE" not in agent.logs()

    # renewal: a certificate near its end is replaced, with a new key
    material = mgmt_pki.ca_material(session, "dot")
    short = mgmt_pki.sign_dot(material, agent.call("unbound_dot_csr", name), name, days=20)
    agent.call("unbound_dot_install", short.cert_pem, short.ca_pem)
    run(unbound_dot.push_agent(session, row.id))
    renewed = agent.call("get_role", "unbound-dot")["identity"]
    assert renewed["days_left"] >= 89 and renewed["fingerprint"] not in (ident["fingerprint"], short.fingerprint)

    # another CA, another host's key and a CA that could vouch for more are refused by the agent
    other = mgmt_pki.CaMaterial("dot", *mgmt_pki.generate_ca("dot"))
    csr = agent.call("unbound_dot_csr", name)
    good = mgmt_pki.sign_dot(material, csr, name)
    wide = mgmt_pki.CaMaterial("dot", *mgmt_pki.generate_ca("management"))
    for cert, authority in ((good.cert_pem, other.cert_pem), (mgmt_pki.sign_dot(wide, csr, name).cert_pem, wide.cert_pem)):
        with pytest.raises(AgentError):
            agent.call("unbound_dot_install", cert, authority)
    assert agent.call("get_role", "unbound-dot")["identity"]["fingerprint"] == renewed["fingerprint"]

    # trust: there is no AdGuard Home here, so the real agent says it cannot be done and changes nothing
    status = unbound_dot._clean_status(agent.call("unbound_dot_check"))
    assert status["trust"]["supported"] is False and not status["trust"]["installed"]
    pv = agent.call("unbound_dot_trust_preview", "install")
    assert pv["refusals"] and pv["ca_fingerprint"] in ("", ca)
    with pytest.raises(AgentError) as err:
        agent.call("unbound_dot_trust_apply", "install", pv["hash"])
    assert err.value.status_code == 409


def test_openssl_enforces_the_name_limit_of_the_managers_ca_too(session, tmp_path):
    """A second, independent verifier (OpenSSL) reads the manager's constraints the same way as Go."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    m = mgmt_pki.ca_material(session, "dot")
    key = ec.generate_private_key(ec.SECP256R1())
    ca, ca_key = x509.load_pem_x509_certificate(m.cert_pem.encode()), serialization.load_pem_private_key(m.key_pem.encode(), None)
    (tmp_path / "ca.pem").write_text(m.cert_pem)
    for name, ok in (("a." + mgmt_pki.DOT_NAMESPACE, True), ("dns.fournine.ltd", False), ("example.com", False)):
        cert = (x509.CertificateBuilder().subject_name(x509.Name([])).issuer_name(ca.subject).public_key(key.public_key()).serial_number(7)
                .not_valid_before(ca.not_valid_before_utc).not_valid_after(ca.not_valid_after_utc)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=True).sign(ca_key, hashes.SHA256()))
        (tmp_path / "leaf.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        r = subprocess.run(["openssl", "verify", "-CAfile", str(tmp_path / "ca.pem"), "-verify_hostname", name, str(tmp_path / "leaf.pem")], capture_output=True, text=True)
        assert (r.returncode == 0) is ok, r.stderr
        assert ok or "permitted subtree" in r.stderr
