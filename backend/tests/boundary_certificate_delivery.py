"""R6.4.3 boundary: the REAL manager code delivers to the REAL agent binary over the real mutual-TLS API.

NOT collected by the normal test run (no ``test_`` prefix): it needs an agent built from this tree, which its own CI step makes:

    AGENT_BIN=/path/to/adguard-admin-agent python -m pytest -q -p no:warnings tests/boundary_certificate_delivery.py

Everything is isolated: a throwaway database, a throwaway agent directory, loopback only, synthetic certificates. The agent trusts the
synthetic root because SSL_CERT_FILE names it for this one process. No service runs on the host, so a good delivery ends as "stored",
never as "verified"; serving is covered by the tests against real AdGuard Home. The short TEST grant is given to this process only.
"""
import asyncio
import json
import os
import signal
import socket
import subprocess
import time
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from sqlmodel import select

from app import certdelivery, pki
from app.agent_client import AgentClient
from app.config import settings
from app.main import app
from app.models import Agent, CertificateGeneration, Server
from tests.synthetic_certs import bundle, make_ca

NAMES = ["*.test.invalid", "test.invalid"]


class RealAgent:
    def __init__(self, session, tmp, root):
        self.dir, self.root = tmp, root
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        self.port = s.getsockname()[1]
        s.close()
        etc = tmp / "etc"
        etc.mkdir()
        (tmp / "state").mkdir()
        (tmp / "roots.pem").write_text(root.pem)
        key = ec.generate_private_key(ec.SECP256R1())
        csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "e2e")])).sign(key, hashes.SHA256())
        p = pki.get_pki()
        cert = pki.sign_agent_csr(p.ca_cert_pem, p.ca_key_pem, csr.public_bytes(serialization.Encoding.PEM).decode(), name="e2e", address="127.0.0.1")
        (etc / "agent.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
        (etc / "agent.key").chmod(0o600)
        (etc / "agent.crt").write_text(cert)
        (etc / "ca.crt").write_text(p.ca_cert_pem)
        (etc / "agent.json").write_text(json.dumps({"listen": f"127.0.0.1:{self.port}", "name": "e2e", "agent_id": 1, "address": "127.0.0.1"}))
        self.row = Agent(name="e2e", url=f"https://127.0.0.1:{self.port}", address="127.0.0.1", port=self.port, cert_pem=cert)
        session.add(self.row)
        session.commit()
        session.refresh(self.row)
        srv = Server(name="e2e", url="http://127.0.0.1:1", agent_id=self.row.id)
        session.add(srv)
        session.commit()
        session.refresh(srv)
        self.server_id, self.proc = srv.id, None

    def start(self):
        self.log = open(self.dir / "agent.log", "ab")
        self.proc = subprocess.Popen([os.environ["AGENT_BIN"], "serve", "--config-dir", str(self.dir / "etc"), "--state-dir", str(self.dir / "state")],
                                     env={"PATH": os.environ["PATH"], "SSL_CERT_FILE": str(self.dir / "roots.pem"), "SSL_CERT_DIR": str(self.dir / "none")},
                                     stdout=self.log, stderr=self.log)
        for _ in range(100):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", self.port)) == 0:
                    return
            assert self.proc.poll() is None, self.logs()
            time.sleep(0.1)
        raise AssertionError("the agent did not start: " + self.logs())

    def stop(self, sig=signal.SIGTERM):
        if self.proc:
            self.proc.send_signal(sig)
            self.proc.wait(15)
            self.proc = None
            self.log.close()

    def logs(self):
        return (self.dir / "agent.log").read_text()

    def call(self, name, *a):
        async def go():
            async with AgentClient(self.row.url, timeout=10) as c:
                return await getattr(c, name)(*a)
        return asyncio.run(go())

    def grant(self):
        exp = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
        self.call("put_role", "activation", {"grants": [{"kind": "dot", "scope": "test", "id": "SYNTHETIC-E2E", "expires": exp}]})
        self.until(lambda: self.call("cert_delivery_status")["authorized"])

    def until(self, f, s=20):
        end = time.time() + s
        while not f():
            assert time.time() < end, self.logs()
            time.sleep(0.1)


@pytest.fixture
def agent(session, tmp_path):
    assert os.environ.get("AGENT_BIN"), "AGENT_BIN must name an agent built from this tree"
    a = RealAgent(session, tmp_path, make_ca())
    a.start()
    yield a
    a.stop()


def test_the_real_manager_delivers_to_the_real_agent(client, admin_headers, session, agent, monkeypatch, caplog):
    caplog.set_level("DEBUG")
    monkeypatch.setattr(settings, "encrypted_dns_release_lock", False)
    monkeypatch.setattr(settings, "certificate_delivery_enabled", True)
    monkeypatch.setattr(certdelivery, "_lock", None)
    importer = TestClient(app, base_url="http://testserver", client=("10.9.0.5", 1))
    src = client.post("/api/certificates/sources", headers=admin_headers,
                      json={"name": "s", "ip_allow": ["10.9.0.0/24"], "name_allow": NAMES, "trust_anchors_pem": agent.root.pem}).json()
    keys = []

    def push(days):
        b = bundle(agent.root, make_ca("Inter", agent.root), days=days)
        keys.append(b.privkey_pem)
        r = importer.post(f"/api/certificates/import/{src['id']}", json=b.body(), headers={"Authorization": f"Bearer {src['token']}"})
        assert r.status_code == 200, r.text
        return r.json()["certificate_id"]

    cid = push(60)
    base = f"/api/certificates/{cid}"

    def post(path, body=None, method="post"):
        return getattr(client, method)(base + path, headers=admin_headers, json=body or {})

    def host():
        return client.get(base + "/delivery", headers=admin_headers).json()["hosts"][0]

    def tick(want=None, now=None, n=60):
        for _ in range(n):
            asyncio.run(certdelivery.run_once(now))
            if want is None or host()["state"] == want:
                return host()
            time.sleep(0.2)
        raise AssertionError(f"wanted {want}, have {host()}\n{agent.logs()}")

    def fp(n):
        session.expire_all()
        return session.exec(select(CertificateGeneration).where(CertificateGeneration.number == n)).one().leaf_fp

    def live():
        return (agent.call("cert_delivery_status").get("live") or {}).get("leaf_fingerprint")

    aid = post("/assignments", {"server_id": agent.server_id, "consumers": ["adguard_tls"]}).json()["id"]

    # 1. no grant on the host: it is asked, it says so, and no key is sent
    assert "certificates.delivery.v1" not in agent.call("info")["capabilities"]
    assert post("/rollout", {"canary_server_id": agent.server_id}).status_code == 201
    assert tick("blocked")["reason"] == "delivery_not_authorized" and live() is None
    post("/rollout/cancel")

    # 2. with one, the first generation arrives complete, private and fingerprinted alike on both sides
    agent.grant()
    assert "certificates.delivery.v1" in agent.call("info")["capabilities"]
    assert post("/rollout", {"canary_server_id": agent.server_id}).status_code == 201
    h = tick("stored")
    assert h["fingerprint"] == fp(1) == live() and h["report"]["checks"] == [] and h["report"]["live"]["managed"] is True
    for _ in range(4):
        tick()
    assert client.get(base + "/delivery", headers=admin_headers).json()["approved_generation"] == 1
    store = agent.dir / "state" / "certs"
    gen = (store / "live").resolve()
    assert oct(store.stat().st_mode)[-3:] == "700" and oct(gen.stat().st_mode)[-3:] == "700"
    assert {f.name: oct(f.stat().st_mode)[-3:] for f in gen.iterdir()} == {"fullchain.pem": "600", "privkey.pem": "600", "meta.json": "600"}
    assert (gen / "privkey.pem").read_text() == keys[0]

    # 3. the host is away during a renewal; it returns and gets the newest generation only
    agent.stop(signal.SIGKILL)
    for d in (80, 90):
        push(d)
        post("/rollout", {"without_canary": True})
        tick("offline")
        post("/rollout/cancel")
    agent.start()
    assert live() == fp(1)                      # it kept its last known good across a hard stop
    post("/rollout", {"without_canary": True})
    later = datetime.now(timezone.utc) + timedelta(hours=2)
    assert tick("stored", later)["generation"] == 3 and live() == fp(3)
    for _ in range(3):
        tick(now=later)

    # 4. an approved rollback goes back; without it the agent itself refuses an older certificate
    assert post("/rollback", {"generation": 1, "confirm_fingerprint": fp(1)}).status_code == 200
    r = client.post(base + "/rollout", headers=admin_headers, json={"canary_server_id": agent.server_id})
    assert r.status_code == 201 and r.json()["rollout"]["kind"] == "rollback"
    assert tick("stored", later)["generation"] == 1 and live() == fp(1)
    for _ in range(3):
        tick(now=later)
    g = session.exec(select(CertificateGeneration).where(CertificateGeneration.number == 1)).one()
    from app.security import decrypt_secret
    old = bundle(agent.root, days=30)
    with pytest.raises(Exception, match="fingerprint_mismatch|older_than_live"):
        agent.call("cert_deliver", {"delivery_id": "0123456789abcdef", "generation": 9, "tls_name": "test.invalid", "leaf_fingerprint": old.leaf.fingerprint(hashes.SHA256()).hex(),
                                    "chain_fingerprint": __import__("hashlib").sha256(b"").hexdigest(), "certificate_pem": old.fullchain_pem, "private_key_pem": old.privkey_pem})
    assert live() == fp(1) and decrypt_secret(g.key_enc) == keys[0]

    # 5. the grant ends: the host refuses again, and keeps what it has
    agent.call("put_role", "activation", {"grants": []})
    agent.until(lambda: not agent.call("cert_delivery_status")["authorized"])
    post(f"/assignments/{aid}/retry")
    assert tick("blocked", later)["reason"] == "delivery_not_authorized" and live() == fp(1)

    # 6. no key in any log or record on either side
    blob = agent.logs() + "\n".join(r.getMessage() for r in caplog.records) + json.dumps(host()) \
        + "".join(p.read_text() for p in (agent.dir / "state").glob("*.json"))
    for k in [*keys, old.privkey_pem]:
        assert [x for x in k.splitlines() if x and "-----" not in x][0] not in blob
    assert "PRIVATE KEY" not in blob
