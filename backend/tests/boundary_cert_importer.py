"""R6.4.5 boundary: the REAL importer binary against the REAL manager, served over real HTTPS by its own process.

NOT collected by the normal test run (no ``test_`` prefix):

    IMPORTER_BIN=/path/to/adguard-admin-cert-importer python -m pytest -q -p no:warnings tests/boundary_cert_importer.py

Isolated: loopback, a throwaway database and directory, synthetic certificates. NPMplus is only two files here.
"""
import json
import os
import pathlib
import secrets
import socket
import sqlite3
import subprocess
import sys
import time

import httpx
import pytest
from cryptography.fernet import Fernet

from tests.synthetic_certs import fullchain, make_ca, make_leaf, pem_cert, pem_key

BACKEND = pathlib.Path(__file__).resolve().parents[1]
PW = "boundary-Passw0rd-1"


@pytest.fixture
def world(tmp_path):
    binary = os.environ.get("IMPORTER_BIN")
    assert binary, "IMPORTER_BIN must name an importer built from this tree"
    web = make_ca("Synthetic web CA")
    leaf, key = make_leaf(web, names=("localhost",), days=30)
    (tmp_path / "tls.crt").write_text(pem_cert(leaf))
    (tmp_path / "tls.key").write_text(pem_key(key))
    (tmp_path / "web-ca.pem").write_text(web.pem)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {**os.environ, "DATABASE_URL": f"sqlite:///{tmp_path}/m.db", "SECRET_KEY": secrets.token_urlsafe(40), "FERNET_KEY": Fernet.generate_key().decode(),
           "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": PW, "SYNC_INTERVAL_SECONDS": "86400"}
    log = open(tmp_path / "manager.log", "wb")
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port), "--log-level", "debug",
                             "--ssl-keyfile", str(tmp_path / "tls.key"), "--ssl-certfile", str(tmp_path / "tls.crt")], cwd=BACKEND, env=env, stdout=log, stderr=log)
    import ssl
    ctx = ssl.create_default_context(cafile=str(tmp_path / "web-ca.pem"))
    api = httpx.Client(base_url=f"https://localhost:{port}", verify=ctx, timeout=20)
    for _ in range(120):
        try:
            if api.get("/api/health").status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.25)
    tok = api.post("/api/auth/token", data={"username": "admin", "password": PW}).json()["access_token"]
    api.headers["Authorization"] = f"Bearer {tok}"

    class W:
        dir, client, base = tmp_path, api, f"https://localhost:{port}"
        root = make_ca("Synthetic public root")
        inter = make_ca("Synthetic intermediate", root)

        def source(self, **over):
            r = api.post("/api/certificates/sources", json={"name": "boundary", "ip_allow": ["127.0.0.0/8"], "name_allow": ["*.test.invalid", "test.invalid"],
                                                            "trust_anchors_pem": self.root.pem, **over})
            assert r.status_code == 201, r.text
            self.src = r.json()
            (tmp_path / "token").write_text(self.src["token"] + "\n")
            (tmp_path / "token").chmod(0o600)
            (tmp_path / "c.json").write_text(json.dumps({"manager_url": self.base, "source_id": self.src["id"], "certificate": str(tmp_path / "fullchain.pem"),
                                                         "private_key": str(tmp_path / "privkey.pem"), "manager_ca": str(tmp_path / "web-ca.pem"),
                                                         "token_file": str(tmp_path / "token"), "interval_minutes": 15, "attempts": 2}))

        def files(self, days, since=0.0, inter=None, leaf_key=None):
            leaf, key = leaf_key or make_leaf(self.inter, days=days, start_offset_days=since)
            (tmp_path / "fullchain.pem").write_text(fullchain(leaf, inter or self.inter))
            (tmp_path / "privkey.pem").write_text(pem_key(key))
            return leaf, key

        def run(self, cmd="run"):
            (tmp_path / "st").mkdir(exist_ok=True)
            r = subprocess.run([binary, cmd, "--config", str(tmp_path / "c.json")], env={"PATH": "/usr/bin", "STATE_DIRECTORY": str(tmp_path / "st")}, capture_output=True, text=True, timeout=90)
            self.out = getattr(self, "out", "") + r.stdout + r.stderr
            st = tmp_path / "st" / "status.json"
            return r.returncode, json.loads(st.read_text()) if st.exists() else {}

        def certs(self):
            return api.get("/api/certificates").json()["certificates"]
    w = W()
    yield w
    api.close()                 # an open keep-alive connection would hold the server's shutdown
    proc.terminate()
    proc.wait(20)
    log.close()


def test_the_real_importer_and_the_real_manager(world):
    w = world
    w.source()
    w.files(90, -20)
    rc, _ = w.run("check")
    assert rc == 0 and w.certs() == [] and '"manager": "answers"' in w.out
    rc, st = w.run()
    assert rc == 0 and st["outcome"] == "imported" and st["generation"] == 1
    cur = w.certs()[0]["current"]
    assert (cur["leaf_fingerprint"], cur["chain_fingerprint"]) == (st["leaf_fingerprint"], st["chain_fingerprint"])      # both sides compute the same
    rc, st = w.run()
    assert rc == 0 and st["outcome"] == "unchanged"

    # a renewal with half the lifetime, ending sooner than the certificate it replaces
    old = (w.dir / "fullchain.pem").read_text(), (w.dir / "privkey.pem").read_text()
    leaf_key = w.files(45)
    rc, st = w.run()
    assert rc == 0 and st["outcome"] == "imported" and st["generation"] == 2 and w.certs()[0]["expiry"]["state"] == "ok"
    # the same leaf with another intermediate (same key and name, issued again)
    from tests.synthetic_certs import CA, _name  # noqa: PLC2701
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    c = w.inter.cert
    b = x509.CertificateBuilder(issuer_name=c.issuer, subject_name=c.subject, public_key=c.public_key(), serial_number=x509.random_serial_number(),
                                not_valid_before=c.not_valid_before_utc, not_valid_after=c.not_valid_after_utc)
    for e in c.extensions:
        b = b.add_extension(e.value, e.critical)
    twin = CA(w.inter.key, b.sign(w.root.key, hashes.SHA256()), w.root)
    assert _name and twin.cert != c
    w.files(0, inter=twin, leaf_key=leaf_key)
    rc, st = w.run()
    assert rc == 0 and st["outcome"] == "imported" and st["generation"] == 3
    g = w.client.get(f"/api/certificates/{w.certs()[0]['id']}").json()["generations"]
    assert [x["reason"] for x in g] == ["chain_changed", "renewal", "new"]

    # the synchronisation goes back in time: known, not used, not argued about
    (w.dir / "fullchain.pem").write_text(old[0])
    (w.dir / "privkey.pem").write_text(old[1])
    rc, st = w.run()
    assert rc == 0 and st["outcome"] == "settled" and w.certs()[0]["current"]["number"] == 3
    # an unknown old one is refused, and that is a failure of the run
    w.files(20, -10)
    rc, st = w.run()
    assert rc == 1 and st["outcome"] == "refused:stale_generation" and st["consecutive_failures"] == 1
    assert {k: w.client.get("/api/certificates/sources").json()[0]["importer"][k] for k in ("state", "reason")} == {"state": "trouble", "reason": "stale_generation"}
    # a key that does not belong to the certificate never leaves the host
    w.files(60)
    (w.dir / "privkey.pem").write_text(old[1])
    rc, st = w.run()
    assert rc == 1 and st["outcome"] == "pair_mismatch"

    # a rotated token: the old one stops, the new one works without anything else
    w.files(60)
    new = w.client.post(f"/api/certificates/sources/{w.src['id']}/rotate").json()["token"]
    rc, st = w.run()
    assert rc == 1 and st["outcome"] == "unauthorized"
    (w.dir / "token").write_text(new)
    rc, st = w.run()
    assert rc == 0 and st["outcome"] == "imported" and st["consecutive_failures"] == 0

    # nothing secret anywhere it should not be
    keys = [old[1], (w.dir / "privkey.pem").read_text(), pem_key(leaf_key[1])]
    text = w.out + (w.dir / "manager.log").read_text() + (w.dir / "st" / "status.json").read_text() + w.client.get("/api/audit").text + json.dumps(w.certs())
    raw = (w.dir / "m.db").read_bytes()
    for k in keys:
        assert k.splitlines()[1] not in text and k.splitlines()[1].encode() not in raw
    assert "PRIVATE KEY" not in text and w.src["token"] not in text and new not in text and new.encode() not in raw
    assert sqlite3.connect(w.dir / "m.db").execute("select count(*) from certificategeneration").fetchone()[0] == 4


def test_the_importer_refuses_a_manager_it_cannot_verify_and_a_network_it_may_not_use(world):
    w = world
    w.source(ip_allow=["192.0.2.0/24"])
    w.files(45)
    rc, st = w.run()
    assert rc == 1 and st["outcome"] == "network_not_allowed" and w.certs() == []
    (w.dir / "web-ca.pem").write_text(make_ca("another").pem)
    rc, st = w.run()
    assert rc == 1 and st["outcome"] == "tls_not_verified"
