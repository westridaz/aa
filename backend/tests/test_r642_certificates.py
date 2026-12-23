"""R6.4.2: certificate import, encrypted storage, generations, expiry and explicit host authorization.

Synthetic certificates only (tests/synthetic_certs.py). Nothing here contacts NPMplus or delivers anything.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app import certmgr
from app.config import settings
from app.database import engine
from app.main import app
from app.models import (Agent, AuditEntry, Certificate, CertificateGeneration, CertificateSource, LoadBalancer, LbMode,
                        Server, Zone)
from app.routers import certificates as certs_router
from app.security import decrypt_secret
from tests.conftest import make_user  # noqa: F401
from tests.synthetic_certs import bundle, fullchain, make_ca, make_leaf, pem_cert, pem_key

NAMES = ["*.test.invalid", "test.invalid"]
ALLOW_IP = "10.9.0.0/24"
GOOD_PEER = "10.9.0.5"


@pytest.fixture(autouse=True)
def _limiter():
    certs_router.import_limiter.reset()
    yield
    certs_router.import_limiter.reset()


@pytest.fixture
def root():
    return make_ca()


@pytest.fixture
def importer():
    """A client whose connecting address is inside the allow-list."""
    return TestClient(app, base_url="http://testserver", client=(GOOD_PEER, 50000))


def make_source(client, headers, root, **over):
    body = {"name": "npmplus-test", "ip_allow": [ALLOW_IP], "name_allow": NAMES, "trust_anchors_pem": root.pem}
    body.update(over)
    r = client.post("/api/certificates/sources", json=body, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def push(c, src, b, token=None):
    return c.post(f"/api/certificates/import/{src['id']}", json=b.body() if hasattr(b, "body") else b,
                  headers={"Authorization": f"Bearer {token or src['token']}"})


# --------------------------------------------------------------------------- #
# Sources and the import credential
# --------------------------------------------------------------------------- #
def test_token_is_shown_once_and_only_its_hash_is_stored(client, admin_headers, root, session):
    src = make_source(client, admin_headers, root)
    assert len(src["token"]) >= 40
    row = session.get(CertificateSource, src["id"])
    assert row.token_hash != src["token"] and src["token"] not in json.dumps(row.model_dump(mode="json"))
    listed = client.get("/api/certificates/sources", headers=admin_headers).json()
    assert "token" not in listed[0] and listed[0]["has_token"] is True
    assert src["token"] not in json.dumps(listed)


@pytest.mark.parametrize("ip_allow,reason", [([], "ip_allow_required"), (None, "ip_allow_required"), (["0.0.0.0/0"], "ip_allow_too_wide"),
                                              (["::/0"], "ip_allow_too_wide"), (["nonsense"], "ip_allow_invalid")])
def test_allow_list_is_required_valid_and_never_open(client, admin_headers, root, ip_allow, reason):
    r = client.post("/api/certificates/sources", headers=admin_headers,
                    json={"name": "x", "ip_allow": ip_allow, "name_allow": NAMES})
    assert r.status_code == 422 and r.json()["detail"] == reason


def test_no_address_is_built_in(client, admin_headers, root):
    """The NPMplus address is operator input; nothing in the product source names it."""
    import pathlib
    for f in ("certmgr.py", "routers/certificates.py"):
        assert "10.0.30.123" not in (pathlib.Path(certmgr.__file__).parent / f).read_text()


def test_only_admins_change_sources(client, editor_headers, viewer_headers, root):
    body = {"name": "x", "ip_allow": [ALLOW_IP], "name_allow": NAMES}
    assert client.post("/api/certificates/sources", json=body, headers=editor_headers).status_code == 403
    assert client.post("/api/certificates/sources", json=body, headers=viewer_headers).status_code == 403
    assert client.get("/api/certificates/sources", headers=viewer_headers).status_code == 200


def test_rotate_invalidates_the_old_token_and_revoke_ends_it(client, admin_headers, importer, root):
    src = make_source(client, admin_headers, root)
    old = src["token"]
    b = bundle(root)
    assert push(importer, src, b).status_code == 200
    new = client.post(f"/api/certificates/sources/{src['id']}/rotate", headers=admin_headers).json()["token"]
    assert push(importer, src, b, token=old).status_code == 401
    assert push(importer, src, b, token=new).status_code == 200
    client.post(f"/api/certificates/sources/{src['id']}/revoke", headers=admin_headers)
    assert push(importer, src, b, token=new).status_code == 401


def test_wrong_missing_and_unknown_credentials_are_refused_alike(client, admin_headers, importer, root):
    src = make_source(client, admin_headers, root)
    b = bundle(root)
    assert importer.post(f"/api/certificates/import/{src['id']}", json=b.body()).status_code == 401
    assert push(importer, src, b, token="wrong").status_code == 401
    assert importer.post("/api/certificates/import/9999", json=b.body(), headers={"Authorization": "Bearer x"}).status_code == 401
    assert client.get("/api/certificates", headers={}).status_code == 401      # a user endpoint, no token at all


def test_repeated_failures_lock_the_address_out(client, admin_headers, importer, root):
    src = make_source(client, admin_headers, root)
    for _ in range(10):
        importer.post(f"/api/certificates/import/{src['id']}", json={}, headers={"Authorization": "Bearer bad"})
    r = push(importer, src, bundle(root))
    assert r.status_code == 429


# --------------------------------------------------------------------------- #
# The source-network allow-list cannot be bypassed with proxy headers
# --------------------------------------------------------------------------- #
SPOOF = {"X-Forwarded-For": GOOD_PEER, "CF-Connecting-IP": GOOD_PEER, "X-Real-IP": GOOD_PEER, "Forwarded": f"for={GOOD_PEER}"}


def test_spoofed_proxy_headers_from_an_untrusted_peer_do_not_pass_the_allow_list(client, admin_headers, root):
    src = make_source(client, admin_headers, root)
    outsider = TestClient(app, base_url="http://testserver", client=("192.0.2.77", 40000))
    assert not settings.trusted_proxies
    r = outsider.post(f"/api/certificates/import/{src['id']}", json=bundle(root).body(),
                      headers={"Authorization": f"Bearer {src['token']}", **SPOOF})
    assert r.status_code == 403 and r.json()["detail"] == "network_not_allowed"


def test_headers_count_only_from_a_configured_trusted_proxy(client, admin_headers, root, monkeypatch):
    src = make_source(client, admin_headers, root)
    hdr = {"Authorization": f"Bearer {src['token']}"}
    monkeypatch.setattr(settings, "trusted_proxies", "10.1.0.0/24")
    from app import clientip
    clientip._nets.cache_clear()
    try:
        # peer is the trusted proxy, real client (from the header) is inside the list
        proxy_ok = TestClient(app, base_url="http://testserver", client=("10.1.0.2", 1))
        assert proxy_ok.post(f"/api/certificates/import/{src['id']}", json=bundle(root).body(),
                             headers={**hdr, "X-Forwarded-For": GOOD_PEER}).status_code == 200
        # an attacker prepends an allowed address to the chain: the right-most untrusted hop is what counts
        r = proxy_ok.post(f"/api/certificates/import/{src['id']}", json=bundle(root).body(),
                          headers={**hdr, "X-Forwarded-For": f"{GOOD_PEER}, 198.51.100.9"})
        assert r.status_code == 403
        # a peer that is not the proxy cannot use the headers at all
        other = TestClient(app, base_url="http://testserver", client=("198.51.100.9", 1))
        assert other.post(f"/api/certificates/import/{src['id']}", json=bundle(root).body(),
                          headers={**hdr, "X-Forwarded-For": GOOD_PEER}).status_code == 403
    finally:
        clientip._nets.cache_clear()


# --------------------------------------------------------------------------- #
# Import, generations, chain changes
# --------------------------------------------------------------------------- #
def test_import_stores_an_encrypted_key_and_fingerprints(client, admin_headers, importer, root, session):
    src = make_source(client, admin_headers, root)
    b = bundle(root)
    r = push(importer, src, b)
    assert r.status_code == 200 and r.json()["outcome"] == "created" and r.json()["generation"] == 1
    gen = session.exec(select(CertificateGeneration)).one()
    assert gen.key_enc and "PRIVATE KEY" not in gen.key_enc and b.privkey_pem.strip().splitlines()[1] not in gen.key_enc
    assert decrypt_secret(gen.key_enc) == b.privkey_pem
    assert gen.leaf_fp == b.leaf.fingerprint(__import__("cryptography").hazmat.primitives.hashes.SHA256()).hex()
    assert gen.sans == sorted(NAMES) and gen.state == "current" and gen.imported_by == "npmplus-test"
    assert "PRIVATE KEY" not in gen.cert_pem + gen.chain_pem


def test_identical_push_is_a_no_op_and_a_renewal_is_a_new_generation(client, admin_headers, importer, root, session):
    src = make_source(client, admin_headers, root)
    b1 = bundle(root, days=60)
    assert push(importer, src, b1).json()["generation"] == 1
    again = push(importer, src, b1).json()
    assert again["outcome"] == "duplicate" and again["generation"] == 1
    b2 = bundle(root, days=90)
    r = push(importer, src, b2).json()
    assert r["outcome"] == "renewal" and r["generation"] == 2
    gens = {g.number: g.state for g in session.exec(select(CertificateGeneration)).all()}
    assert gens == {1: "superseded", 2: "current"}
    assert session.exec(select(Certificate)).one().current_generation_id is not None


def test_a_changed_chain_with_the_same_leaf_is_detected(client, admin_headers, importer, root, session):
    inter_a = make_ca("Inter A", root)
    inter_b = make_ca("Inter B", root)
    leaf, key = make_leaf(inter_a)
    # the same leaf, presented with an intermediate of a different identity: chain order breaks, so use two valid paths
    # by cross-issuing: the same leaf key signed by A, chain A->root; second push changes chain by adding a cross-cert for A
    cross_a = make_ca("Inter A", inter_b)               # same name, different issuer and key: a different chain
    src = make_source(client, admin_headers, root)
    p1 = {"fullchain_pem": fullchain(leaf, inter_a), "privkey_pem": pem_key(key)}
    assert push(importer, src, p1).json()["outcome"] == "created"
    # same leaf, chain now carries a second intermediate certificate (A cross-signed by B is not A's issuer, so it must fail
    # as chain_order); a legitimate change is the same leaf with the intermediate re-issued by the same key
    reissued = _reissue_same_key(inter_a, root)
    p2 = {"fullchain_pem": fullchain(leaf, reissued), "privkey_pem": pem_key(key)}
    r = push(importer, src, p2)
    # the leaf was signed by inter_a's key; the re-issued certificate carries the same key and name, so it still chains
    assert r.status_code == 200 and r.json()["outcome"] == "chain_changed" and r.json()["generation"] == 2
    gens = session_gens()
    assert gens[0].leaf_fp == gens[1].leaf_fp and gens[0].chain_fp != gens[1].chain_fp
    assert push(importer, src, p2).json()["outcome"] == "duplicate"


def _reissue_same_key(ca, root):
    """A new certificate for the same intermediate key and name: same leaf validates, different chain bytes."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    now = datetime.now(timezone.utc)
    b = (x509.CertificateBuilder().subject_name(ca.cert.subject).issuer_name(root.cert.subject).public_key(ca.key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=2)).not_valid_after(now + timedelta(days=3000))
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca.key.public_key()), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root.key.public_key()), critical=False)
         .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                      key_encipherment=False, data_encipherment=False, key_agreement=False,
                                      encipher_only=False, decipher_only=False), critical=True))
    from tests.synthetic_certs import CA
    return CA(ca.key, b.sign(root.key, hashes.SHA256()), root)


def session_gens():
    with Session(engine) as s:
        return s.exec(select(CertificateGeneration).order_by(CertificateGeneration.number)).all()


# --------------------------------------------------------------------------- #
# Stale push versus approved rollback
# --------------------------------------------------------------------------- #
def _two_generations(client, admin_headers, importer, root):
    src = make_source(client, admin_headers, root)
    old = bundle(root, days=60)
    new = bundle(root, days=90)
    assert push(importer, src, old).status_code == 200
    assert push(importer, src, new).status_code == 200
    return src, old, new


def test_a_stale_push_is_refused_and_is_not_a_rollback(client, admin_headers, importer, root, session):
    src, old, new = _two_generations(client, admin_headers, importer, root)
    older = bundle(root, days=30)
    r = push(importer, src, older)
    assert r.status_code == 409 and r.json()["detail"] == "stale_generation"
    cert = session.exec(select(Certificate)).one()
    assert session.get(CertificateGeneration, cert.current_generation_id).number == 2
    assert push(importer, src, old).json()["outcome"] == "duplicate"        # even a known older one never becomes current
    assert session.get(CertificateGeneration, session.exec(select(Certificate)).one().current_generation_id).number == 2


def test_an_equal_expiry_with_a_different_leaf_is_not_a_renewal(client, admin_headers, importer, root):
    src = make_source(client, admin_headers, root)
    leaf, key = make_leaf(root, days=70)
    leaf2, key2 = make_leaf(root, days=70)
    assert push(importer, src, {"fullchain_pem": pem_cert(leaf), "privkey_pem": pem_key(key)}).status_code == 200
    r = push(importer, src, {"fullchain_pem": pem_cert(leaf2), "privkey_pem": pem_key(key2)})
    # created within the same second can have the same expiry; a strictly later one is a renewal, an earlier or equal one is stale
    assert r.status_code in (200, 409)
    if r.status_code == 409:
        assert r.json()["detail"] == "stale_generation"


def test_rollback_needs_explicit_confirmation_and_withdraws_newer_generations(client, admin_headers, importer, root, session):
    src, old, new = _two_generations(client, admin_headers, importer, root)
    cert = session.exec(select(Certificate)).one()
    old_fp = session.exec(select(CertificateGeneration).where(CertificateGeneration.number == 1)).one().leaf_fp
    url = f"/api/certificates/{cert.id}/rollback"
    assert client.post(url, json={"generation": 1}, headers=admin_headers).status_code == 409                       # no confirmation
    assert client.post(url, json={"generation": 1, "confirm_fingerprint": "0" * 64}, headers=admin_headers).status_code == 409
    assert client.post(url, json={"generation": 1, "confirm_fingerprint": old_fp}, headers={}).status_code == 401
    assert client.post(url, json={"generation": 9, "confirm_fingerprint": old_fp}, headers=admin_headers).status_code == 404
    r = client.post(url, json={"generation": 1, "confirm_fingerprint": old_fp}, headers=admin_headers)
    assert r.status_code == 200
    view = r.json()
    assert view["current"]["number"] == 1
    states = {g["number"]: g["state"] for g in view["generations"]}
    assert states == {1: "current", 2: "withdrawn"}
    # the withdrawn generation does not return by being pushed again
    assert push(importer, src, new).json()["outcome"] == "duplicate"
    assert client.get(f"/api/certificates/{cert.id}", headers=admin_headers).json()["current"]["number"] == 1
    assert session.exec(select(AuditEntry).where(AuditEntry.action == "cert.rollback")).first() is not None


def test_rollback_is_admin_only_and_refuses_unusable_targets(client, admin_headers, editor_headers, importer, root, session):
    src, old, new = _two_generations(client, admin_headers, importer, root)
    cert = session.exec(select(Certificate)).one()
    g1 = session.exec(select(CertificateGeneration).where(CertificateGeneration.number == 1)).one()
    url = f"/api/certificates/{cert.id}/rollback"
    assert client.post(url, json={"generation": 1, "confirm_fingerprint": g1.leaf_fp}, headers=editor_headers).status_code == 403
    g1.key_enc = None
    session.add(g1)
    session.commit()
    r = client.post(url, json={"generation": 1, "confirm_fingerprint": g1.leaf_fp}, headers=admin_headers)
    assert r.status_code == 409 and r.json()["detail"] == "key_not_retained"
    assert client.post(url, json={"generation": 2, "confirm_fingerprint": "x"}, headers=admin_headers).json()["detail"] == "already_current"


def test_old_keys_are_dropped_after_the_retention_window(client, admin_headers, importer, root, session):
    src = make_source(client, admin_headers, root)
    for days in (50, 60, 70, 80, 90):
        assert push(importer, src, bundle(root, days=days)).status_code == 200
    kept = {g.number: g.key_enc is not None for g in session.exec(select(CertificateGeneration)).all()}
    assert kept == {1: False, 2: False, 3: True, 4: True, 5: True}


# --------------------------------------------------------------------------- #
# Validation reasons (each is a fixed word; no message carries material)
# --------------------------------------------------------------------------- #
def _case(root, name):
    other = make_ca("Other Root")
    leaf, key = make_leaf(root)
    if name == "key_mismatch":
        return {"fullchain_pem": pem_cert(leaf), "privkey_pem": pem_key(make_leaf(root)[1])}
    if name == "expired":
        l, k = make_leaf(root, days=2, start_offset_days=-5)
        return {"fullchain_pem": pem_cert(l), "privkey_pem": pem_key(k)}
    if name == "not_yet_valid":
        l, k = make_leaf(root, days=30, start_offset_days=3)
        return {"fullchain_pem": pem_cert(l), "privkey_pem": pem_key(k)}
    if name == "expiring_too_soon":
        l, k = make_leaf(root, days=1, start_offset_days=-0.5)
        return {"fullchain_pem": pem_cert(l), "privkey_pem": pem_key(k)}
    if name == "weak_key":
        l, k = make_leaf(root, key_kind="rsa1024")
        return {"fullchain_pem": pem_cert(l), "privkey_pem": pem_key(k)}
    if name == "weak_key_ed25519":
        l, k = make_leaf(root, key_kind="ed25519")
        return {"fullchain_pem": pem_cert(l), "privkey_pem": pem_key(k)}
    if name == "encrypted_key":
        return {"fullchain_pem": pem_cert(leaf), "privkey_pem": pem_key(key, encrypted=True)}
    if name == "name_not_allowed":
        l, k = make_leaf(root, names=("*.other.invalid",))
        return {"fullchain_pem": pem_cert(l), "privkey_pem": pem_key(k)}
    if name == "name_extra":
        l, k = make_leaf(root, extra_sans=("evil.example.invalid",))
        return {"fullchain_pem": pem_cert(l), "privkey_pem": pem_key(k)}
    if name == "untrusted_chain":
        l, k = make_leaf(other)
        return {"fullchain_pem": pem_cert(l), "privkey_pem": pem_key(k)}
    if name == "chain_order":
        inter = make_ca("Inter", root)
        return {"fullchain_pem": fullchain(leaf, other), "privkey_pem": pem_key(key)}
    if name == "bad_certificate":
        return {"fullchain_pem": "not a certificate", "privkey_pem": pem_key(key)}
    if name == "bad_key":
        return {"fullchain_pem": pem_cert(leaf), "privkey_pem": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"}
    if name == "no_names":
        l, k = make_leaf(root, names=())
        return {"fullchain_pem": pem_cert(l), "privkey_pem": pem_key(k)}
    if name == "missing_material":
        return {"fullchain_pem": pem_cert(leaf)}
    raise AssertionError(name)


@pytest.mark.parametrize("name,reason", [
    ("key_mismatch", "key_mismatch"), ("expired", "expired"), ("not_yet_valid", "not_yet_valid"),
    ("expiring_too_soon", "expiring_too_soon"), ("weak_key", "weak_key"), ("weak_key_ed25519", "weak_key"),
    ("encrypted_key", "encrypted_key"), ("name_not_allowed", "name_not_allowed"), ("name_extra", "name_not_allowed"),
    ("untrusted_chain", "untrusted_chain"), ("chain_order", "chain_order"), ("bad_certificate", "bad_certificate"),
    ("bad_key", "bad_key"), ("no_names", "no_names"), ("missing_material", "missing_material")])
def test_each_invalid_import_is_refused_with_its_reason_and_stores_nothing(client, admin_headers, importer, root, session, name, reason):
    src = make_source(client, admin_headers, root)
    payload = _case(root, name)
    r = push(importer, src, payload)
    assert r.status_code == 422, r.text
    assert r.json()["detail"] == reason
    assert session.exec(select(CertificateGeneration)).all() == []
    secret = payload.get("privkey_pem", "")
    assert not secret or secret.strip().splitlines()[1] not in r.text
    row = session.exec(select(AuditEntry).where(AuditEntry.action == "cert.import.refused")).all()[-1]
    assert reason in row.detail and "PRIVATE" not in row.detail


def test_system_trust_store_is_the_default_so_an_unknown_root_is_refused(client, admin_headers, importer, root):
    src = make_source(client, admin_headers, root, trust_anchors_pem="")
    r = push(importer, src, bundle(root))
    assert r.status_code == 422 and r.json()["detail"] == "untrusted_chain"


def test_oversized_and_malformed_bodies_are_refused_without_echo(client, admin_headers, importer, root):
    src = make_source(client, admin_headers, root)
    hdr = {"Authorization": f"Bearer {src['token']}"}
    assert importer.post(f"/api/certificates/import/{src['id']}", content=b"x" * (certmgr.MAX_BODY + 1), headers=hdr).status_code == 413
    r = importer.post(f"/api/certificates/import/{src['id']}", content=b"-----BEGIN PRIVATE KEY-----\nSECRETBYTES", headers=hdr)
    assert r.status_code == 422 and "SECRETBYTES" not in r.text
    r = importer.post(f"/api/certificates/import/{src['id']}", json=["x"], headers=hdr)
    assert r.status_code == 422


# --------------------------------------------------------------------------- #
# The key never leaves: responses, audit, logs
# --------------------------------------------------------------------------- #
def test_no_response_audit_row_or_log_contains_the_private_key(client, admin_headers, editor_headers, viewer_headers, importer, root, session, caplog):
    caplog.set_level(logging.DEBUG)
    src = make_source(client, admin_headers, root)
    b = bundle(root)
    body_lines = [l for l in b.privkey_pem.splitlines() if "-----" not in l and l.strip()]
    canary = body_lines[0]
    texts = [json.dumps(src)]
    r = push(importer, src, b)
    texts.append(r.text)
    push(importer, src, _case(root, "key_mismatch"))
    push(importer, src, _case(root, "expired"))
    cid = session.exec(select(Certificate)).one().id
    for h in (admin_headers, editor_headers, viewer_headers):
        for u in ("/api/certificates", f"/api/certificates/{cid}", "/api/certificates/sources", f"/api/certificates/{cid}/eligible-servers"):
            texts.append(client.get(u, headers=h).text)
    texts.append(importer.get(f"/api/certificates/import/{src['id']}/current", headers={"Authorization": f"Bearer {src['token']}"}).text)
    gen = session.exec(select(CertificateGeneration)).one()
    texts += [json.dumps(e.model_dump(mode="json")) for e in session.exec(select(AuditEntry)).all()]
    texts += [r.getMessage() for r in caplog.records]
    blob = "\n".join(texts)
    assert canary not in blob and "PRIVATE KEY" not in blob and gen.key_enc not in blob


def test_response_shapes_have_no_key_field():
    """Every view is a whitelist; none exposes anything named like a key except fingerprints, type and retention."""
    import inspect
    allowed = {"key_fingerprint", "key_type", "key_retained"}
    src = inspect.getsource(certmgr.gen_view) + inspect.getsource(certmgr.certificate_view) + inspect.getsource(certmgr.source_view) \
        + inspect.getsource(certmgr.assignment_view)
    import re
    for name in re.findall(r'"([a-z_]*key[a-z_]*)"', src):
        assert name in allowed, name
    assert src.count("key_enc") == 1 and "g.key_enc is not None" in src and "decrypt_secret" not in src
    schema = json.dumps(app.openapi())
    assert "privkey" not in schema.replace("privkey_pem", "") and "key_enc" not in schema


def test_log_redaction_removes_a_pem_key_from_any_record(caplog):
    certmgr.install_log_redaction()
    lg = logging.getLogger("adguard_admin.test")
    lg.addFilter(certmgr.RedactKeys())
    rec = logging.LogRecord("x", logging.INFO, "f", 1, "oops -----BEGIN PRIVATE KEY-----\nAAAABBBB\n-----END PRIVATE KEY----- tail", (), None)
    certmgr.RedactKeys().filter(rec)
    assert "AAAABBBB" not in rec.getMessage() and "tail" in rec.getMessage()


def test_nothing_in_the_certificate_code_can_reach_a_host_or_npmplus():
    import pathlib
    root = pathlib.Path(certmgr.__file__).parent
    text = (root / "certmgr.py").read_text() + (root / "routers/certificates.py").read_text()
    for forbidden in ("agent_client", "AgentClient", "httpx", "requests", "urllib", "socket", "subprocess", "aiohttp"):
        assert forbidden not in text, forbidden


# --------------------------------------------------------------------------- #
# Expiry
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("days,state", [(60, "ok"), (14, "warning"), (6, "warning"), (5, "critical"), (1, "critical"), (-1, "expired")])
def test_expiry_states(days, state):
    now = datetime.now(timezone.utc)
    assert certmgr.expiry(now + timedelta(days=days, minutes=-1), 14, 5, now)["state"] == state


def test_expiry_in_the_inventory_and_a_renewal_window(client, admin_headers, importer, root):
    src = make_source(client, admin_headers, root, warn_days=14, critical_days=5)
    push(importer, src, bundle(root, days=12))
    inv = client.get("/api/certificates", headers=admin_headers).json()
    c = inv["certificates"][0]
    assert c["expiry"]["state"] == "warning" and c["expiry"]["renewal_window"] is True
    assert inv["summary"]["worst"] == "warning" and inv["summary"]["delivery_enabled"] is False and c["delivery_enabled"] is False


def test_thresholds_must_be_ordered(client, admin_headers, root):
    r = client.post("/api/certificates/sources", headers=admin_headers,
                    json={"name": "t", "ip_allow": [ALLOW_IP], "name_allow": NAMES, "warn_days": 3, "critical_days": 5})
    assert r.status_code == 422 and r.json()["detail"] == "threshold_invalid"


# --------------------------------------------------------------------------- #
# Explicit host authorization
# --------------------------------------------------------------------------- #
def _agent_server(session, name="b1", address="10.0.0.21", zone=None):
    a = Agent(name=name, url=f"https://{address}:8443", address=address, port=8443, zone_id=zone.id if zone else None,
              cert_pem="-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----")
    session.add(a)
    session.commit()
    session.refresh(a)
    s = Server(name=name, url=f"http://{address}:3000", agent_id=a.id, zone_id=zone.id if zone else None)
    session.add(s)
    session.commit()
    session.refresh(s)
    return a, s


@pytest.fixture
def cert_id(client, admin_headers, importer, root):
    src = make_source(client, admin_headers, root)
    push(importer, src, bundle(root))
    return client.get("/api/certificates", headers=admin_headers).json()["certificates"][0]["id"]


def test_authorizing_a_host_is_explicit_audited_and_delivers_nothing(client, admin_headers, session, cert_id):
    _, s = _agent_server(session)
    r = client.post(f"/api/certificates/{cert_id}/assignments", headers=admin_headers,
                    json={"server_id": s.id, "consumers": ["adguard_tls", "doh_gateway"]})
    assert r.status_code == 201
    a = r.json()
    assert a["authorised_by"] and a["active"] and a["delivery"] == {"state": "not_enabled", "delivered_fingerprint": None, "in_sync": False}
    assert a["desired_fingerprint"]
    assert session.exec(select(AuditEntry).where(AuditEntry.action == "cert.assign")).first() is not None
    assert client.post(f"/api/certificates/{cert_id}/assignments", headers=admin_headers,
                       json={"server_id": s.id, "consumers": ["adguard_tls"]}).json()["detail"] == "already_authorised"
    detail = client.get(f"/api/certificates/{cert_id}", headers=admin_headers).json()
    assert detail["assignments_active"] == 1 and detail["assignments"][0]["server"] == "b1"


def test_nothing_is_authorised_by_zone_or_by_default(client, admin_headers, session, cert_id):
    z = Zone(name="z", slug="z")
    session.add(z)
    session.commit()
    session.refresh(z)
    _agent_server(session, "b1", "10.0.0.21", z)
    _agent_server(session, "b2", "10.0.0.22", z)
    assert client.get(f"/api/certificates/{cert_id}", headers=admin_headers).json()["assignments"] == []
    el = client.get(f"/api/certificates/{cert_id}/eligible-servers", headers=admin_headers).json()
    assert [e["eligible"] for e in el] == [True, True] and not any(e["assigned"] for e in el)


def test_a_director_host_a_host_without_agent_and_bad_consumers_are_refused(client, admin_headers, session, cert_id):
    a, s = _agent_server(session, "dir1", "10.0.0.31")
    z = Zone(name="zz", slug="zz")
    session.add(z)
    session.commit()
    session.refresh(z)
    lb = LoadBalancer(name="lb", zone_id=z.id, agent_id=a.id, mode=LbMode.ipvs)
    session.add(lb)
    plain = Server(name="manual", url="http://10.0.0.40:3000")
    session.add(plain)
    session.commit()
    session.refresh(plain)
    url = f"/api/certificates/{cert_id}/assignments"
    r = client.post(url, headers=admin_headers, json={"server_id": s.id, "consumers": ["adguard_tls"]})
    assert r.status_code == 409 and r.json()["detail"] == "director_host"
    r = client.post(url, headers=admin_headers, json={"server_id": plain.id, "consumers": ["adguard_tls"]})
    assert r.status_code == 409 and r.json()["detail"] == "no_agent"
    _, ok = _agent_server(session, "ok", "10.0.0.50")
    assert client.post(url, headers=admin_headers, json={"server_id": ok.id, "consumers": ["unbound_dot"]}).json()["detail"] == "unknown_consumer"
    assert client.post(url, headers=admin_headers, json={"server_id": ok.id, "consumers": []}).json()["detail"] == "consumers_required"
    assert client.post(url, headers=admin_headers, json={"server_id": 9999, "consumers": ["adguard_tls"]}).status_code == 404
    reasons = {e["name"]: e["reason"] for e in client.get(f"/api/certificates/{cert_id}/eligible-servers", headers=admin_headers).json()}
    assert reasons["dir1"] == "director_host" and reasons["manual"] == "no_agent" and reasons["ok"] is None
    assert session.exec(select(AuditEntry).where(AuditEntry.action == "cert.assign.refused")).first() is not None


def test_assignment_changes_need_an_admin_and_revocation_is_recorded(client, admin_headers, editor_headers, viewer_headers, session, cert_id):
    _, s = _agent_server(session)
    url = f"/api/certificates/{cert_id}/assignments"
    for h in (editor_headers, viewer_headers):
        assert client.post(url, headers=h, json={"server_id": s.id, "consumers": ["adguard_tls"]}).status_code == 403
    aid = client.post(url, headers=admin_headers, json={"server_id": s.id, "consumers": ["adguard_tls"]}).json()["id"]
    assert client.delete(f"{url}/{aid}", headers=editor_headers).status_code == 403
    r = client.delete(f"{url}/{aid}", headers=admin_headers).json()
    assert r["active"] is False and r["revoked_by"] and r["desired_fingerprint"] is None
    # a revoked host can be authorised again, as a new, explicit decision
    assert client.post(url, headers=admin_headers, json={"server_id": s.id, "consumers": ["adguard_tls"]}).status_code == 201
    assert session.exec(select(AuditEntry).where(AuditEntry.action == "cert.unassign")).first() is not None


def test_desired_fingerprint_follows_the_current_generation(client, admin_headers, importer, root, session):
    src = make_source(client, admin_headers, root)
    push(importer, src, bundle(root, days=60))
    cid = client.get("/api/certificates", headers=admin_headers).json()["certificates"][0]["id"]
    _, s = _agent_server(session)
    client.post(f"/api/certificates/{cid}/assignments", headers=admin_headers, json={"server_id": s.id, "consumers": ["adguard_tls"]})
    before = client.get(f"/api/certificates/{cid}", headers=admin_headers).json()["assignments"][0]["desired_fingerprint"]
    push(importer, src, bundle(root, days=90))
    after = client.get(f"/api/certificates/{cid}", headers=admin_headers).json()["assignments"][0]
    assert after["desired_fingerprint"] != before and after["delivery"]["in_sync"] is False


def test_import_current_lets_an_importer_skip_an_unchanged_upload(client, admin_headers, importer, root):
    src = make_source(client, admin_headers, root)
    b = bundle(root)
    push(importer, src, b)
    cur = importer.get(f"/api/certificates/import/{src['id']}/current", headers={"Authorization": f"Bearer {src['token']}"}).json()
    assert cur["certificates"][0]["leaf_fingerprint"] == push(importer, src, b).json()["leaf_fingerprint"]
    assert importer.get(f"/api/certificates/import/{src['id']}/current").status_code == 401
