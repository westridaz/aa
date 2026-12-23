"""SYNTHETIC host for the C5 browser test (R6.3 C5-R1): a fake AdGuard Home (plain HTTP) and a fake agent (mutual TLS, signed by the manager's own
CA) that answer exactly the calls the manager makes for the upstream integration, plus a control port the test uses to change what they say.

Run from backend/ with the backend's environment (it reads the manager's CA from the throwaway test database). Prints one JSON line
{"agent_port", "adguard_port", "ctl_port"} and serves until killed. Nothing here is a measurement of a real host: the real flow against a
real AdGuard Home, agent and Unbound is the live acceptance.
"""
import copy
import json
import pathlib
import ssl
import sys
import tempfile
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.pki import get_pki, sign_agent_csr, spec_hash

# R6.3 C7: the lifecycle documents are the agent's own goldens (written by the agent's tests), so the synthetic host answers the real contract.
LIFE_DIR = pathlib.Path(__file__).resolve().parents[2] / "agent" / "internal" / "unboundlife" / "testdata"


def life_doc(name):
    return json.loads((LIFE_DIR / f"life_{name}.golden.json").read_text())


OPERATOR = ["https://dns.example.net/dns-query", "[/corp.lan/]10.0.0.53"]
REQUIRED = ["config_valid", "process_running", "sockets_expected", "no_port53", "no_external_listener", "trust_anchor", "resolution",
            "dnssec_valid", "dnssec_bogus", "package_installed", "enabled_at_boot", "resolver_preserved"]
LOCK = threading.Lock()
S = {
    "list": list(OPERATOR), "file": "", "dns_port": 53, "dns_addresses": ["10.9.9.9"],
    "test": "ok",              # ok | fail | missing (test answers nothing for the entry)
    "write": "ok",             # ok | drop (answers 200, keeps nothing) | lost (keeps it, then closes the connection without an answer) | lostdrop (closes without an answer and keeps nothing)
    "failing_check": "",       # the id of a check the proof reports as failed
    "proof": "ok",             # ok | down (the agent answers 503)
    "zones": [], "zones_complete": True, "config_hash": "a" * 64, "views": 0, "listeners_port": 5335,
    "log": [], "proofs": 0,
    "read_down_after_write": False,   # AdGuard Home stops answering reads once a write was received (a lost answer that cannot be settled yet)
    # R6.3 C6: what the synthetic agent says about the DoT listener and where the DoT name leads
    "dot_listening": True, "dot_plain_ok": True, "dot_fp": "ab" * 32, "dot_days": 30, "dot_addrs": ["127.0.0.1"], "dot_name": "dot-e2e.unbound.fournine.ltd", "dot_trust": True, "dot_trust_answer": "done",
    "dot_log": [],
    # R6.3 C7: the lifecycle of the managed Unbound as the synthetic agent reports it
    "life_preview": "preview_update",   # preview_update | preview_update_no_rollback
    "life_ops": {}, "life_log": [], "life_held": None, "life_stale": False,
}


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def proof():
    checks = [{"id": c, "group": "x", "status": "failed" if c == S["failing_check"] else "passed"} for c in REQUIRED]
    ready = not S["failing_check"]
    listeners = [{"proto": p, "addr": "127.0.0.1", "port": S["listeners_port"], "process": "unbound"} for p in ("tcp", "udp")]
    return {"checked_at": now(), "verification": {"checks": checks, "ready": ready, "dns_checked": True, "checked_at": now()}, "listeners": listeners,
            "zones": {"complete": S["zones_complete"], "config_valid": True, "issues": [] if S["zones_complete"] else ["/etc/unbound/x.conf: not read"],
                      "files": 2, "config_sha256": S["config_hash"], "zones": S["zones"], "auth_zones": 0, "views": S["views"]}}


class Quiet(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send_json(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def body(self):
        n = int(self.headers.get("content-length") or 0)
        return json.loads(self.rfile.read(n) or b"{}") if n else {}


def dot_ca():
    from sqlmodel import Session
    from app.database import engine
    from app import mgmt_pki
    with Session(engine) as s:
        return mgmt_pki.public_ca_fingerprint(s, "dot")


def dot_check():
    from datetime import timedelta
    na = (datetime.now(timezone.utc) + timedelta(days=S["dot_days"])).strftime("%Y-%m-%dT%H:%M:%SZ")
    problems = [] if S["dot_listening"] else ["nothing listens on 127.0.0.1:8535"]
    return {"state": "ready" if not problems else "error", "enabled": True, "authorized": True, "doh_authorized": False, "doq_authorized": False,
            "tls_name": S["dot_name"], "port": 8535, "listening": S["dot_listening"], "plain_dns_ok": S["dot_plain_ok"], "plain_port": 5335,
            "effective_config_ok": True, "checked_at": now(), "live": True, "problems": problems,
            "certificate": {"fingerprint": S["dot_fp"], "not_after": na, "days_left": S["dot_days"]},
            # R6.4.4: the host's own certificate and AdGuard Home's trust in the private CA
            "identity": {"state": "valid", "name": S["dot_name"], "fingerprint": S["dot_fp"], "ca_fingerprint": dot_ca(), "not_after": na, "days_left": 60},
            "trust": {"supported": True, "installed": S["dot_trust"], "active": S["dot_trust"], "ca_fingerprint": dot_ca() if S["dot_trust"] else "",
                      "plain_dns_ok": True, "busy": False}}


class Agent(Quiet):
    def do_PUT(self):
        req = self.body()
        with LOCK:
            if self.path == "/v1/unbound":
                S["life_held"] = spec_hash(req)
                S["life_log"].append(["put_spec", req])
                return self.send_json(202, {"accepted": True, "hash": S["life_held"]})
            if self.path == "/v1/unbound-dot":
                S["dot_log"].append(["put", req])
                return self.send_json(200, {})
        self.send_json(404, {"error": "synthetic agent: not implemented"})

    def do_POST(self):
        req = self.body()
        with LOCK:
            if self.path == "/v1/unbound/lifecycle/check-updates":
                S["life_log"].append(["check", req])
                return self.send_json(200, {**life_doc("facts"), "note": "the package index was refreshed" if req.get("refresh") else "the package index was not refreshed; the versions below are what this host already knew", "refreshed": bool(req.get("refresh"))})
            if self.path == "/v1/unbound/lifecycle/preview":
                S["life_log"].append(["preview", req])
                name = S["life_preview"] if req["kind"] == "update" else "preview_uninstall"
                pv = life_doc(name)
                pv["kind"] = req["kind"]
                return self.send_json(200, pv)
            if self.path == "/v1/unbound/lifecycle/apply":
                S["life_log"].append(["apply", req])
                if S["life_stale"]:
                    return self.send_json(409, {"error": "stale: the plan changed since the preview"})
                op = life_doc("operation_done")
                op.update(id=req["operation_id"], kind=req["kind"], phase="installing", outcome="", detail="", rollback=None)
                S["life_ops"][req["operation_id"]] = op
                return self.send_json(202, op)
            if self.path == "/v1/unbound-dot/trust/preview":
                install = req["action"] == "install"
                return self.send_json(200, {"action": req["action"], "ca_fingerprint": dot_ca() if install else "", "namespace": "unbound.fournine.ltd",
                                            "file": "/etc/systemd/system/AdGuardHome.service.d/20-adguard-admin-dot-trust.conf", "before": "", "restart": True,
                                            "after": "[Service]\nEnvironment=\"SSL_CERT_DIR=/etc/ssl/certs:SYNTHETIC\"\n" if install else "", "hash": "f" * 64})
            if self.path == "/v1/unbound-dot/trust/apply":
                S["dot_log"].append(["trust", req])
                if S["dot_trust_answer"] == "done":
                    S["dot_trust"] = req["action"] == "install"
                return self.send_json(200, {"action": req["action"], "outcome": S["dot_trust_answer"], "reason": "" if S["dot_trust_answer"] == "done" else "plain DNS did not come back", "at": now()})
            if self.path == "/v1/unbound-dot/resolution":
                addrs = S["dot_addrs"]
                ok = bool(addrs) and all(a.startswith("127.") or a == "::1" for a in addrs)
                return self.send_json(200, {"name": req.get("name"), "ok": ok, "addresses": addrs, "sources": [{"kind": "hosts", "addresses": addrs}],
                                            "reasons": [] if ok else [f"the name leads to {addrs[0]}, which is not loopback"]})
        self.send_json(404, {"error": "synthetic agent: not implemented"})

    def do_GET(self):
        if self.path == "/v1/unbound":
            with LOCK:
                return self.send_json(200, {"desired_hash": S["life_held"]})
        if self.path == "/v1/unbound/lifecycle":
            with LOCK:
                return self.send_json(200, life_doc("facts"))
        if self.path.startswith("/v1/unbound/lifecycle/operations/"):
            with LOCK:
                op = S["life_ops"].get(self.path.rsplit("/", 1)[1])
                return self.send_json(200, op) if op else self.send_json(404, {"error": "not found"})
        if self.path in ("/v1/unbound-dot/check", "/v1/unbound-dot"):
            with LOCK:
                return self.send_json(200, dot_check())
        if self.path == "/v1/unbound/upstream-proof":
            with LOCK:
                S["proofs"] += 1
                if S["proof"] == "down":
                    return self.send_json(503, {"error": "synthetic: the agent cannot prove anything right now"})
                return self.send_json(200, proof())
        self.send_json(404, {"error": "synthetic agent: not implemented"})


class AdGuard(Quiet):
    def do_GET(self):
        with LOCK:
            if self.path == "/control/status":
                return self.send_json(200, {"dns_port": S["dns_port"], "dns_addresses": S["dns_addresses"], "running": True})
            if self.path == "/control/dns_info":
                if S["read_down_after_write"] and any(e[0] == "write" for e in S["log"]):
                    return self.send_json(503, {"message": "synthetic: AdGuard Home is not answering"})
                return self.send_json(200, {"upstream_dns": list(S["list"]), "upstream_dns_file": S["file"], "bootstrap_dns": ["9.9.9.9"]})
        self.send_json(404, {})

    def do_POST(self):
        req = self.body()
        with LOCK:
            if self.path == "/control/test_upstream_dns":
                ups = req.get("upstream_dns") or []
                S["log"].append(["test", ups])
                if S["test"] == "missing":
                    return self.send_json(200, {})
                return self.send_json(200, {u: ("OK" if S["test"] == "ok" else "dial udp 127.0.0.1:5335: i/o timeout") for u in ups})
            if self.path == "/control/dns_config":
                S["log"].append(["write", req])
                if S["write"] == "divergent":
                    S["list"] = ["tls://someone-else.example.net"]      # somebody else's edit landed in the same instant
                elif S["write"] not in ("drop", "lostdrop"):
                    S["list"] = list(req.get("upstream_dns", S["list"]))
                if S["write"] in ("lost", "lostdrop"):
                    self.close_connection = True
                    self.connection.close()
                    return
                return self.send_json(200, {})
        self.send_json(404, {})


class Ctl(Quiet):
    def do_GET(self):
        with LOCK:
            self.send_json(200, S)

    def do_POST(self):
        req = self.body()
        with LOCK:
            for k, v in req.items():
                if k == "life_finish":      # {"id": ..., "as": "done"|"rolled_back"}: the synthetic agent finishes an action
                    op = S["life_ops"][v["id"]]
                    op.update(copy.deepcopy(life_doc("operation_done" if v["as"] == "done" else "operation_rolled_back")), id=v["id"], kind=op["kind"])
                elif k == "reset":
                    S.update(list=list(OPERATOR), file="", test="ok", write="ok", failing_check="", proof="ok", zones=[], zones_complete=True, views=0,
                             config_hash="a" * 64, dns_addresses=["10.9.9.9"], dns_port=53, log=[], proofs=0, read_down_after_write=False,
                             dot_listening=True, dot_plain_ok=True, dot_fp="ab" * 32, dot_days=30, dot_addrs=["127.0.0.1"], dot_log=[], dot_trust=True, dot_trust_answer="done",
                             life_preview="preview_update", life_ops={}, life_log=[], life_held=None, life_stale=False)
                else:
                    S[k] = v
        self.send_json(200, {"ok": True})


def serve(handler, ctx=None):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    if ctx is not None:
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]


def main():
    pki = get_pki()
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "synthetic-agent")]))
           .sign(key, hashes.SHA256()))
    cert = sign_agent_csr(pki.ca_cert_pem, pki.ca_key_pem, csr.public_bytes(serialization.Encoding.PEM).decode(), name="synthetic-agent", address="127.0.0.1")
    d = tempfile.mkdtemp(prefix="synthetic-agent-")
    open(f"{d}/ca.pem", "w").write(pki.ca_cert_pem)
    open(f"{d}/cert.pem", "w").write(cert)
    open(f"{d}/key.pem", "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(f"{d}/cert.pem", f"{d}/key.pem")
    ctx.load_verify_locations(f"{d}/ca.pem")
    ctx.verify_mode = ssl.CERT_REQUIRED
    ports = {"agent_port": serve(Agent, ctx), "adguard_port": serve(AdGuard), "ctl_port": serve(Ctl)}
    print(json.dumps(ports), flush=True)
    threading.Event().wait()


if __name__ == "__main__":
    sys.exit(main())
