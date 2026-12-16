#!/usr/bin/env python3
"""R6.3 C0: how a REAL AdGuard Home resolves and validates a DNS-over-TLS upstream given by hostname (decision: trust model B).

Disposable CI runner only. Uses the pinned AdGuard Home binaries (AGH_BIN_CURRENT / AGH_BIN_LEGACY) and AdGuard Home's own
test endpoint POST /control/test_upstream_dns, against a small local DoT server with a test CA. It never disables verification.
  c0-adguard-dot.py --pki DIR --phase untrusted|trusted
Phase "trusted" expects the test CA to be in the (disposable) system trust store, which emulates a publicly trusted certificate.
"""
import argparse, base64, json, os, socket, ssl, struct, subprocess, sys, tempfile, threading, time, urllib.request

BCRYPT = "$2b$10$tMv5dxYrHMilar/z7TNBFuZLgbHIeTPefwKzIAJbXjMS7O7SKemsu"   # probe-test-pw
ap = argparse.ArgumentParser(); ap.add_argument("--pki", required=True); ap.add_argument("--phase", required=True); a = ap.parse_args()
PKI = a.pki


def sh(*c, **k):
    return subprocess.run(c, capture_output=True, text=True, **k)


def mkpki():
    if os.path.exists(f"{PKI}/ca.pem"):
        return
    os.makedirs(PKI, exist_ok=True)
    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", f"{PKI}/ca.key", "-out", f"{PKI}/ca.pem", "-subj", "/CN=c0 test CA", "-days", "3")
    for name, san in (("good", "DNS:unbound.c0.test,DNS:hosts-only.c0.test,IP:127.0.0.1"), ("wrongname", "DNS:other.c0.test")):
        sh("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", f"{PKI}/{name}.key", "-out", f"{PKI}/{name}.csr", "-subj", f"/CN={name}")
        open(f"{PKI}/{name}.ext", "w").write(f"subjectAltName={san}\nextendedKeyUsage=serverAuth\n")
        sh("openssl", "x509", "-req", "-in", f"{PKI}/{name}.csr", "-CA", f"{PKI}/ca.pem", "-CAkey", f"{PKI}/ca.key", "-CAcreateserial", "-out", f"{PKI}/{name}.pem", "-days", "2", "-extfile", f"{PKI}/{name}.ext")


def port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def answer(q, nx=False, a_rec=True):
    i = 12
    while q[i]:
        i += q[i] + 1
    qend = i + 5
    qtype = struct.unpack(">H", q[i + 1:i + 3])[0]
    hdr = bytearray(q[:12]); hdr[2], hdr[3] = 0x81, 0x83 if nx else 0x80
    body = q[12:qend]
    if nx or qtype != 1 or not a_rec:
        hdr[6:8] = b"\x00\x00"; return bytes(hdr[:6]) + b"\x00\x00" + bytes(hdr[8:12]) + body
    hdr[6:8] = b"\x00\x01"; hdr[8:12] = b"\x00\x00\x00\x00"
    return bytes(hdr) + body + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([127, 0, 0, 1])


class Stub:   # a bootstrap resolver that answers every A query with 127.0.0.1 (or NXDOMAIN)
    def __init__(self, nx=False):
        self.nx = nx; self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); self.s.bind(("127.0.0.1", 0)); self.port = self.s.getsockname()[1]; self.seen = []
        threading.Thread(target=self.run, daemon=True).start()
    def run(self):
        while True:
            try:
                d, ad = self.s.recvfrom(4096)
            except OSError:
                return
            try:
                self.seen.append(d[13:13 + d[12]].decode(errors="replace")); self.s.sendto(answer(d, self.nx), ad)
            except Exception:
                pass


STATE = {}


def dot_server(cert, key, p):
    """One listener for the whole run; the certificate is switched by set_cert() (closing a listening socket does not wake accept())."""
    set_cert(cert, key)
    if "ls" in STATE:
        return
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind(("127.0.0.1", p)); ls.listen(8); STATE["ls"] = ls
    def conn(c):
        try:
            c = STATE["ctx"].wrap_socket(c, server_side=True)
            while True:
                h = c.recv(2)
                if len(h) < 2:
                    return
                n = struct.unpack(">H", h)[0]; q = b""
                while len(q) < n:
                    q += c.recv(n - len(q))
                r = answer(q); c.sendall(struct.pack(">H", len(r)) + r)
        except Exception:
            pass
    def loop():
        while True:
            try:
                c, _ = ls.accept()
            except OSError:
                return
            threading.Thread(target=conn, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return ls


def set_cert(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert, key); STATE["ctx"] = ctx


class Agh:
    def __init__(self, binpath, schema):
        self.bin = binpath; self.d = tempfile.mkdtemp(prefix="c0agh"); self.web = port(); self.dns = port()
        doh = "http:\n  address: 127.0.0.1:%d\n" % self.web
        self.yaml = f"{self.d}/AdGuardHome.yaml"; os.makedirs(f"{self.d}/work")
        open(self.yaml, "w").write(f"{doh}users:\n  - name: admin\n    password: {BCRYPT}\ndns:\n  bind_hosts:\n    - 127.0.0.1\n  port: {self.dns}\n  upstream_dns:\n    - 127.0.0.1:9\n  bootstrap_dns:\n    - 127.0.0.1:9\n  ratelimit: 0\nschema_version: {schema}\n")
        os.chmod(self.yaml, 0o600)
        self.p = subprocess.Popen([binpath, "--no-check-update", "-c", self.yaml, "-w", f"{self.d}/work", "--no-permcheck"], stdout=open(f"{self.d}/log", "a"), stderr=subprocess.STDOUT)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", self.web), 1).close(); break
            except OSError:
                time.sleep(0.2)
        time.sleep(1)
    def api(self, path, body):
        req = urllib.request.Request(f"http://127.0.0.1:{self.web}{path}", data=json.dumps(body).encode(), headers={"Authorization": "Basic " + base64.b64encode(b"admin:probe-test-pw").decode(), "Content-Type": "application/json"})
        t = time.time()
        try:
            with urllib.request.urlopen(req, timeout=40) as f:
                return json.loads(f.read().decode() or "null"), round(time.time() - t, 1)
        except Exception as e:
            return f"HTTP/API error: {e}", round(time.time() - t, 1)
    def test(self, ups, boot):
        return self.api("/control/test_upstream_dns", {"upstream_dns": ups, "bootstrap_dns": boot, "private_upstream": []})
    def stop(self):
        self.p.terminate(); self.p.wait(10)


def main():
    mkpki()
    print(f"##### phase={a.phase}  system trust store has the test CA: {os.path.exists('/usr/local/share/ca-certificates/c0.crt')}")
    for env, schema in (("AGH_BIN_CURRENT", 35), ("AGH_BIN_LEGACY", 33)):
        b = os.environ.get(env)
        if not b:
            print(f"{env} not set"); continue
        print(f"\n=== {env}: {sh(b, '--version').stdout.strip()}")
        agh = Agh(b, schema)
        good = dot_server(f"{PKI}/good.pem", f"{PKI}/good.key", 8535)
        stub = Stub(); nxstub = Stub(nx=True)
        up = "tls://unbound.c0.test:8535"
        def show(label, res):
            print(f"[{label}] ({res[1]}s) {json.dumps(res[0])[:300]}")
        show("hostname upstream, bootstrap answers 127.0.0.1 (valid cert, name matches)", agh.test([up], [f"127.0.0.1:{stub.port}"]))
        print("   bootstrap stub saw:", sorted(set(stub.seen)))
        show("hostname upstream, bootstrap says NXDOMAIN", agh.test([up], [f"127.0.0.1:{nxstub.port}"]))
        show("hostname upstream, bootstrap unreachable (127.0.0.1:9)", agh.test([up], ["127.0.0.1:9"]))
        show("IP-literal upstream tls://127.0.0.1:8535 (cert has IP SAN 127.0.0.1)", agh.test(["tls://127.0.0.1:8535"], []))
        show("IP-literal with the hostname set elsewhere? (tls://127.0.0.1:8535 name check)", agh.test(["tls://127.0.0.1:8535"], [f"127.0.0.1:{stub.port}"]))
        # circular dependency: the bootstrap IS AdGuard Home itself, whose upstream is this very DoT hostname
        agh.api("/control/dns_config", {"upstream_dns": [up], "bootstrap_dns": [f"127.0.0.1:{agh.dns}"]})
        show("CIRCULAR: bootstrap = AdGuard Home's own DNS port, whose upstream is the DoT hostname", agh.test([up], [f"127.0.0.1:{agh.dns}"]))
        # a certificate for another name on the same endpoint
        set_cert(f"{PKI}/wrongname.pem", f"{PKI}/wrongname.key")
        show("certificate for the WRONG name (valid chain), bootstrap ok", agh.test([up], [f"127.0.0.1:{stub.port}"]))
        set_cert(f"{PKI}/good.pem", f"{PKI}/good.key")
        # /etc/hosts: only informational; the runner is disposable, the entry is removed afterwards
        try:
            with open("/etc/hosts", "a") as fh:
                fh.write("\n127.0.0.1 hosts-only.c0.test #c0\n")
            show("hostname that exists ONLY in /etc/hosts, bootstrap unreachable", agh.test(["tls://hosts-only.c0.test:8535"], ["127.0.0.1:9"]))
            show("hostname that exists ONLY in /etc/hosts, no bootstrap given", agh.test(["tls://hosts-only.c0.test:8535"], []))
        except PermissionError:
            print("[hosts] not permitted (not root): skipped")
        finally:
            try:
                lines = [l for l in open("/etc/hosts").read().split("\n") if "#c0" not in l]; open("/etc/hosts", "w").write("\n".join(lines))
            except Exception:
                pass
        agh.stop()


main()
