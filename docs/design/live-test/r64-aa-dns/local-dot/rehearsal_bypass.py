"""Can localcheck.py tell an ordinary HTTPS connection from a DNS bypass? Runs on the lab as rehearsal_local.py left it.

A small server on another address plays both roles on the same port 443: a download that stays open (what the update check looks like), and a real DoH
resolver that answers every name. Each way around Unbound must be caught, also when the check of the settings is left out of the judgement."""
import base64
import http.server
import ipaddress
import re
import ssl
import sys
import threading
import time
from pathlib import Path

import rehearsal_local as X

r, R, H, ck = X.r, X.R, X.H, X.ck
NAME, WEB = "aa-dns-1.unbound.fournine.ltd", f"{r.V4}.1"
doh = []


class Web(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 900

    def log_message(self, *a): pass

    def reply(self, body, kind):
        self.send_response(200)
        self.send_header("content-type", kind)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def answer(self, q):
        doh.append(q)
        self.reply(q[:2] + b"\x81\x83" + q[4:6] + b"\0\0\0\0\0\0" + q[12:q.index(b"\0", 12) + 5], "application/dns-message")   # NXDOMAIN, as the real one would say

    def do_GET(self):
        m = re.search(r"dns=([\w-]+)", self.path)
        if m:
            return self.answer(base64.urlsafe_b64decode(m[1] + "=="))
        self.reply(b"||blocked.invalid^\n", "text/plain")

    def do_POST(self):
        self.answer(self.rfile.read(int(self.headers["content-length"])))


def check(mode, expect, when):
    p = r.lab("exec", H, "bash", "-c", f"AA_OK={r.MARK} AA_FRESH={r.MARK} python3 /root/localcheck.py {mode} {NAME}", check=False)
    out = p.stdout + p.stderr
    R.show(p)
    ck((p.returncode == 0) == (expect == 0), f"localcheck.py {mode}: {when}" + ("" if expect == 0 else " -> caught"), out)
    return out


def yaml(edit, undo=False):
    """Settings by hand, as somebody could make them, then a restart."""
    f = "/opt/AdGuardHome/AdGuardHome.yaml"
    if undo:
        r.hx(H, f"systemctl stop AdGuardHome; cp -p /root/clean.yaml {f}; systemctl start AdGuardHome")
    else:
        r.hx(H, f"systemctl stop AdGuardHome; cp -p {f} /root/clean.yaml; python3 -; systemctl start AdGuardHome", stdin=f"p='{f}'; t=open(p).read(); n={edit}\nassert n!=t; open(p,'w').write(n)")
    r.until("AdGuard Home answers", 60, lambda: r.hx(H, "ss -H -lnt 'sport = :853'") != "")
    time.sleep(3)


def parser():
    """The part that reads packets and socket lists, on made-up IPv4 and IPv6 input (this lab has no IPv6)."""
    import socket
    import struct
    src = (X.HERE / "localcheck.py").read_text()
    ns = {}
    exec(src[src.index("import glob"):src.index("if len(sys.argv)")] + src[src.index("DNSPORTS ="):src.index("def used(")], ns)
    w = ns["Wire"].__new__(ns["Wire"])
    w.asked, w.raw = [], []
    q = lambda n, t: struct.pack(">HHHHHH", 7, 256, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in n.split(".")) + b"\0" + struct.pack(">HH", t, 1)  # noqa: E731
    v4 = lambda p, d: struct.pack(">BBHHHBBH4s4s", 0x45, 0, 0, 0, 0, 64, p, 0, b"\n\0\1\xcd", socket.inet_aton(d))  # noqa: E731
    v6 = lambda p, d: struct.pack(">IHBB16s16s", 6 << 28, 0, p, 64, b"\0" * 16, socket.inet_pton(socket.AF_INET6, d))  # noqa: E731
    udp = lambda b: struct.pack(">HHHH", 4444, 53, 8 + len(b), 0) + b  # noqa: E731
    tcp = lambda b: struct.pack(">HHIIBBHHH", 4445, 53, 0, 0, 5 << 4, 24, 0, 0, 0) + struct.pack(">H", len(b)) + b  # noqa: E731
    w.packet(v4(17, "9.9.9.9") + udp(q("a.example", 1)), 0x800)
    w.packet(v6(17, "2620:fe::fe") + udp(q("b.example", 28)), 0x86dd)
    w.packet(v6(6, "2620:fe::fe") + tcp(q("c.example", 1)), 0x86dd)
    ck(w.asked == [(4444, "9.9.9.9", "a.example", 1), (4444, "2620:fe::fe", "b.example", 28), (4445, "2620:fe::fe", "c.example", 1)], "questions are read from IPv4 and IPv6 packets, UDP and TCP", w.asked)
    rev = ".".join(reversed("fd77007700000000000000000000000b")) + ".ip6.arpa"
    pub = ".".join(reversed("26200000000000fe00000000000000fe".replace("26200000000000fe", "262000fe00000000"))) + ".ip6.arpa"
    p = ns["private_ptr"]
    ck(p("5.1.0.10.in-addr.arpa", 12) and p(rev, 12) and not p("9.9.9.9.in-addr.arpa", 12) and not p(pub, 12) and not p("5.1.0.10.in-addr.arpa", 1) and not p("example.com", 12), "only reverse lookups of private addresses are the exception")
    ck([ns["split"](x) for x in ("[2620:fe::fe]:853", "[::ffff:10.0.1.5]:443", "127.0.0.1:8535", "10.0.1.2%eth0:53", "*:*")] == [("2620:fe::fe", 853), ("10.0.1.5", 443), ("127.0.0.1", 8535), ("10.0.1.2", 53), ("*", 0)], "addresses of both families are read")


def main():
    if r.MGR_NAME not in Path("/etc/hosts").read_text():
        with open("/etc/hosts", "a") as f:
            f.write(f"{r.V4}.1 {r.MGR_NAME}\n")
    r.lab("up")
    r.lab("start", H)
    r.mgr_start()
    r.hx(H, "cat > /root/localcheck.py", stdin=(X.HERE / "localcheck.py").read_text())
    r.hx(H, f"grep -q {NAME} /etc/hosts || echo '127.0.0.1 {NAME}' >> /etc/hosts")
    sc = r.certs()
    pem, key = webcert(sc)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    (r.LAB / "webleaf.pem").write_text(pem + key)
    ctx.load_cert_chain(r.LAB / "webleaf.pem")
    srv = http.server.ThreadingHTTPServer((f"{r.V4}.1", 443), Web)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    r.until("the host is online", 200, lambda: r.api.get("/api/servers")[0]["status"] == "online")
    r.agh(H, "filtering/config", {"enabled": True, "interval": 0})
    X.aa("authorise 7")
    if "wanted True" not in X.ld("status"):
        X.ld("listen")
    s = X.ld("status")
    if "active True" not in s:
        X.ld("trust-apply " + X.last(X.ld("trust-plan")))
    if "asks: tls://" not in s:
        X.ld("to-dot")
    print("======== the test itself", flush=True)
    del R.rows[:]
    parser()
    out = check("dot", 0, "nothing special")
    ck("open, and nothing was sent" not in out, "no other connection was there")
    check("bypass", 0, "nothing special")

    # ---- 1. your case: an ordinary HTTPS connection stays open
    r.agh(H, "filtering/add_url", {"name": "x", "url": f"https://{WEB}/list.txt", "whitelist": False})
    conn = r.hx(H, "ss -Htnp state established 'dport = :443' | grep -i adguard; true")
    ck(f"{r.V4}.1:443" in conn, "AdGuard Home holds an ordinary connection to port 443; the old rule failed on exactly this", conn)
    out = check("dot", 0, "an ordinary HTTPS connection is open")
    ck(f"note  open, and nothing was sent" in out and f"{r.V4}.1:443" in out, "it is named, and shown not to carry the questions")
    check("bypass", 0, "an ordinary HTTPS connection is open")
    ck(not doh, "the server got no DNS question", len(doh))

    # ---- 2. the real thing, on the same address and port
    L = f"    - tls://{NAME}:8535\\n"
    d = f"https://{WEB}/dns-query"
    cases = [("DoH beside Unbound, both asked", f"t.replace('{L}', '{L}    - {d}\\n').replace('upstream_mode: load_balance', 'upstream_mode: parallel')", True, True),
             ("DoH as fallback", f"t.replace('  fallback_dns: []', '  fallback_dns:\\n    - {d}')", False, True),
             ("plain DNS as fallback", f"t.replace('  fallback_dns: []', '  fallback_dns:\\n    - {r.UPSTREAM}')", False, True),
             ("DoH for one client only", "t.replace('  persistent: []', '''  persistent:\\n    - name: me\\n      ids:\\n        - 127.0.0.1\\n      upstreams:\\n        - " + d + "\\n      uid: 018f0000-0000-7000-8000-000000000001\\n      safe_search:\\n        enabled: false\\n''')", True, True)]
    for what, edit, seen_used, seen_gone in cases:
        doh.clear()
        yaml(edit)
        out = check("dot", 1, what)
        rows = [x for x in out.splitlines() if x.startswith("FAIL")]
        cfg = [x for x in rows if "upstream" in x and "8535" in x or "fallback" in x or "client has" in x]
        ck(cfg, f"{what}: the settings show it", rows)
        if seen_used:
            ck([x for x in rows if x not in cfg and ("sent" in x or "used no DNS" in x)], f"{what}: and so do the connections, without looking at the settings", rows)
            ck(len(doh) >= 20, "it was a real one: the server got the questions", len(doh))
        # `bypass` refuses to begin when a setting is wrong; leave the settings out to see whether the outage alone finds it
        r.hx(H, r"sed 's/^settings(f/(lambda *a: None)(f/; s/ or pid <= 0 or fails:/ or pid <= 0:/; s/^    used(adguard_pid())$/    pass/' /root/localcheck.py > /root/blind.py; cmp -s /root/blind.py /root/localcheck.py && exit 1; true")
        p = r.lab("exec", H, "bash", "-c", f"AA_OK={r.MARK} AA_FRESH={r.MARK} python3 /root/blind.py bypass {NAME}", check=False)
        R.show(p)
        ck("FAIL  without Unbound none of" in p.stdout, f"{what}: without Unbound names are still answered, so the outage alone finds it", p.stdout + p.stderr)
        ck("PASS  with Unbound back" in p.stdout and r.hx(H, "systemctl is-active unbound") == "active", "Unbound is back")
        out = check("bypass", 1, what)
        ck("nothing was stopped" in out, "with a wrong setting `bypass` does not even begin")
        yaml("", undo=True)
    doh.clear()
    check("dot", 0, "everything as it was")
    check("bypass", 0, "everything as it was")
    r.until("the manager is content", 200, lambda: r.api.get("/api/servers")[0]["status"] == "online")
    X.ld("status")
    X.ld("to-plain")
    print(f"\n{sum(R.rows)} passed, {len(R.rows) - sum(R.rows)} FAILED; the machines had IPv4 only")
    sys.exit(0 if all(R.rows) else 1)


def webcert(sc):
    """A certificate of the lab's public root for WEB."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    ca, key, now = r.pki("root"), ec.generate_private_key(ec.SECP256R1()), datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, WEB)])).issuer_name(ca.cert.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(WEB))]), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.key.public_key()), False).sign(ca.key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode(), key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


if __name__ == "__main__":
    main()
