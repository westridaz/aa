#!/usr/bin/env python3
"""R6.4.4, on AA-DNS itself, with sudo. No key is shown, only compared.

    sudo python3 localcheck.py plain          AdGuard Home asks Unbound over plain loopback DNS (before, and after the way back)
    sudo python3 localcheck.py dot NAME       it asks NAME over DoT: listener, CA limits, trust, keys, the connection itself
    sudo python3 localcheck.py off NAME       like plain, and nothing of the DoT link is left
    sudo python3 localcheck.py bypass NAME    NOT reading only: stops Unbound for some seconds. If anything else could resolve for AdGuard Home, it would now

The first three only read. Every one of them also checks client DoT on 853, DNSSEC and that AdGuard Home has no second way to resolve.
"""
import glob
import hashlib
import ipaddress
import os
import re
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

if len(sys.argv) < 2 or sys.argv[1] not in ("plain", "dot", "off", "bypass") or (sys.argv[1] != "plain" and len(sys.argv) != 3):
    sys.exit(__doc__)
if os.geteuid():
    sys.exit("run it with sudo")
MODE, NAME = sys.argv[1], (sys.argv + [""])[2]
NS = "unbound.fournine.ltd"
OK, BAD, FRESH = os.environ.get("AA_OK", "example.com"), os.environ.get("AA_BAD", "dnssec-failed.org"), os.environ.get("AA_FRESH", "example.com")
STATE, STORE = "/var/lib/adguard-admin-agent", "/var/lib/adguard-admin-agent/certs/live"
UB, TRUST = "/etc/unbound/adguard-admin-dot", "/etc/adguard-admin-dot-trust"
DROPIN = "/etc/systemd/system/AdGuardHome.service.d/20-adguard-admin-dot-trust.conf"
fails = 0


def row(good, text, detail=""):
    global fails
    fails += not good
    print(("PASS  " if good else "FAIL  ") + text + (f"  -- {str(detail)[:300]}" if detail != "" and not good else ""), flush=True)


def sh(*a, inp=None):
    p = subprocess.run(a, capture_output=True, text=True, input=inp)
    return p.returncode, (p.stdout + p.stderr).strip()


def query(name, dnssec=False, cd=False):
    q = struct.pack(">HHHHHH", 7, 0x0100 | (0x10 if cd else 0), 1, 0, 0, int(dnssec)) + b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0\0\1\0\1"
    return q + (b"\0" + struct.pack(">HHIH", 41, 1232, 0x8000, 0) if dnssec else b"")


def exact(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise OSError("connection closed")
        b += c
    return b


def udp(addr, port, q, wait=8):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(wait)
        s.connect((addr, port))
        for n in range(3):
            try:
                s.send(q)
                return s.recv(4096)
            except OSError:
                if n == 2:
                    raise


def tls(addr, port, name, ca, q=None):
    """Strict: the CA file (None: this machine's own), the name, TLS 1.2 or newer."""
    c = ssl.create_default_context(cafile=ca)
    c.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection((addr, port), 10) as raw, c.wrap_socket(raw, server_hostname=name) as s:
        r = b""
        if q:
            s.sendall(struct.pack(">H", len(q)) + q)
            r = exact(s, struct.unpack(">H", exact(s, 2))[0])
        return s.getpeercert(), s.getpeercert(binary_form=True), r


def pub(path, what="key"):
    """A digest of the PUBLIC half, to compare keys without showing one."""
    a = ["openssl", "pkey", "-in", path, "-pubout"] if what == "key" else ["openssl", "x509", "-in", path, "-noout", "-pubkey"]
    n, t = sh(*a)
    return hashlib.sha256(t.encode()).hexdigest() if n == 0 and "BEGIN PUBLIC KEY" in t else None


def listeners(port):
    return set(sh("ss", "-H", "-lntu", f"sport = :{port}")[1].split()[4::6])


def adguard_pid():
    return int(sh("systemctl", "show", "-p", "MainPID", "--value", "AdGuardHome")[1] or 0)


def env(pid):
    try:
        with open(f"/proc/{pid}/environ", "rb") as f:
            return f.read().decode(errors="replace").split("\0")
    except OSError:
        return []


def ylist(key):
    """One list out of AdGuard Home's settings, without a YAML library."""
    m = re.search(rf"^  {key}:(?: \[\])?\n((?:    - .*\n)*)", open("/opt/AdGuardHome/AdGuardHome.yaml").read(), re.M)
    return None if m is None else [x.strip()[2:].strip("'\"") for x in m.group(1).splitlines()]


YAML = "/opt/AdGuardHome/AdGuardHome.yaml"
DNSPORTS = {53, 853, 5335, 784, 8853}          # DNS, DoT, Unbound's plain port, DoQ


def settings(link):
    """Every place in AdGuard Home's settings (v1.0.2) that can name a resolver or a DNS service, not only the upstream list."""
    t = open(YAML).read()
    row(ylist("upstream_dns") == [link], f"AdGuard Home's only upstream is {link}", ylist("upstream_dns"))
    row(ylist("fallback_dns") == [], "it has no fallback that could hide a broken link", ylist("fallback_dns"))
    row(re.search(r'^  upstream_dns_file: ""$', t, re.M), "no upstream file takes the place of that list")
    c = t[t.index("\nclients:"):]
    own = re.findall(r"^ +upstreams:(?! \[\]$).*(?:\n +- .*)*", c, re.M)
    row(not own, "no client has upstreams of its own", " ".join(own))
    on = re.findall(r"^ *((?:safebrowsing|parental)_enabled): true$", t, re.M)
    row(not on, "Browsing Security and Parental Control are off (they ask AdGuard's servers over DoH)", on)
    row(re.search(r'^http_proxy: ""$', t, re.M), "no proxy is set")
    if re.search(r"^  use_private_ptr_resolvers: true$", t, re.M):
        print(f"note  names of PRIVATE addresses (reverse lookups) go to {', '.join(ylist('local_ptr_upstreams') or []) or 'the resolvers of this machine, ' + ', '.join(nameservers())}, not to Unbound. That is AdGuard Home's own default")


def nameservers():
    return re.findall(r"^nameserver\s+(\S+)", open("/etc/resolv.conf").read(), re.M)


def split(x):
    h, _, p = x.rpartition(":")
    return h.strip("[]").split("%")[0].removeprefix("::ffff:"), int(p) if p.isdigit() else 0


def sockets(pid):
    """What AdGuard Home itself opened: {(protocol, local port, peer, port): bytes sent so far}. What clients opened to it is left out."""
    out = {}
    for proto, opt in (("tcp", "-Htinp"), ("udp", "-Hunp")):
        rows = sh("ss", opt + "O")[1].splitlines()
        for x in rows:
            f = x.split()
            if f"pid={pid}," not in x or len(f) < 5 or (proto == "tcp" and f[0] == "LISTEN"):
                continue
            local, peer = split(f[3]), split(f[4])
            if not peer[1] or local[1] in (53, 853, 3000, 80):
                continue
            m = re.search(r"\bbytes_sent:(\d+)", x)
            out[proto, local[1], peer[0], peer[1]] = int(m[1]) if m else 0
    return out


def loop(a):
    return a == "::1" or a.startswith("127.")


class Wire(threading.Thread):
    """Listens to what this machine sends (no filter, no change): plain DNS questions, with the port they came from."""

    def __init__(self):
        super().__init__(daemon=True)
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
        self.s.settimeout(0.2)
        self.asked, self.raw, self.on = [], [], True
        self.start()

    def run(self):
        while self.on:
            try:
                b, a = self.s.recvfrom(65535)
            except TimeoutError:
                continue
            if a[2] == 4 and a[0] != "lo":                 # outgoing, and really leaving
                self.packet(b, a[1])

    def packet(self, b, kind):
        if kind == 0x800 and len(b) > 20:
            proto, dst, b = b[9], socket.inet_ntop(socket.AF_INET, b[16:20]), b[(b[0] & 15) * 4:]
        elif kind == 0x86dd and len(b) > 40:
            proto, dst, b = b[6], socket.inet_ntop(socket.AF_INET6, b[24:40]), b[40:]
        else:
            return
        if proto not in (6, 17) or len(b) < 8:
            return
        sport, dport = struct.unpack(">HH", b[:4])
        data = b[8:] if proto == 17 else b[(b[12] >> 4) * 4:] if len(b) >= 20 else b""
        if data:
            self.raw.append((dst, dport, data))
        if dport == 53 and proto == 17 or dport == 53 and len(data) > 14:
            d, labels = data if proto == 17 else data[2:], []
            i = 12
            while i < len(d) and 0 < d[i] < 64:
                labels.append(d[i + 1:i + 1 + d[i]].decode("latin1").lower())
                i += 1 + d[i]
            if len(d) >= i + 3 and not d[2] & 0x80:
                self.asked.append((sport, dst, ".".join(labels), struct.unpack(">H", d[i + 1:i + 3])[0]))

    def stop(self):
        self.on = False
        self.join()
        self.s.close()


def private_ptr(name, qtype):
    """A reverse lookup of an address that exists only inside: the one thing AdGuard Home may ask the machine's own resolver."""
    try:
        if qtype != 12:
            return False
        if name.endswith(".in-addr.arpa"):
            return ipaddress.ip_address(".".join(reversed(name[:-13].split(".")))).is_private
        if name.endswith(".ip6.arpa"):
            h = "".join(reversed(name[:-9].split(".")))
            return ipaddress.ip_address(":".join(h[i:i + 4] for i in range(0, 32, 4))).is_private
    except ValueError:
        pass
    return False


def used(pid):
    """Asks new names and looks at what each connection of AdGuard Home SENT for them. An HTTPS connection for something else sends nothing in that time."""
    n, last = 20, ""
    for attempt in range(1, 7):
        w = Wire()
        names = [f"x{secrets.token_hex(8)}.{FRESH}" for _ in range(n)]
        first = sockets(pid)
        now, seen = dict(first), {}
        up = 0
        for x in names:
            try:
                up += udp("127.0.0.1", 53, query(x), 12)[3] & 15 in (0, 3)
            except OSError:
                pass
            now = sockets(pid)
            for k, v in now.items():
                seen[k] = max(v, seen.get(k, 0))
        time.sleep(0.3)
        w.stop()
        grew = {k: v - first.get(k, 0) for k, v in seen.items()}
        link = sum(v for k, v in grew.items() if loop(k[2]) and k[3] == 8535)
        dns = [k for k in seen if k[3] in DNSPORTS or k[0] == "udp"]
        bad = []
        for k in dns:                                      # a DNS port is a failure, whatever was sent; only a proved private reverse lookup is not
            q = [a for a in w.asked if a[0] == k[1] and a[1] == k[2]]
            if not (k[3] == 53 and q and all(private_ptr(a[2], a[3]) for a in q)):
                bad.append(f"{k[0]} {k[2]}:{k[3]} {[a[2] for a in q]}")
        web = {k: v for k, v in grew.items() if not (loop(k[2]) and k[3] == 8535) and k not in dns}
        busy = {f"{k[2]}:{k[3]}": v for k, v in web.items() if v}
        quiet = [f"{k[2]}:{k[3]}" for k, v in web.items() if not v]
        if bad or up != n or not busy:
            break
        last = f"{busy}"
        print(f"      attempt {attempt}: AdGuard Home sent bytes over another connection at the same time: {last}. Not proved; again in 20 s", flush=True)
        time.sleep(20)
    row(up == n and link >= n * 40, f"{n} new names: all answered, and AdGuard Home sent {link} bytes to port 8535 on loopback for them", f"answered {up}, bytes {link}")
    row(not bad, "it used no DNS, DoT or DoQ port anywhere else, and not Unbound's plain port", bad)
    row(not busy, "it sent nothing over any other connection in that time", busy)
    if quiet:
        print(f"note  open, and nothing was sent over it for the {n} names: {', '.join(sorted(set(quiet)))}. That nothing stands by for a failure is what `bypass` proves")


def bypass():
    """Takes Unbound away. AdGuard Home must then be unable to resolve anything new. Unbound is started again whatever happens."""
    pid, n = adguard_pid(), 12
    try:
        ok = udp("127.0.0.1", 53, query(f"x{secrets.token_hex(8)}.{FRESH}"), 12)[3] & 15 in (0, 3)
    except OSError:
        ok = False
    if not ok or pid <= 0 or fails:
        row(False, "before the test everything must work; nothing was stopped")
        return
    names, got = [f"x{secrets.token_hex(8)}.{FRESH}" for _ in range(n)], []
    began = time.monotonic()
    try:
        if sh("systemctl", "stop", "unbound")[0] or listeners(8535) or listeners(5335):
            row(False, "Unbound did not stop")
            return
        print("      Unbound is stopped", flush=True)
        w = Wire()
        for i, x in enumerate(names):
            try:
                got.append(udp("127.0.0.1", 53, query(x, dnssec=bool(i % 2)), 12)[3] & 15)
            except OSError:
                got.append("no answer")
        still = not listeners(8535) and not listeners(5335)
        w.stop()
    finally:
        sh("systemctl", "start", "unbound")
        print(f"      Unbound is started again; it was away for {time.monotonic() - began:.0f} s", flush=True)
    row(still, "Unbound stayed away during the whole test (nobody started it in between)")
    row(all(x in (2, "no answer") for x in got), f"without Unbound none of {n} new names was answered, so nothing else resolves for AdGuard Home", got)
    marks = [x.split(".")[0] for x in names]
    row(not [a for a in w.asked if a[2].split(".")[0] in marks] and not [1 for _, _, d in w.raw if any(m.encode() in d for m in marks)], "none of these names left this machine readable, on any port")
    row(adguard_pid() == pid, "AdGuard Home was not restarted")
    for _ in range(30):
        try:
            if udp("127.0.0.1", 53, query(f"x{secrets.token_hex(8)}.{FRESH}"), 12)[3] & 15 in (0, 3):
                row(True, "with Unbound back, new names are answered again")
                break
        except OSError:
            pass
        time.sleep(1)
    else:
        row(False, "with Unbound back, new names are answered again")


def dnssec(where, ask):
    try:
        r = ask(query(OK, True))
        row(r[3] & 15 == 0 and r[3] & 0x20 and r[6:8] != b"\0\0", f"DNSSEC through {where}: {OK} is answered and marked as validated", r[:12].hex())
        r = ask(query(BAD, True))
        row(r[3] & 15 == 2, f"DNSSEC through {where}: {BAD}, with a broken signature, is refused (SERVFAIL)", f"rcode {r[3] & 15}")
        r = ask(query(BAD, True, cd=True))
        row(r[3] & 15 == 0, f"DNSSEC through {where}: the same name without the check does exist, so the signature was the reason", f"rcode {r[3] & 15}")
    except (OSError, ssl.SSLError) as e:
        row(False, f"DNSSEC through {where}", e)


# ---- what AdGuard Home asks
settings(f"tls://{NAME}:8535" if MODE in ("dot", "bypass") else "127.0.0.1:5335")
if MODE == "bypass":
    used(adguard_pid())
    bypass()
    print("ALL PASS" if not fails else f"{fails} FAILED")
    sys.exit(bool(fails))
row({x.rsplit(":", 1)[0] for x in listeners(5335)} <= {"127.0.0.1", "[::1]"} and listeners(5335), "Unbound's port 5335 is on loopback only", listeners(5335))
row("active" == sh("systemctl", "is-active", "unbound")[1] == sh("systemctl", "is-active", "AdGuardHome")[1], "Unbound and AdGuard Home run")
dnssec("AdGuard Home, port 53", lambda q: udp("127.0.0.1", 53, q))

# ---- client DoT, as before
try:
    leaf = ssl.PEM_cert_to_DER_cert(re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", open(STORE + "/fullchain.pem").read(), re.S)[0] + "\n")
    san = re.search(r"^  server_name: (\S+)", open("/opt/AdGuardHome/AdGuardHome.yaml").read(), re.M)[1]
    _, der, r = tls("127.0.0.1", 853, san, None, query(OK))
    row(der == leaf and r[3] & 15 == 0, f"client DoT on 853 serves the wildcard from the store as {san}; sha256 {hashlib.sha256(der).hexdigest()}")
except (OSError, ssl.SSLError, TypeError) as e:
    row(False, "client DoT on 853", e)

ca = (glob.glob(TRUST + "/ca-*/ca.pem") or [""])[0]
if MODE == "dot":
    # ---- the listener
    ls = listeners(8535)
    row(ls == {"127.0.0.1:8535", "[::1]:8535"} if os.path.exists("/proc/net/if_inet6") else ls == {"127.0.0.1:8535"}, "Unbound's DoT port 8535 is on loopback only", ls)
    row(set(x[4][0] for x in socket.getaddrinfo(NAME, 8535, type=socket.SOCK_STREAM)) <= {"127.0.0.1", "::1"}, f"{NAME} leads to this machine only")
    der = b""
    for a in sorted({x.rsplit(":", 1)[0].strip("[]") for x in ls}):
        try:
            c, der, r = tls(a, 8535, NAME, ca, query(OK))
            row(r[3] & 15 == 0 and c["subjectAltName"] == (("DNS", NAME),), f"{a}: verified with the private CA, only for {NAME}, and answers; until {c['notAfter']}", c)
        except (OSError, ssl.SSLError) as e:
            row(False, f"{a}: strict DoT", e)
            continue
        for what, n, f in (("this machine's own CAs do not vouch for it", NAME, None), ("another name in the namespace is refused", "other." + NS, ca), ("the address instead of the name is refused", a, ca)):
            try:
                tls(a, 8535, n, f)
                row(False, f"{a}: {what}", "accepted")
            except ssl.SSLCertVerificationError as e:
                row(True, f"{a}: {what} ({e.verify_message})")
            except OSError as e:
                row(False, f"{a}: {what}", e)
    dnssec("the DoT link itself", lambda q: tls("127.0.0.1", 8535, NAME, ca, q)[2])
    # ---- what the CA may vouch for
    t = sh("openssl", "x509", "-in", ca, "-noout", "-text")[1]
    nc = re.search(r"X509v3 Name Constraints: critical\n(.*?)(?=\n {12}X509v3 |\n {4}Signature)", t, re.S)
    body = nc[1] if nc else ""
    p, _, x = body.partition("Excluded:")
    row(re.findall(r"DNS:(\S+)", p) == [NS] and len(re.findall(r"\w+:\S", p.replace("Permitted:", ""))) == 1, f"the CA may vouch for {NS} only, marked critical", body)
    row("IP:0.0.0.0/0.0.0.0" in x and re.search(r"IP:(0:0:0:0:0:0:0:0|::)/(0:0:0:0:0:0:0:0|::)", x), "the CA may not vouch for any IP address", x)
    row(re.search(r"Basic Constraints: critical\s+CA:TRUE, pathlen:0", t), "the CA may not make other CAs")
    # ---- who trusts it
    raw = ssl.PEM_cert_to_DER_cert(open(ca).read())
    roots = open("/etc/ssl/certs/ca-certificates.crt").read()
    row(raw not in [ssl.PEM_cert_to_DER_cert(m) for m in re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", roots, re.S)] and not [f for f in glob.glob("/etc/ssl/certs/*") + glob.glob("/usr/local/share/ca-certificates/**", recursive=True) if TRUST in os.path.realpath(f)], "the private CA is not in this machine's trust store")
    pid = adguard_pid()
    have = [p for p in (int(x) for x in os.listdir("/proc") if x.isdigit()) if any(TRUST in v for v in env(p))]
    row(have == [pid], "only the AdGuard Home process has the setting for it", f"{have}, AdGuard Home {pid}")
    row(f"SSL_CERT_DIR=/etc/ssl/certs:/etc/pki/tls/certs:{os.path.dirname(ca)}" in env(pid), "the public CAs are still first in that setting", [x for x in env(pid) if x.startswith("SSL")])
    # ---- keys
    conf = "\n".join(open(f).read() for f in glob.glob("/etc/unbound/unbound.conf.d/*.conf"))
    keys = re.findall(r'^\s*tls-service-key:\s*"([^"]+)"', conf, re.M)
    row(len(keys) == 1 and keys[0].startswith(UB + "/gen-"), "Unbound is told of one key, its own", keys)
    mine, public = pub(keys[0]) if keys else None, pub(STORE + "/privkey.pem")
    f = "/dev/stdin"
    served = sh("openssl", "x509", "-in", f, "-noout", "-pubkey", inp=ssl.DER_cert_to_PEM_cert(der))[1] if der else ""
    row(mine and hashlib.sha256(served.encode()).hexdigest() == mine, "that key belongs to the certificate on 8535")
    row(mine and public and mine != public, "it is another key than the wildcard's")
    found = [p for p in glob.glob("/etc/unbound/**", recursive=True) if os.path.isfile(p) and p.endswith((".pem", ".key")) and public in (pub(p), pub(p, "cert"))]
    row(public and not found, "neither the wildcard's key nor its certificate is anywhere under /etc/unbound", found)
    can = lambda p: sh("runuser", "-u", "unbound", "--", "test", "-r", p)[0] == 0  # noqa: E731
    row(keys and can(keys[0]) and not can(STORE + "/privkey.pem") and not can(os.path.realpath(STORE + "/privkey.pem")), "the unbound account reads its own key and not the wildcard's")
    m = os.stat(keys[0]) if keys else None
    row(m and m.st_uid == 0 and m.st_mode & 0o777 == 0o640, "Unbound's key: owner root, mode 0640", m and oct(m.st_mode))
    row(sh("runuser", "-u", "nobody", "--", "ls", STATE)[0] != 0 and sh("runuser", "-u", "nobody", "--", "test", "-r", keys[0] if keys else "/")[0] != 0, "an ordinary account reads neither")
    # ---- the link is really used, and nothing else
    used(pid)
else:
    seen = [x for x in sh("ss", "-H", "-tnp", "state", "established")[1].splitlines() if f"pid={adguard_pid()}," in x and ":8535" in x]
    row(True, "AdGuard Home has " + ("an old idle connection to 8535 left" if seen else "no connection to 8535"))
if MODE == "off":
    row(not listeners(8535), "nothing listens on 8535", listeners(8535))
    row(not os.path.exists(UB) and not glob.glob("/etc/unbound/unbound.conf.d/91-*"), "Unbound's DoT key, certificate and setting are gone")
    row(not os.path.exists(DROPIN) and not [1 for v in env(adguard_pid()) if TRUST in v], "AdGuard Home runs without the private CA again")
    row(True, f"your line for {NAME} in /etc/hosts is " + ("still there; take it out by hand" if re.search(rf"\s{re.escape(NAME)}\b", open("/etc/hosts").read()) else "gone"))
print("ALL PASS" if not fails else f"{fails} FAILED")
sys.exit(bool(fails))
