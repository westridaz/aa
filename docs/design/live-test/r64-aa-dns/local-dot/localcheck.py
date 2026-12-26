#!/usr/bin/env python3
"""R6.4.4, on AA-DNS itself, with sudo. Reads only; no key is shown, only compared.

    sudo python3 localcheck.py plain          AdGuard Home asks Unbound over plain loopback DNS (before, and after the way back)
    sudo python3 localcheck.py dot NAME       it asks NAME over DoT: listener, CA limits, trust, keys, the connection itself
    sudo python3 localcheck.py off NAME       like plain, and nothing of the DoT link is left

Every form also checks client DoT on 853, DNSSEC and that AdGuard Home has no second way to resolve.
"""
import glob
import hashlib
import os
import re
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import time

if len(sys.argv) < 2 or sys.argv[1] not in ("plain", "dot", "off") or (sys.argv[1] != "plain" and len(sys.argv) != 3):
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
want = [f"tls://{NAME}:8535"] if MODE == "dot" else ["127.0.0.1:5335"]
row(ylist("upstream_dns") == want, f"AdGuard Home's only upstream is {want[0]}", ylist("upstream_dns"))
row(ylist("fallback_dns") == [], "it has no fallback that could hide a broken link", ylist("fallback_dns"))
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
    # ---- the connection itself, for a name nobody asked before
    seen, other = False, set()
    for _ in range(6):
        try:
            udp("127.0.0.1", 53, query(f"x{secrets.token_hex(6)}.{FRESH}"))
        except OSError:
            pass
        for x in sh("ss", "-H", "-tunp")[1].splitlines():
            if f"pid={pid}," in x:
                peer = x.split()[5]
                if peer.endswith(":8535"):
                    seen = seen or peer.rsplit(":", 1)[0] in ("127.0.0.1", "[::1]")
                elif re.search(r":(5335|853|443|53)$", peer) and not re.search(r":(53|853|3000)$", x.split()[4]):
                    other.add(peer)
        time.sleep(0.3)
    row(seen, "AdGuard Home has a connection to port 8535 on loopback for new names")
    row(not other, "and none to 5335 or to a DNS server elsewhere", other)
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
