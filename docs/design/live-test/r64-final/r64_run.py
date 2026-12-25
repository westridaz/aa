#!/usr/bin/env python3
"""R6.4 final acceptance: import, renewal, authorised distribution, offline recovery, rollback, client DoT and local Unbound DoT, in one run.

Runs as root on ONE throw-away host, in the lab made by lab.sh (real systemd machines on a bridge without a way out). Everything is synthetic.
Nothing here can reach NPMplus, a FourNine host, a production agent or the internet, and no firewall rule is read or changed.

  AA_THROWAWAY=yes AA_LAB=DIR AA_REPO=DIR AA_MODE=source|image  python3 r64_run.py [phase...]        without a phase: all, in order

  source   the manager from this source tree (rehearsal)          needs AA_AGENT_DIR (binaries + manifest), AA_IMPORTER, AA_AGH
  image    the manager from AA_IMAGE=...@sha256:... (acceptance)  needs AA_AGH; agent and importer come out of the image
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import ssl
import subprocess
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from r64_lib import Api, Ledger, REQUIREMENTS, Refused, Secrets, dot, fingerprint, pinned, plain  # noqa: E402

LAB = Path(os.environ.get("AA_LAB", "/var/lib/aa-lab"))
REPO = Path(os.environ.get("AA_REPO", HERE.parents[3]))
MODE = os.environ.get("AA_MODE", "source")
SLOW = float(os.environ.get("AA_SLOW", "1"))           # every waiting time is multiplied by this (an emulated machine is slow)
W = LAB / "mgr"
V4, V6 = "10.77.0", "fd77:77:"
PORT, MGR_NAME = 8443, "manager.lab.invalid"
SERVICE = "dns.lab.invalid"
NAMES = ["*.lab.invalid", "lab.invalid"]
MARK, MARK_A = "signed.lab", ["192.0.2.80"]              # a name that exists only in the lab's own signed root (labnet.py)
UPSTREAM = "198.41.0.4"                                 # what AdGuard Home asks at first: the lab's stand-in for a public resolver
IMP = "adguard-admin-cert-importer"
LIVE = "/var/lib/synthetic-npmplus/live/npm-1"
ARCH = "/var/lib/synthetic-npmplus/archive/npm-1"
HOSTS = {"aa-dns1": 11, "aa-dns2": 12}
IPV6 = Path("/proc/sys/net/ipv6").exists()
FAMILIES = ("ipv4", "ipv6") if IPV6 else ("ipv4",)

W.mkdir(parents=True, exist_ok=True)
W.chmod(0o700)
L = Ledger(LAB / "ledger.json")
S = Secrets(W / "secrets.json")
api: Api | None = None


def say(t: str) -> None:
    print(f"      {time.strftime('%H:%M:%S')} {t}", flush=True)


def st(**kw) -> dict:
    p = W / "state.json"
    d = json.loads(p.read_text()) if p.exists() else {}
    if kw:
        d.update(kw)
        p.write_text(json.dumps(d, indent=1))
    return d


def lab(*a, check=True, stdin=None, timeout=900):
    r = subprocess.run(["bash", str(HERE / "lab.sh"), *a], input=stdin, capture_output=True, text=True, timeout=timeout * SLOW)
    if check and r.returncode:
        raise RuntimeError(S.redact(f"{' '.join(a[:3])}: rc={r.returncode} {r.stdout[-800:]} {r.stderr[-800:]}"))
    return r


def hx(host: str, script: str, check=True, stdin=None, timeout=900) -> str:
    return lab("exec", host, "bash", "-c", script, check=check, stdin=stdin, timeout=timeout).stdout.strip()


def until(what: str, seconds: float, f, every=3.0):
    """Wait for f() to be true and return its value; an exception while waiting only means 'not yet'."""
    end, last = time.monotonic() + seconds * SLOW, ""
    while True:
        try:
            v = f()
            if v:
                return v
            last = "no"
        except Exception as e:  # noqa: BLE001
            last = S.redact(f"{type(e).__name__}: {e}")[:300]
        if time.monotonic() > end:
            raise TimeoutError(f"not within {seconds * SLOW:.0f} s: {what} ({last})")
        time.sleep(every)


def soon(f, seconds: float = 60):
    """Do what the product asks for when a routine configuration run is just going on: it changed nothing and says "try again in a moment"."""
    end = time.monotonic() + seconds * SLOW
    while True:
        try:
            return f()
        except Refused as e:
            if "try again in a moment" not in e.detail or time.monotonic() > end:
                raise
            say("the host is busy with a routine run and changed nothing; once more")
            time.sleep(2)


def addr(host: str, fam: str) -> str:
    return f"{V4}.{HOSTS[host]}" if fam == "ipv4" else f"{V6}:{HOSTS[host]}"


# =========================================================================== synthetic certificates
def certs():
    sys.path.insert(0, str(REPO / "backend"))
    from tests import synthetic_certs
    return synthetic_certs


def pki(name: str):
    """One CA of the lab, made once and kept for the run."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    sc, d = certs(), W / "pki"
    d.mkdir(exist_ok=True, mode=0o700)
    parent = pki("root") if name == "inter" else None
    if not (d / f"{name}.pem").exists():
        ca = sc.make_ca(f"Lab {name} (synthetic)", parent)
        (d / f"{name}.pem").write_text(ca.pem)
        (d / f"{name}.key").write_text(S.add(f"CA key {name}", sc.pem_key(ca.key)))
    return sc.CA(serialization.load_pem_private_key((d / f"{name}.key").read_bytes(), None), x509.load_pem_x509_certificate((d / f"{name}.pem").read_bytes()), parent)


def npmplus(days: float, since: float = 0.0, *, mix=False) -> str:
    """What certbot does: new numbered files, then the links are moved. mix: the key file is still the old one (a renewal half done)."""
    sc, inter = certs(), pki("inter")
    leaf, key = sc.make_leaf(inter, names=NAMES, days=days, start_offset_days=since)
    chain, pem = sc.fullchain(leaf, inter), S.add("certificate key", sc.pem_key(key))
    n = st().get("files", 0) + 1
    st(files=n)
    hx("aa-sync", f"umask 077; mkdir -p {ARCH} {LIVE}; chmod 700 /var/lib/synthetic-npmplus; cat > {ARCH}/fullchain{n}.pem", stdin=chain)
    hx("aa-sync", f"umask 077; cat > {ARCH}/privkey{n}.pem", stdin=pem)
    hx("aa-sync", f"ln -sfn ../../archive/npm-1/fullchain{n}.pem {LIVE}/fullchain.pem" + ("" if mix else f"; ln -sfn ../../archive/npm-1/privkey{n}.pem {LIVE}/privkey.pem"))
    return fingerprint(chain)


# =========================================================================== the manager
def mgr_env() -> dict:
    k = W / "keys.json"
    if not k.exists():
        import base64
        k.write_text(json.dumps({"SECRET_KEY": S.add("SECRET_KEY", secrets.token_urlsafe(48)),
                                 "FERNET_KEY": S.add("FERNET_KEY", base64.urlsafe_b64encode(os.urandom(32)).decode()),
                                 "ADMIN_PASSWORD": S.add("admin password", "Lab-" + secrets.token_urlsafe(18))}))
        k.chmod(0o600)
    data = "/data" if MODE == "image" else str(W / "data")
    return {**json.loads(k.read_text()), "ADMIN_USERNAME": "admin", "DATABASE_URL": f"sqlite:///{data}/m.db", "PUBLIC_BASE_URL": f"https://{MGR_NAME}:{PORT}",
            "SYNC_INTERVAL_SECONDS": "15", "AGENT_AUTO_UPDATE": "false", "AUTO_UPDATE_ENABLED": "false", "LISTS_REFRESH_ENABLED": "false",
            # the two switches the operator decides on; they are on in this throw-away manager only
            "ENCRYPTED_DNS_RELEASE_LOCK": "false", "CERTIFICATE_DELIVERY_ENABLED": "true"}


UVICORN = ["python3", "-m", "uvicorn", "app.main:app", "--host", f"{V4}.1", "--port", str(PORT)]


def mgr_start() -> None:
    (W / "data").mkdir(exist_ok=True)
    env = mgr_env()
    if MODE == "image":
        img = os.environ["AA_IMAGE"]
        (W / "env").write_text("".join(f"{k}={v}\n" for k, v in env.items()))
        (W / "env").chmod(0o600)
        subprocess.run(["docker", "rm", "-f", "aa-mgr"], capture_output=True)
        os.chown(W / "data", 10001, 10001)
        cmd = ["python", *UVICORN[1:], "--ssl-keyfile", "/tls/tls.key", "--ssl-certfile", "/tls/tls.crt"]
        subprocess.run(["docker", "run", "-d", "--name", "aa-mgr", "--network", "host", "--env-file", str(W / "env"), "-v", f"{W}/data:/data", "-v", f"{W}/tls:/tls:ro", img, *cmd],
                       check=True, capture_output=True)
    else:
        log = open(W / "manager.log", "ab")
        p = subprocess.Popen([sys.executable, *UVICORN[1:], "--ssl-keyfile", f"{W}/tls/tls.key", "--ssl-certfile", f"{W}/tls/tls.crt"], cwd=REPO / "backend",
                             env={**{k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}, **env, "AGENT_BIN_DIR": os.environ["AA_AGENT_DIR"], "PYTHONDONTWRITEBYTECODE": "1"}, stdout=log, stderr=log, start_new_session=True)
        st(mgr_pid=p.pid)
    connect()


def connect() -> None:
    global api
    api = Api(f"{V4}.1", PORT, MGR_NAME, str(LAB / "web-ca.pem"))
    until("the manager answers", 90, lambda: api.get("/api/health"), 1)
    r = api.call("POST", "/api/auth/token", form={"username": "admin", "password": mgr_env()["ADMIN_PASSWORD"]})
    api.token = S.add("session token", r["access_token"])


def mgr_stop() -> None:
    if MODE == "image":
        keep = subprocess.run(["docker", "logs", "aa-mgr"], capture_output=True)
        with open(W / "manager.log", "ab") as f:
            f.write(keep.stdout + keep.stderr)
        subprocess.run(["docker", "stop", "-t", "20", "aa-mgr"], capture_output=True)
        return
    pid = st().get("mgr_pid")
    if pid:
        try:
            os.killpg(pid, signal.SIGTERM)
            for _ in range(100):
                if os.waitpid(pid, os.WNOHANG)[0]:
                    break
                time.sleep(0.2)
            else:
                os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, ChildProcessError):
            time.sleep(1)


def mgr_log() -> bytes:
    b = (W / "manager.log").read_bytes() if (W / "manager.log").exists() else b""
    if MODE == "image":
        r = subprocess.run(["docker", "logs", "aa-mgr"], capture_output=True)
        b += r.stdout + r.stderr
    return b


# =========================================================================== looking
def cid() -> int:
    return api.get("/api/certificates")["certificates"][0]["id"]


def cert() -> dict:
    return api.get(f"/api/certificates/{cid()}")


def delivery() -> dict:
    return api.get(f"/api/certificates/{cid()}/delivery")


def dhost(name: str) -> dict:
    return next(h for h in delivery()["hosts"] if h["server"] == name)


def istatus() -> dict:
    t = hx("aa-sync", f"cat /var/lib/{IMP}/status.json", check=False)
    return json.loads(t) if t else {}


def irun() -> dict:
    """One run now, by the importer's own unit (what the timer starts), and its result."""
    hx("aa-sync", f"systemctl start {IMP}.service", check=False)
    return istatus()


def isource() -> dict:
    return api.get("/api/certificates/sources")[0]["importer"]


def served(host: str, fam: str) -> dict:
    return dot(addr(host, fam), SERVICE, str(LAB / "public-root.pem"), MARK, timeout=10 * SLOW)


def dns_ok(when: str, hosts=tuple(HOSTS)) -> None:
    for h in hosts:
        for f in FAMILIES:
            try:
                r = plain(addr(h, f), MARK, timeout=5 * SLOW)
                good, d = r["rcode"] == 0 and r["answers"] == MARK_A, str(r)
            except OSError as e:
                good, d = False, str(e)
            L.check("plain-dns", good, f"{h} over {f}, {when}", d)


def clients(fp: str, when: str, hosts=tuple(HOSTS), also: str | None = None) -> None:
    """Strict DoT from outside the hosts, on every family: chain, name, the expected certificate, and a DNS answer."""
    for h in hosts:
        for f in FAMILIES:
            try:
                r = served(h, f)
                good = r["leaf"] == fp and r["rcode"] == 0 and r["answers"] == MARK_A and r["family"] == f
                d = str(r)
            except (OSError, ssl.SSLError) as e:
                good, d = False, str(e)
            L.check(f"client-dot-{f}", good, f"{h}: {when}", d)
            if also:
                L.check(also, good, f"{h} over {f}: {when}", d)


def rollout_done(gen: int, seconds=600):
    def f():
        d = delivery()
        r = d["rollout"]
        if r and r["state"] == "paused":
            raise RuntimeError(f"paused: {r['reason']} {[(h['server'], h['state'], h['reason']) for h in d['hosts']]}")
        # a host that did not answer in time is asked again by the manager itself; the distribution is over when every host has it
        done = all(h["generation"] == gen and h["state"] in ("verified", "stored") for h in d["hosts"])
        return d if d["approved_generation"] == gen and r["state"] == "completed" and done else None
    return until(f"generation {gen} is distributed", seconds, f)


def argv_scan(when: str) -> None:
    hits = []
    for p in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            hits += S.find("an argument list", p.read_bytes())
        except OSError:
            pass
    L.check("no-secrets", not hits, f"argument lists of every process, {when}", "; ".join(hits))


# =========================================================================== phases
def prepare():
    sc = certs()
    web, root = pki("web"), pki("root")
    (LAB / "web-ca.pem").write_text(web.pem)
    (LAB / "public-root.pem").write_text(root.pem)
    (W / "tls").mkdir(exist_ok=True)
    leaf, key = sc.make_leaf(web, names=[MGR_NAME], days=30)
    (W / "tls/tls.crt").write_text(sc.pem_cert(leaf))
    (W / "tls/tls.key").write_text(S.add("manager TLS key", sc.pem_key(key)))
    if MODE == "image":
        img = os.environ["AA_IMAGE"]
        L.check("manager-identity", pinned(img), "the image is named by its digest", img)
        subprocess.run(["docker", "pull", "-q", img], check=True, capture_output=True)
        info = json.loads(subprocess.run(["docker", "image", "inspect", img], check=True, capture_output=True, text=True).stdout)[0]
        L.check("manager-identity", any(d.endswith(img.split("@")[1]) for d in info["RepoDigests"]), "the pulled image has that digest")
        rev = (info["Config"].get("Labels") or {}).get("org.opencontainers.image.revision", "")
        L.check("manager-identity", rev == os.environ.get("AA_COMMIT"), "the image was built from the approved commit", rev)
        c = subprocess.run(["docker", "create", img], check=True, capture_output=True, text=True).stdout.strip()
        for what in ("importer-bin", "agent-bin"):
            shutil.rmtree(W / what, ignore_errors=True)
            subprocess.run(["docker", "cp", f"{c}:/app/{what}", str(W / what)], check=True, capture_output=True)
        subprocess.run(["docker", "rm", c], capture_output=True)
        r = subprocess.run(["sha256sum", "--strict", "-c", "SHA256SUMS"], cwd=W / "importer-bin", capture_output=True, text=True)
        L.check("manager-identity", r.returncode == 0, "the importer in the image matches its checksums", r.stdout)
        subprocess.run(["chown", "-R", "10001:10001", str(W / "tls")], check=True)
        st(importer=str(W / "importer-bin/adguard-admin-cert-importer-linux-amd64"), agent=json.loads((W / "agent-bin/manifest.json").read_text())["version"])
        say(f"image {img} commit {rev} agent {st()['agent']} importer {(W / 'importer-bin/VERSION').read_text().strip()}")
    else:
        st(importer=os.environ["AA_IMPORTER"], agent=json.loads((Path(os.environ["AA_AGENT_DIR"]) / "manifest.json").read_text())["version"])
    lab("up")
    mgr_start()
    L.check("manager-identity", True, f"the manager answers over verified HTTPS ({MODE})")
    z = api.post("/api/zones", {"name": "Lab"})["id"]
    st(zone=z)
    r = api.get("/api/encrypted-dns")
    L.check("no-doh-doq", not re.search(r'"authorized": ?true', json.dumps(r)), "nothing is authorised at the start")
    sys_ok = "yes" if IPV6 else "NO: the IPv6 requirements stay UNVERIFIED"
    say(f"kernel {os.uname().release}, IPv6 {sys_ok}")


def hosts():
    for h, n in HOSTS.items():
        lab("start", h)
        hx(h, f"grep -q {MGR_NAME} /etc/hosts || echo '{V4}.1 {MGR_NAME}' >> /etc/hosts")
        # AdGuard Home as its own installer leaves it: the program and its unit; the agent does the rest
        root = LAB / "m" / h
        (root / "opt/AdGuardHome").mkdir(parents=True, exist_ok=True)
        shutil.copy(os.environ["AA_AGH"], root / "opt/AdGuardHome/AdGuardHome")
        (root / "opt/AdGuardHome/AdGuardHome").chmod(0o755)
        hx(h, "cd /opt/AdGuardHome && ./AdGuardHome -s install >/tmp/agh.log 2>&1; systemctl stop AdGuardHome; systemctl cat AdGuardHome >/dev/null")
        pw = S.add("AdGuard Home password", "Agh-" + secrets.token_urlsafe(15))
        st(**{"pw-" + h: pw})
        tok = api.post("/api/provision/tokens", {"name": h, "zone_id": st()["zone"], "roles": ["adguard"], "method": "bare_metal", "connect_address": f"{V4}.{n}", "auto_update": False,
                                                 "admin_password": pw})
        out = hx(h, "bash -s", stdin=tok["command"].replace("| sudo bash", "| bash"))
        L.check("hosts-enrolled", "Agent is running" in out, f"{h}: the manager's own install command ran to its end", out[-300:])
        reply = api.refused("POST", f"/api/provision/{tok['token']}/enroll", {"csr_pem": "x"}, token="none")
        L.check("hosts-enrolled", (reply or "").startswith(("409", "422")), f"{h}: the enrolment token is spent", reply or "")

    def ready():
        s = {x["name"]: x for x in api.get("/api/servers")}
        return s if all((s[h].get("agent_state") or {}).get("state") == "ready" and s[h]["status"] == "online" for h in HOSTS) else None
    try:
        s = until("AdGuard Home is set up on both hosts", 300, ready)
    except TimeoutError:
        for x in api.get("/api/servers"):
            say(json.dumps({k: x.get(k) for k in ("name", "status", "last_error", "agent_state")})[:900])
        raise
    st(servers={h: s[h]["id"] for h in HOSTS})
    ag = {a["name"]: a for a in api.get("/api/agents")}
    for h in HOSTS:
        agh(h, "dns_config", {"upstream_dns": [UPSTREAM], "bootstrap_dns": [UPSTREAM], "fallback_dns": []})       # the operator's own choice of upstream
        no_https(h)
        L.check("hosts-enrolled", ag[h]["version"] == st()["agent"] and ag[h]["status"] == "online", f"{h}: the agent is the shipped build", str(ag[h].get("version")))


def agh(h: str, path: str, body: dict) -> None:
    """The operator in AdGuard Home's own interface (on the host's loopback). The password goes in on standard input."""
    p = st()["pw-" + h]
    hx(h, f"curl -fsS --noproxy '*' -K - -H 'Content-Type: application/json' -d '{json.dumps(body)}' http://127.0.0.1:3000/control/{path}", stdin=f'user = "admin:{p}"\n')


def no_https(h: str) -> None:
    """The operator's step the product asks for and never does itself: AdGuard Home's own HTTPS listener off, as the page describes it."""
    hx(h, """cd /opt/AdGuardHome && cp -p AdGuardHome.yaml AdGuardHome.yaml.before && systemctl stop AdGuardHome
sed -i '/^tls:/,/^[a-z]/ s/^  port_https: .*/  port_https: 0/' AdGuardHome.yaml && grep -q '^  port_https: 0' AdGuardHome.yaml && systemctl start AdGuardHome""")


def unbound():
    for h, sid in st()["servers"].items():
        b = f"/api/servers/{sid}/unbound"
        api.put(b + "/install", {})
        v = until(f"{h}: a plan for this host", 120, lambda b=b: (lambda v: v if v["phase"] == "awaiting_approval" and v["plan"] else None)(api.get(b + "/install")))
        L.check("unbound-installed", hx(h, "dpkg -s unbound >/dev/null 2>&1; echo $?") != "0", f"{h}: nothing is installed before the approval")
        api.post(b + "/install/approve", {"plan_hash": v["plan"]["plan_hash"]})
    for h, sid in st()["servers"].items():
        def f(sid=sid):
            v = api.get(f"/api/servers/{sid}/unbound/install")
            if v["phase"] in ("failed", "refused"):
                raise RuntimeError(f"{v['phase']}: {v.get('reason')} {v.get('refusal')}")
            return v if v["phase"] == "ready" else None
        v = until(f"{h}: Unbound is ready", 400, f)
        L.check("unbound-installed", v["managed"] and v["verification"]["ready"], f"{h}: installed, and proved by the agent: sockets, trust anchor, resolution, DNSSEC")
        L.check("unbound-installed", "lab-archive" in hx(h, "cat /etc/apt/sources.list") and hx(h, "ss -H -lntu 'sport = :53' | grep -c 127.0.0.1:53; true") == "0", f"{h}: from the signed repository, nothing of it on port 53")


def ungranted():
    b = f"/api/servers/{st()['servers']['aa-dns1']}/unbound/dot"
    r = api.refused("PUT", b, {"enabled": True})
    L.check("delivery-needs-authorization", "authoriz" in (r or ""), "the local DoT listener is refused without the DoT grant", r or "accepted")


def grant():
    api.post("/api/encrypted-dns/authorization/dot", {"scope": "test", "days": 2})
    until("both hosts hold the grant", 120, lambda: all(any(g.get("kind") == "dot" for g in ((a.get("info") or {}).get("activation") or [])) for a in api.get("/api/agents") if a["name"] in HOSTS))


def local_dot():
    names = {}
    for h, sid in st()["servers"].items():
        b = f"/api/servers/{sid}/unbound"
        name = names[h] = api.get(b + "/dot")["suggested_name"]
        # the operator's own loopback mapping (Q5): nothing in AdGuard Home or the manager makes it
        hx(h, f"echo '127.0.0.1 {name}' >> /etc/hosts" + (f"; echo '::1 {name}' >> /etc/hosts" if IPV6 else ""))
        api.put(b + "/dot", {"enabled": True, "tls_name": name})
        until(f"{h}: the listener has its certificate and is up", 200, lambda b=b: (api.get(b + "/dot?live=true")["live"] or {}).get("listening"))
        r = api.refused("POST", b + "/upstream/preview", {"action": "replace", "transport": "dot", "confirm_replace": True})
        L.check("unbound-dot-private", "trust" in (r or ""), f"{h}: AdGuard Home is not switched before it trusts the private CA", r or "accepted")
        p = api.post(b + "/dot/trust/preview", {"action": "install"})
        L.check("unbound-dot-private", not p["refusals"] and api.refused("POST", b + "/dot/trust/apply", {"action": "install", "hash": p["hash"]}), f"{h}: the restart needs its own approval", str(p["refusals"]))
        p = api.post(b + "/dot/trust/preview", {"action": "install"})
        t = soon(lambda b=b, p=p: api.post(b + "/dot/trust/apply", {"action": "install", "hash": p["hash"], "approve_restart": True}, timeout=400))
        L.check("unbound-dot-private", t["outcome"] == "done", f"{h}: AdGuard Home trusts the private DoT CA after one restart", str(t))
        p = until(f"{h}: the upstream can be previewed", 120, lambda b=b: api.post(b + "/upstream/preview", {"action": "replace", "transport": "dot", "confirm_replace": True}))
        r = soon(lambda b=b, p=p: api.post(b + "/upstream/apply", {"preview_hash": p.get("hash") or p.get("preview_hash")}))
        L.check("unbound-dot-ipv4", r["mode"] != "off" and r["after"] == [f"tls://{name}:8535"], f"{h}: the only upstream of AdGuard Home is the local DoT listener", str(r.get("after")))
    st(dotnames=names)
    private()
    dns_ok("resolving through the local DoT link, the only upstream")


PROBE = r'''
import json, socket, ssl, struct, sys
name, mark, ca, a = sys.argv[1:]
c = ssl.create_default_context(cafile=ca)
s = c.wrap_socket(socket.create_connection((a, 8535), 20), server_hostname=name)
q = struct.pack(">HHHHHH", 7, 0x120, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in mark.split(".")) + b"\0\0\1\0\1"
s.sendall(struct.pack(">H", len(q)) + q)
r = s.recv(4096)
r = r if len(r) > 2 else r + s.recv(4096)
print(json.dumps({"rcode": r[5] & 15, "answers": r[9], "issuer": str(s.getpeercert()["issuer"]), "san": s.getpeercert()["subjectAltName"]}))
'''


def private(hosts=tuple(HOSTS)):
    """The local listener, measured on the host itself: strict TLS on each loopback family, nothing outside, its own certificate and key."""
    names = st()["dotnames"]
    for h in hosts:
        ca = hx(h, "ls /etc/adguard-admin-dot-trust/ca-*/ca.pem | head -1")      # the private CA AdGuard Home was given; the machine's own roots do not have it
        for f, a in (("ipv4", "127.0.0.1"), ("ipv6", "::1")):
            if f not in FAMILIES:
                continue
            r = hx(h, f"python3 - {names[h]} {MARK} {ca} {a}", stdin=PROBE, check=False)
            L.check(f"unbound-dot-{f}", '"rcode": 0' in r and '"answers": 1' in r and names[h] in r, f"{h}: a strict client on {a} gets a verified answer", r)
        ls = hx(h, "ss -H -lnt 'sport = :8535' | awk '{print $4}'").split()
        want = {"127.0.0.1:8535"} | ({"[::1]:8535"} if IPV6 else set())
        L.check("unbound-dot-private", set(ls) == want, f"{h}: the listener is on loopback only", str(ls))
        for a in [addr(h, f) for f in FAMILIES]:
            try:
                dot(a, names[h], str(LAB / "public-root.pem"), MARK, port=8535, timeout=3)
                out = "answered"
            except OSError as e:
                out = type(e).__name__
            L.check("unbound-dot-private", out in ("ConnectionRefusedError", "TimeoutError"), f"{h}: port 8535 does not answer on {a}", out)


def importer():
    lab("start", "aa-sync")
    hx("aa-sync", f"grep -q {MGR_NAME} /etc/hosts || echo '{V4}.1 {MGR_NAME}' >> /etc/hosts")
    # a stand-in for the existing synchronisation: its own service and timer, reading the same files. The importer must not change any of it.
    hx("aa-sync", f"""mkdir -p /var/lib/fournine-standin
cat > /etc/systemd/system/fournine-cert-sync.service <<U
[Unit]
Description=stand-in for the existing certificate synchronisation (synthetic)
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'sha256sum {LIVE}/fullchain.pem > /var/lib/fournine-standin/last && date +%%s >> /var/lib/fournine-standin/runs'
U
printf '[Timer]\\nOnActiveSec=5s\\nOnUnitActiveSec=20s\\nAccuracySec=1s\\n[Install]\\nWantedBy=timers.target\\n' > /etc/systemd/system/fournine-cert-sync.timer
systemctl daemon-reload""")
    fp1 = npmplus(90, -30)
    hx("aa-sync", "systemctl enable --now fournine-cert-sync.timer")
    st(standin=standin(), fp1=fp1)
    src = api.post("/api/certificates/sources", {"name": "lab sync host", "ip_allow": [f"{V4}.20/32"], "name_allow": NAMES, "trust_anchors_pem": pki("root").pem})
    S.add("import token", src["token"])
    st(source=src["id"], token_kept=True)
    (W / "token").write_text(src["token"])
    (W / "token").chmod(0o600)
    shutil.copy(st()["importer"], LAB / f"m/aa-sync/usr/local/bin/{IMP}")
    (LAB / f"m/aa-sync/usr/local/bin/{IMP}").chmod(0o755)
    hx("aa-sync", f"{IMP} setup --manager-url https://{MGR_NAME}:{PORT} --source-id {src['id']} --certificate {LIVE}/fullchain.pem --private-key {LIVE}/privkey.pem --interval 1")
    L.check("importer-separate", hx("aa-sync", f"systemctl is-active {IMP}.timer; true") == "inactive", "setup starts nothing")
    hx("aa-sync", f"{IMP} set-token", stdin=src["token"])
    modes = hx("aa-sync", f"stat -c '%a %U' /etc/{IMP} /etc/{IMP}/token /etc/{IMP}/config.json").split("\n")
    L.check("importer-separate", modes == ["700 root", "600 root", "600 root"], "settings and token are readable by root only", str(modes))
    hx("aa-sync", f"{IMP} check")
    L.check("import-first", api.get("/api/certificates")["certificates"] == [], "`check` sends nothing")
    hx("aa-sync", f"{IMP} enable")
    s = until("the first import by the timer", 120, lambda: (lambda s: s if s.get("outcome") == "imported" else None)(istatus()))
    c = cert()
    L.check("import-first", s["generation"] == 1 and c["current"]["leaf_fingerprint"] == fp1 == s["leaf_fingerprint"], "the timer imported generation 1; both sides have the same fingerprint")
    until("an unchanged run", 150, lambda: istatus().get("outcome") == "unchanged")
    L.check("import-unchanged", cert()["generations_total"] == 1 and isource()["state"] == "ok", "the next runs of the timer sent nothing, and say so to the manager")
    show = hx("aa-sync", f"systemctl show {IMP}.service -p User,DynamicUser,CapabilityBoundingSet,AmbientCapabilities,NoNewPrivileges,ProtectSystem,PrivateNetwork,RootDirectory").splitlines()
    L.check("importer-separate", all(x in show for x in ("User=aa-cert-importer", "DynamicUser=no", "CapabilityBoundingSet=", "AmbientCapabilities=", "NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateNetwork=yes",
                                                        f"RootDirectory=/usr/local/lib/{IMP}/root")),
            "it runs as an account of its own without any right, in a root directory of its own, without a network", str(show))
    sep("after the installation of the importer")
    argv_scan("after the import")


def standin() -> dict:
    t = hx("aa-sync", "cd /etc/systemd/system && sha256sum fournine-cert-sync.service fournine-cert-sync.timer; systemctl show fournine-cert-sync.timer -p ActiveState,UnitFileState,DropInPaths,FragmentPath; "
                      "stat -c '%a %U:%G' /var/lib/synthetic-npmplus /var/lib/fournine-standin")
    return {"text": t}


def sep(when: str) -> None:
    n = lambda: int(hx("aa-sync", "wc -l < /var/lib/fournine-standin/runs"))  # noqa: E731
    a = n()
    try:
        ran = until("the other synchronisation runs", 60, lambda: n() > a)
    except TimeoutError:
        ran = False
    now = standin()
    res = hx("aa-sync", "systemctl show fournine-cert-sync.service -p Result --value")
    L.check("importer-separate", now == st()["standin"] and ran and res == "success", f"the other synchronisation has the same units and keeps running, {when}", str(now))


def refusals():
    cur = cert()["current"]["number"]
    hx("aa-sync", f"systemctl stop {IMP}.timer")                      # one deliberate run at a time
    npmplus(60, mix=True)
    L.check("import-refusals", irun().get("outcome") == "pair_mismatch" and isource()["reason"] == "pair_mismatch", "a key that is not the certificate's never leaves the host, and is reported", str(istatus()))
    npmplus(50, -45)
    r = irun()
    L.check("import-refusals", r.get("outcome") == "refused:stale_generation" and cert()["current"]["number"] == cur, "an older certificate that was never seen before is refused", str(r))
    hx("aa-sync", f"{IMP} set-token", stdin=S.add("wrong token", secrets.token_urlsafe(48)))
    r = irun()
    L.check("import-refusals", r.get("outcome") == "unauthorized", "a wrong token is refused", str(r))
    hx("aa-sync", f"{IMP} set-token", stdin=(W / "token").read_text())
    (LAB / "m/aa-sync/etc/other-ca.pem").write_text(pki("other").pem)
    hx("aa-sync", f"{IMP} setup --manager-ca /etc/other-ca.pem")
    r = irun()
    L.check("import-refusals", r.get("outcome") == "tls_not_verified", "a manager that cannot be verified gets nothing", str(r))
    hx("aa-sync", f"{IMP} setup --manager-ca ''")
    # back to the certificate that is current: the newest run is fine again
    hx("aa-sync", f"ln -sfn ../../archive/npm-1/fullchain1.pem {LIVE}/fullchain.pem; ln -sfn ../../archive/npm-1/privkey1.pem {LIVE}/privkey.pem; systemctl start {IMP}.timer")
    until("the importer is fine again", 150, lambda: istatus().get("outcome") == "unchanged" and isource()["state"] == "ok")
    L.check("import-refusals", cert()["generations_total"] == 1, "none of it changed the certificate in the manager")


def distribute():
    b, s = f"/api/certificates/{cid()}", st()["servers"]
    r = api.refused("POST", b + "/rollout", {"canary_server_id": s["aa-dns1"]})
    L.check("delivery-needs-authorization", "no_authorised_host" in (r or ""), "no host is authorised, so there is nothing to distribute to", r or "accepted")
    # a director: a synthetic host that enrols as an IPVS director and as a DNS server. It never exists as a machine.
    z = api.post("/api/zones", {"name": "Directors", "vip": "10.99.0.53/24"})["id"]
    t = api.post("/api/provision/tokens", {"name": "director", "zone_id": z, "roles": ["adguard", "dnsdist"], "lb_mode": "ipvs", "method": "bare_metal", "connect_address": "10.99.0.2"})
    csr = subprocess.run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "/dev/null", "-subj", "/CN=director"], check=True, capture_output=True, text=True).stdout
    api.call("POST", f"/api/provision/{t['token']}/enroll", {"csr_pem": csr, "address": "10.99.0.2", "port": 8443, "hostname": "director", "os": "linux", "arch": "amd64", "agent_version": "none"}, token="none")
    did = next(x["id"] for x in api.get("/api/servers") if x["name"] == "director")
    r = api.refused("POST", b + "/assignments", {"server_id": did, "consumers": ["adguard_tls"]})
    e = next(x for x in api.get(b + "/eligible-servers") if x["server_id"] == did)
    L.check("delivery-director-refused", "director" in (r or "") and not e["eligible"], "the director is refused, and not offered", f"{r} {e}")
    for h in HOSTS:
        api.post(b + "/assignments", {"server_id": s[h], "consumers": ["adguard_tls"]})
    api.post(b + "/rollout", {"canary_server_id": s["aa-dns1"]})
    h = until("the first host says it is not authorised", 150, lambda: (lambda h: h if h["state"] == "blocked" else None)(dhost("aa-dns1")))
    held = hx("aa-dns1", "ls /var/lib/adguard-admin-agent/certs/live 2>/dev/null; true")
    L.check("delivery-needs-authorization", h["reason"] == "delivery_not_authorized" and not held, "without the grant the host refuses and holds nothing", f"{h['reason']} {held}")
    api.post(b + "/rollout/cancel")
    grant()
    api.post(b + "/rollout", {"canary_server_id": s["aa-dns1"]})
    seen = []

    def f():
        d = delivery()
        x = {q["server"]: q["state"] for q in d["hosts"]}
        if not seen or seen[-1] != x:
            seen.append(x)
            say(f"distribution: {x}")
        return d["approved_generation"] == 1 and d["rollout"]["state"] == "completed" and all(v in ("stored", "verified") for v in x.values())
    until("the first distribution", 400, f, 1)
    good = ("stored", "verified")
    order = all(x["aa-dns1"] in good for x in seen if x["aa-dns2"] not in ("pending", "blocked", ""))
    L.check("delivery-canary", order and seen[-1]["aa-dns1"] in good and seen[-1]["aa-dns2"] in good, "the second host was asked only after the first was done", str(seen))
    for h in HOSTS:
        L.check("delivery-canary", dhost(h)["fingerprint"] == st()["fp1"], f"{h} holds generation 1")
        r = hx(h, "stat -c '%a %U' /var/lib/adguard-admin-agent/certs $(readlink -f /var/lib/adguard-admin-agent/certs/live)/privkey.pem; runuser -u unbound -- cat /var/lib/adguard-admin-agent/certs/live/privkey.pem >/dev/null 2>&1; echo rc=$?")
        L.check("unbound-dot-private", "600 root" in r and "rc=0" not in r, f"{h}: Unbound's account cannot read the public certificate's key", r)


def client_dot():
    api.put(f"/api/encrypted-dns/zones/{st()['zone']}/dot", {"enabled": True, "service_hostname": SERVICE, "port": 853, "cert_warn_days": 14, "cert_critical_days": 5, "environment": "test"})
    until("both hosts serve DoT", 300, lambda: all(served(h, f)["leaf"] == st()["fp1"] for h in HOSTS for f in FAMILIES))
    clients(st()["fp1"], "generation 1, verified by the client")
    for h in HOSTS:
        for f in FAMILIES:
            for what, name, ca in (("another name", "dns.elsewhere.invalid", "public-root.pem"), ("another root", SERVICE, "web-ca.pem")):
                try:
                    dot(addr(h, f), name, str(LAB / ca), MARK)
                    out = "accepted"
                except ssl.SSLCertVerificationError as e:
                    out = "refused: " + e.verify_message
                L.check("client-dot-negative", out.startswith("refused"), f"{h} over {f}: {what} is refused by the client", out)
    dns_ok("with DoT on")
    off("with DoT on")


def off(when: str) -> None:
    for h in HOSTS:
        ls = hx(h, "ss -H -lntu | awk '{print $1, $5}'")
        bad = [x for x in ls.split("\n") if re.search(r":443$", x) or re.fullmatch(r"udp .*:853", x)]
        L.check("no-doh-doq", not bad, f"{h}: no listener on 443 or UDP 853, {when}", str(bad))
    z = api.get(f"/api/encrypted-dns/zones/{st()['zone']}")
    L.check("no-doh-doq", all(not p["enabled"] for p in z["protocols"] if p["protocol"] in ("doh", "doq")), f"DoH and DoQ are off in the manager, {when}")


def renewal():
    fp = npmplus(45)
    s = until("the timer imports the renewal", 200, lambda: (lambda s: s if s.get("generation") == 2 else None)(istatus()))
    c = cert()
    L.check("import-renewal", s["leaf_fingerprint"] == fp == c["current"]["leaf_fingerprint"] and c["generations"][0]["reason"] == "renewal",
            "90 days became 45: the new certificate ends sooner and is still the renewal", str(c["generations"][0].get("reason")))
    L.check("import-renewal", c["expiry"]["state"] == "ok" and not c["expiry"]["renewal_window"], "a fresh 45-day certificate is not called expiring", str(c["expiry"]))
    L.check("import-renewal", served("aa-dns1", "ipv4")["leaf"] == st()["fp1"], "an import alone changes nothing on a host")
    api.post(f"/api/certificates/{cid()}/rollout", {"canary_server_id": st()["servers"]["aa-dns1"]})
    d = rollout_done(2)
    L.check("delivery-renewal", all(h["state"] == "verified" for h in d["hosts"]), "both agents proved what AdGuard Home serves", str([(h["server"], h["state"], h["reason"]) for h in d["hosts"]]))
    fams = {(c["protocol"], c["family"]) for h in d["hosts"] for c in h["report"]["checks"] if c["ok"]}
    L.check("delivery-renewal", {f for _, f in fams} >= ({"ipv4", "ipv6"} if IPV6 else {"ipv4"}), "the agents checked every address family themselves", str(fams))
    clients(fp, "the renewed certificate", also="delivery-renewal")
    dns_ok("after the renewal")
    api.put(f"/api/certificates/{cid()}/delivery-policy", {"canary_server_id": st()["servers"]["aa-dns1"], "auto_rollout": True})
    st(fp2=fp)


def outage():
    """The manager is away while a renewal happens; the hosts do not notice, the importer retries within bounds and catches up."""
    mgr_stop()
    fp = npmplus(60)
    t = time.monotonic()
    r = irun()
    took = time.monotonic() - t
    L.check("import-outage", str(r.get("outcome", "")) not in ("", "imported", "unchanged") and r["consecutive_failures"] >= 1 and took < 330 * max(SLOW, 1), f"the run gave up after {took:.0f} s and recorded why", str(r))
    clients(st()["fp2"], "while the manager is away", also="import-outage")
    dns_ok("while the manager is away")
    mgr_start()
    until("the importer caught up", 300, lambda: istatus().get("generation") == 3)
    L.check("import-outage", cert()["current"]["leaf_fingerprint"] == fp and isource()["state"] == "ok", "the timer imported the renewal when the manager was back")
    rollout_done(3)
    clients(fp, "the renewal that was made during the outage, distributed by the policy", also="delivery-renewal")
    st(fp3=fp)


def offline():
    lab("kill", "aa-dns2")
    say("aa-dns2 lost its power")
    fp4 = npmplus(70)
    until("generation 4", 200, lambda: istatus().get("generation") == 4)
    d = until("generation 4 is distributed to who is there", 400, lambda: (lambda d: d if d["approved_generation"] == 4 else None)(delivery()))
    h = {x["server"]: x for x in d["hosts"]}
    L.check("offline-recovery", h["aa-dns2"]["state"] == "offline" and h["aa-dns1"]["state"] == "verified", "the absent host is reported offline and holds nobody up", str({k: v["state"] for k, v in h.items()}))
    clients(fp4, "generation 4 while the other host is off", hosts=("aa-dns1",), also="offline-recovery")
    fp5 = npmplus(80)
    until("generation 5", 200, lambda: istatus().get("generation") == 5)
    until("generation 5 is distributed", 400, lambda: delivery()["approved_generation"] == 5)
    L.check("offline-recovery", dhost("aa-dns1")["state"] == "verified", "the host that is there proved the second renewal too: an absent one takes nothing from it", dhost("aa-dns1")["state"])
    clients(fp5, "generation 5 while the other host is off", hosts=("aa-dns1",), also="offline-recovery")
    mgr_stop()                                                        # so that what the host serves first is its own
    lab("start", "aa-dns2")
    until("aa-dns2 serves again", 120, lambda: served("aa-dns2", "ipv4"))
    clients(st()["fp3"], "back without the manager: its last known good certificate", hosts=("aa-dns2",), also="offline-recovery")
    dns_ok("aa-dns2 is back, the manager is not", hosts=("aa-dns2",))
    mgr_start()
    until("aa-dns2 has the newest generation", 1500, lambda: dhost("aa-dns2")["generation"] == 5 and dhost("aa-dns2")["state"] == "verified", 5)
    log = hx("aa-dns2", "journalctl -u adguard-admin-agent --no-pager -o cat | grep -c 'generation 4'; true")
    L.check("offline-recovery", log.split("\n")[-1] == "0", "it never got the generation it missed", log)
    clients(fp5, "generation 5 after its return", also="offline-recovery")
    st(fp4=fp4, fp5=fp5)


def rollback():
    b, g = f"/api/certificates/{cid()}", {x["number"]: x for x in cert()["generations"]}
    r = api.refused("POST", b + "/rollback", {"generation": 4, "confirm_fingerprint": st()["fp5"]})
    L.check("rollback", r is not None, "a rollback needs the fingerprint of what it goes back to", "accepted")
    api.post(b + "/rollback", {"generation": 4, "confirm_fingerprint": g[4]["leaf_fingerprint"]})
    clients(st()["fp5"], "a rollback in the manager alone changes no host")
    api.post(b + "/rollout", {"canary_server_id": st()["servers"]["aa-dns1"]})
    d = rollout_done(4)
    L.check("rollback", d["rollout"]["kind"] == "rollback" and all(h["state"] == "verified" for h in d["hosts"]), "the hosts went back on an approved order, and proved it", str(d["rollout"]))
    clients(st()["fp4"], "after the rollback", also="rollback")
    s = irun()
    until("the timer ran again", 150, lambda: istatus().get("outcome") in ("settled", "unchanged"))
    L.check("rollback", cert()["current"]["number"] == 4 and cert()["generations_total"] == 5, "the importer still sees the withdrawn certificate and does not bring it back", str(s))
    clients(st()["fp4"], "and they stay there", also="rollback")
    dns_ok("after the rollback")
    fp6 = npmplus(85)
    until("generation 6", 200, lambda: istatus().get("generation") == 6)
    rollout_done(6)
    clients(fp6, "the next renewal", also="roll-forward")
    st(fp6=fp6)


def reboot():
    lab("stop", "aa-dns1")
    lab("start", "aa-dns1")
    until("aa-dns1 answers", 180, lambda: served("aa-dns1", "ipv4"))
    clients(st()["fp6"], "after its restart", hosts=("aa-dns1",), also="reboot")
    dns_ok("after its restart", hosts=("aa-dns1",))
    n = len(L.rows)
    private(hosts=("aa-dns1",))
    L.check("reboot", all(x["ok"] for x in L.rows[n:]), "the local DoT link came back by itself")
    b = f"/api/servers/{st()['servers']['aa-dns1']}/unbound"
    v = until("the manager sees it whole again", 200, lambda: (lambda v: v if v["live"] and v["live"]["trust"]["active"] and v["live"]["listening"] else None)(api.get(b + "/dot?live=true")))
    L.check("reboot", v["integrated"] and not v["live"]["problems"], "AdGuard Home still uses and trusts the local listener", str(v["live"]["problems"]))
    off("at the end")


def finish():
    argv_scan("at the end")
    sep("at the end")
    places = {"the manager's log": mgr_log(), "the manager's answers": "\n".join(api.answers), "the audit log": api.get("/api/audit?limit=1000", raw=True)}
    for p in sorted((W / "data").rglob("*")):
        if p.is_file():
            places[f"the manager's data ({p.name})"] = p.read_bytes()
    for h in (*HOSTS, "aa-sync"):
        places[f"the journal of {h}"] = lab("exec", h, "journalctl", "--no-pager", "-o", "export").stdout
        places[f"the console of {h}"] = (LAB / f"run/{h}.console").read_bytes()
    places["the importer's state and settings"] = hx("aa-sync", f"cat /var/lib/{IMP}/status.json /etc/{IMP}/config.json /etc/systemd/system/{IMP}*; systemctl show {IMP}.service")
    for h in HOSTS:
        # the settings AdGuard Home is set up from hold its own login, by design; only root may read them, and no certificate key is ever there
        places[f"the agent's records on {h}"] = hx(h, "find /var/lib/adguard-admin-agent -name '*.json' ! -path '*/desired/adguard.json' -exec cat {} +; cat /opt/AdGuardHome/agh.log 2>/dev/null; true")
        d = hx(h, "stat -c %a%U /var/lib/adguard-admin-agent/desired /var/lib/adguard-admin-agent/desired/adguard.json; cat /var/lib/adguard-admin-agent/desired/adguard.json")
        L.check("no-secrets", d.startswith("700root\n600root\n") and S.find("x", d) in ([], ["AdGuard Home password in x"]), f"{h}: the settings file holds AdGuard Home's login and nothing else, for root only")
    for where, data in places.items():
        hits = S.find(where, gzip.decompress(data) if where.endswith(".gz)") else data)
        if where == "the manager's data (client.key)":               # the manager's own mutual-TLS identity towards the agents is a key file by design
            hits = [x for x in hits if "private key block" not in x]
        L.check("no-secrets", not hits, where, "; ".join(hits))
    if (W / "data/pki/client.key").exists():
        L.check("no-secrets", oct((W / "data/pki/client.key").stat().st_mode & 0o777) == "0o600", "the manager's own client key is readable by the manager only")
    hx("aa-sync", f"{IMP} remove --purge")
    left = hx("aa-sync", f"rm -f /usr/local/bin/{IMP}; ls -d /etc/{IMP} /var/lib/{IMP} /var/lib/private/{IMP} /usr/local/lib/{IMP} /run/{IMP} /etc/systemd/system/{IMP}* /etc/systemd/system/*/{IMP}* 2>/dev/null; getent passwd aa-cert-importer; systemctl list-units --all --no-legend '{IMP}*'; true")
    L.check("removed-clean", left == "", "nothing of the importer is left", left)
    L.check("removed-clean", hx("aa-sync", f"cd {LIVE} && openssl x509 -in fullchain.pem -noout -fingerprint -sha256 | tr -d : | tr A-F a-f").split("=")[-1] == st()["fp6"], "the certificate files are as they were")
    n = len(L.rows)
    sep("after the removal")
    L.check("removed-clean", all(x["ok"] for x in L.rows[n:]), "the other synchronisation still runs")
    clients(st()["fp6"], "the hosts do not need the importer")


PHASES = [prepare, hosts, unbound, ungranted, importer, refusals, distribute, local_dot, client_dot, renewal, outage, offline, rollback, reboot, finish]


def diagnose() -> None:
    """After a phase that did not end: what the parts say, without any secret."""
    print("---- diagnosis (redacted)")
    print(S.redact(mgr_log().decode(errors="replace"))[-2500:])
    for h in (*HOSTS, "aa-sync"):
        r = lab("exec", h, "bash", "-c", "systemctl --failed --no-legend; journalctl --no-pager -n 25 -o short", check=False)
        print(f"---- {h}\n" + S.redact(r.stdout + r.stderr)[-3500:])


def main() -> int:
    if os.geteuid() != 0 or os.environ.get("AA_THROWAWAY") != "yes":
        print("REFUSED: root on a throw-away host only (AA_THROWAWAY=yes)")
        return 2
    want = sys.argv[1:]
    todo = [p for p in PHASES if not want or p.__name__ in want]
    if want and set(want) - {p.__name__ for p in PHASES}:
        print("phases:", *(p.__name__ for p in PHASES))
        return 2
    if want and "prepare" not in want:
        connect()
    complete = True
    for p in todo:
        print(f"=================== {p.__name__}", flush=True)
        t = time.monotonic()
        try:
            p()
            say(f"{p.__name__} took {time.monotonic() - t:.0f} s")
        except BaseException as e:  # noqa: BLE001 - a phase that breaks ends the run: what follows would prove nothing
            complete = False
            print(f"FAIL  phase {p.__name__} did not end: " + S.redact(f"{type(e).__name__}: {e}")[:1500], flush=True)
            print(S.redact(traceback.format_exc())[-1500:])
            try:
                diagnose()
            except Exception as x:  # noqa: BLE001
                print("no diagnosis:", type(x).__name__)
            break
    v, lines = L.verdict(complete and (not want or len(want) == len(PHASES)))
    print("=================== result")
    print("\n".join(lines))
    print(f"checks: {len(L.rows)}, failed: {sum(not x['ok'] for x in L.rows)}")
    print("RESULT:", v)
    (LAB / "result.json").write_text(json.dumps({"verdict": v, "mode": MODE, "image": os.environ.get("AA_IMAGE"), "ipv6": IPV6, "kernel": os.uname().release,
                                                 "harness": hashlib.sha256(b"".join((HERE / n).read_bytes() for n in ("lab.sh", "labnet.py", "r64_lib.py", "r64_run.py"))).hexdigest(),
                                                 "requirements": {r: L.state(r) for r in REQUIREMENTS}}, indent=1))
    return 0 if v == "PASSED" else 3 if v.startswith("INCOMPLETE") else 1


if __name__ == "__main__":
    raise SystemExit(main())
