"""The fresh deployment rehearsed in the lab of ../r64-final (throw-away machines, synthetic certificates, no way out), with the operator's own files.

Two managers run at once: "old" is what KMS is today (the importer works for it), "new" is 10.0.20.100. AA-DNS starts as a clean machine that
does not trust the new manager's CA.      AA_THROWAWAY=yes ... python3 rehearsal.py
"""
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "r64-final"))
import r64_run as r  # noqa: E402

H, IP4, IP6 = "aa-dns1", f"{r.V4}.11", (f"{r.V6}:11" if r.IPV6 else "")
OLD, NEWPORT, IMP = r.W, 8444, r.IMP
rows, unlocked = [], False
base_env = r.mgr_env


def new_env():
    e = {**base_env(), "PUBLIC_BASE_URL": f"https://{r.MGR_NAME}:{r.PORT}"}
    if not unlocked:
        e.update(ENCRYPTED_DNS_RELEASE_LOCK="true", CERTIFICATE_DELIVERY_ENABLED="false")
    return e


def ck(good, text, detail=""):
    rows.append(bool(good))
    print(("PASS  " if good else "FAIL  ") + text + (f"  -- {str(detail)[-900:]}" if not good else ""), flush=True)


def show(p, hide=False):
    t = "(a token)" if hide else r.S.redact(p.stdout + p.stderr)
    print("".join(f"        | {x}\n" for x in t.splitlines()), end="", flush=True)


def aa(cmd, expect=0, hide=False):
    f = r.W / "secrets.env"
    f.write_text("".join(f"{k}={v}\n" for k, v in r.mgr_env().items() if k in ("SECRET_KEY", "FERNET_KEY", "ADMIN_PASSWORD")))
    env = {**{k: v for k, v in os.environ.items() if "proxy" not in k.lower()}, "AA_BASE": f"https://{r.MGR_NAME}:{r.PORT}", "AA_CA": str(r.LAB / "web-ca.pem"), "AA_ENV": str(f), "AA_V4": IP4, "AA_V6": IP6,
           "AA_SYNC": f"{r.V4}.20/32", "AA_NAMES": " ".join(r.NAMES), "AA_ANCHOR": str(r.LAB / "public-root.pem"), "AA_SLOW": str(r.SLOW), "AA_PASSWORD": r.st().get("agh", "")}
    p = subprocess.run([sys.executable, str(HERE / "aa.py"), *cmd.split()], capture_output=True, text=True, env=env)
    show(p, hide)
    ck((p.returncode == 0) == (expect == 0), f"aa.py {cmd.split()[0]}" + ("" if expect == 0 else " refuses"), "(hidden)" if hide else p.stdout + p.stderr)
    return p.stdout


def on(m, cmd, text, stdin=None, expect=0):
    p = r.lab("exec", m, "bash", "-c", cmd, check=False, stdin=stdin)
    show(p)
    ck((p.returncode == 0) == (expect == 0), text + ("" if expect == 0 else " refuses"), p.stdout + p.stderr)
    return p.stdout + p.stderr


def put(m, name):
    r.hx(m, f"cat > /root/{name}", stdin=(HERE / name).read_text())


def imp(cmd, expect=0, stdin=None):
    return on("aa-sync", f"AA_HOST={r.MGR_NAME} AA_ADDR={r.V4}.1 AA_PORT={NEWPORT} bash /root/importer.sh {cmd}", f"importer.sh {cmd.split()[0]}", stdin, expect)


def istat():
    return r.hx("aa-sync", f"systemctl is-enabled {IMP}.timer; systemctl is-active {IMP}.timer; true").split()


def dot(when, fp):
    env = {**os.environ, "S2_ADDRS": f"{IP4} {IP6}".strip(), "S2_ASK": r.MARK, "S2_ROOTS": str(r.LAB / "public-root.pem")}
    p = subprocess.run([sys.executable, str(HERE / "dotcheck.py"), r.SERVICE, fp], capture_output=True, text=True, env=env)
    show(p)
    ck(p.returncode == 0 and "ALL PASS" in p.stdout, f"clients, {when}", p.stdout + p.stderr)


def to_new():
    """A second manager: its own directory, database, keys and port. The first one keeps running."""
    new = r.LAB / "mgr" / "new"
    new.mkdir(mode=0o700)
    subprocess.run(["cp", "-a", str(OLD / "tls"), str(OLD / "pki"), str(new)], check=True)
    (new / "state.json").write_text(json.dumps({k: v for k, v in r.st().items() if k != "mgr_pid"}))
    r.W, r.PORT, r.mgr_env = new, NEWPORT, new_env
    r.UVICORN = [*r.UVICORN[:-1], str(NEWPORT)]
    r.mgr_start()


def main():
    global unlocked
    if r.MGR_NAME not in Path("/etc/hosts").read_text():
        with open("/etc/hosts", "a") as f:
            f.write(f"{r.V4}.1 {r.MGR_NAME}\n")
    # ---- the world as it is: stage 1
    r.prepare()
    old_port = r.PORT
    r.importer()
    fp, old_api = r.st()["fp1"], r.api
    live0 = r.hx("aa-sync", f"find {r.LIVE} {r.ARCH} -printf '%M %U:%G %p -> %l\\n' | sort")
    # ---- part A: the new manager, locked
    to_new()
    s = aa("status")
    ck("locked: True; certificate delivery on: False" in s and "stored: 0" in s and "agents: 0" in s, "the new manager starts locked, without delivery, empty", s)
    # ---- part B: the importer
    r.hx("aa-sync", "cat > /root/ca.pem", stdin=(r.LAB / "web-ca.pem").read_text())
    r.hx("aa-sync", "cat > /root/wrong.pem", stdin=(r.LAB / "public-root.pem").read_text())
    put("aa-sync", "importer.sh")
    cfg = "sha256sum /etc/%s/config.json /etc/%s/token; systemctl is-active %s.timer" % (IMP, IMP, IMP)
    before = r.hx("aa-sync", cfg)
    imp("point /root/ca.pem", expect=1)
    imp("look /root/wrong.pem", expect=1)
    ck("READY" in imp("look /root/ca.pem"), "`look` finds the new manager")
    ck(r.hx("aa-sync", cfg) == before, "up to here the importer is as it was and runs")
    token = aa("source", hide=True).strip().splitlines()[-1]
    r.S.add("import token", token)
    aa("source", expect=1)
    imp("save")
    imp("save", expect=1)
    out = imp("point /root/ca.pem", stdin=token + "\n")
    ck('"already_in_manager": false' in out and istat() == ["disabled", "inactive"], "the importer reaches the new manager; its timer is off", out)
    time.sleep(70)
    ck("stored: 0" in aa("status"), "a minute later nothing was imported")
    imp("back")
    ck(r.hx("aa-sync", cfg) == before and istat() == ["enabled", "active"], "`back`: settings, token and timer exactly as before")
    r.until("the old manager hears of the importer again", 150, lambda: r.istatus().get("outcome") == "unchanged")
    ck(old_api.get("/api/certificates")["certificates"][0]["generations_total"] == 1, "the old manager has its one generation, nothing new")
    imp("point /root/ca.pem", stdin=token + "\n")
    # ---- gate, then the import
    on("aa-sync", f"{IMP} run", "importer run (after the approval)")
    s = aa("status")
    ck(f"generation 1: {fp}" in s, "generation 1 in the new manager, the same fingerprint", s)
    on("aa-sync", f"{IMP} enable", "importer enable")
    r.until("an unchanged run", 150, lambda: r.istatus().get("outcome") == "unchanged")
    ck(r.hx("aa-sync", f"find {r.LIVE} {r.ARCH} -printf '%M %U:%G %p -> %l\\n' | sort") == live0, "certificate files, links and permissions as before")
    # ---- part C: AA-DNS
    r.lab("start", H)
    r.hx(H, f"rm /usr/local/share/ca-certificates/lab-web.crt; update-ca-certificates --fresh >/dev/null 2>&1; echo '{r.V4}.1 {r.MGR_NAME}' >> /etc/hosts")
    # Ubuntu's own resolver on 127.0.0.53, as on a fresh machine: the preflight must see it; the runbook takes it off port 53 (here: the stand-in stops)
    r.hx(H, "cat > /etc/systemd/system/stub.service; systemctl daemon-reload; systemctl start stub; sleep 2", stdin="""[Service]
ExecStart=/usr/bin/python3 -c "import socket,time; a=[socket.socket(socket.AF_INET, t) for t in (1, 2)]; [x.setsockopt(1, 2, 1) for x in a]; [x.bind(('127.0.0.53', 53)) for x in a]; a[0].listen(); time.sleep(1e9)"
""")
    for n in ("preflight-aa-dns.sh", "aghome.sh"):
        put(H, n)
    r.hx(H, "cat > /root/ca.pem", stdin=(r.LAB / "web-ca.pem").read_text())
    look = f"cd /root; AA_V4={IP4} AA_V6={IP6} AA_HOST={r.MGR_NAME} AA_PORT={NEWPORT} AA_NO_INTERNET=1 bash preflight-aa-dns.sh ca.pem"
    ck("step C2" in on(H, look, "preflight with Ubuntu's resolver on port 53", expect=1), "it names the step that is missing")
    r.hx(H, "systemctl stop stub; rm /etc/systemd/system/stub.service; systemctl daemon-reload")
    pre = on(H, look, "preflight in a container without a clock service", expect=1)
    stops = [x for x in pre.splitlines() if x.startswith("STOP")]
    ck(len(stops) == 2 and "container" in stops[0] and "clock" in stops[1], "it stops for exactly the two things that are so in this lab", stops)
    r.hx(H, "cat /srv/x >/dev/null 2>&1; true")
    subprocess.run(["cp", os.environ.get("AA_AGH_TAR", "/tmp/aghbin/v1.0.2/agh.tar.gz"), str(r.LAB / "m" / H / "root/agh.tar.gz")], check=True)
    r.hx(H, "head -c 1000 /root/agh.tar.gz > /root/bad.tar.gz")
    on(H, "bash /root/aghome.sh install /root/bad.tar.gz", "aghome.sh with another archive", expect=1)
    on(H, "bash /root/aghome.sh install /root/agh.tar.gz", "aghome.sh install")
    r.st(agh=r.S.add("AdGuard Home password", "Agh-" + r.secrets.token_urlsafe(15)))
    tok = r.S.add("enrolment token", aa("token", hide=True).strip().splitlines()[-1])
    url = f"https://{r.MGR_NAME}:{NEWPORT}/api/provision/{tok}/install.sh"
    on(H, f"curl -fsS {url} -o /dev/null", "without the CA file the manager is not trusted: curl", expect=1)
    # exactly the lines of the runbook
    out = on(H, f"cd /root && read -r T && curl -fsS --cacert ca.pem https://{r.MGR_NAME}:{NEWPORT}/api/provision/$T/install.sh -o install.sh && env CURL_CA_BUNDLE=/root/ca.pem SSL_CERT_FILE=/root/ca.pem bash install.sh && rm install.sh",
             "the manager's own install script, with its CA for this one run", stdin=tok + "\n")
    ck("Agent is running" in out and "WARNING" not in out, "the agent is enrolled and runs", out)
    aa("ready")
    aa("token", expect=1)
    ck("no other CA" if "lab-web" not in r.hx(H, "ls /etc/ssl/certs") else "", "the host's trust store is unchanged")
    r.st(**{"pw-" + H: r.st()["agh"]})
    r.agh(H, "dns_config", {"upstream_dns": [r.UPSTREAM], "bootstrap_dns": [r.UPSTREAM], "fallback_dns": []})    # the lab has no Quad9
    on(H, "bash /root/aghome.sh no-https", "aghome.sh no-https")
    ck("off already" in on(H, "bash /root/aghome.sh no-https", "aghome.sh no-https again"), "a second time it does nothing")
    aa("ready")
    # ---- Unbound
    h = aa("unbound-plan").strip().splitlines()[-1]
    ck(r.hx(H, "dpkg -s unbound >/dev/null 2>&1; echo $?") != "0", "nothing is installed before the approval")
    aa("unbound-install " + "0" * 64, expect=1)
    aa("unbound-install " + h)
    socks = r.hx(H, "ss -H -lntu | awk '{print $5}' | grep ':5335$' | sort -u")
    ck(all(x.startswith(("127.0.0.1:", "[::1]:")) for x in socks.split()) and socks, "Unbound listens on loopback only", socks)
    h = aa("upstream-plan").strip().splitlines()[-1]
    aa("upstream-apply " + h)
    ck("127.0.0.1:5335" in r.hx(H, "grep -A3 'upstream_dns:' /opt/AdGuardHome/AdGuardHome.yaml"), "AdGuard Home asks the local Unbound only")
    for a in filter(None, (IP4, IP6)):
        x = r.plain(a, r.MARK)
        ck(r.MARK_A[0] in str(x), f"plain DNS on {a}, through Unbound", x)
    aa("upstream-restore")
    aa("upstream-apply " + aa("upstream-plan").strip().splitlines()[-1])
    # ---- still locked: the certificate cannot go anywhere
    aa("authorise 7", expect=1)
    r.mgr_stop()
    unlocked = True
    r.mgr_start()
    ck("locked: False; certificate delivery on: True" in aa("status"), "the same manager with compose.dot.yml's two switches")
    # ---- DoT
    aa("authorise 7")
    aa("deliver")
    ck(r.hx(H, "ss -H -lnt 'sport = :853'") == "", "delivered, and port 853 is still closed")
    aa(f"dot {r.SERVICE}")
    dot("DoT with the imported certificate, asked from another machine", fp)
    ls = r.hx(H, "ss -H -lntu | awk '{print $1, $5}' | sort -u")
    ck(not re.search(r":(443|784|8853)\b", ls) and re.search(r"127\.0\.0\.1:3000\b", ls) and not re.search(r"(0\.0\.0\.0|\*|\[::\]):3000", ls), "no HTTPS, no DoQ; AdGuard Home's page is on loopback only", ls)
    # ---- a renewal: imported by itself, delivered when the operator says so
    fp2 = r.npmplus(90, 0)
    r.until("the renewal is in the manager", 200, lambda: r.api.get("/api/certificates")["certificates"][0]["current"]["leaf_fingerprint"] == fp2)
    ck("not the newest" in aa("status"), "`status` says that AA-DNS has the older one")
    dot("a renewal is imported, not yet delivered: still the first one", fp)
    aa("deliver")
    dot("after `deliver`: the renewed one", fp2)
    # ---- restarts
    r.lab("stop", H)
    r.lab("start", H)
    time.sleep(20 * r.SLOW)
    r.until("AdGuard Home is back", 120, lambda: r.hx(H, "ss -H -lnt 'sport = :853'") != "")
    dot("after a restart of AA-DNS", fp2)
    r.mgr_stop()
    dot("with the manager stopped", fp2)
    unlocked = False
    r.mgr_start()
    dot("with the manager back and locked again", fp2)
    aa("status")
    unlocked = True
    r.mgr_stop()
    r.mgr_start()
    aa("dot-off")
    c = old_api.get("/api/certificates")
    ck(c["certificates"][0]["generations_total"] == 1 and not old_api.get("/api/servers"), "the old manager: still its one generation, no host, untouched")
    ck(old_port != NEWPORT, "both ran side by side")
    print(f"\n{sum(rows)} passed, {len(rows) - sum(rows)} FAILED; IPv6 {'yes' if IP6 else 'NOT TESTED (no IPv6 in this kernel)'}")
    sys.exit(0 if all(rows) else 1)


if __name__ == "__main__":
    main()
