"""Runs INSIDE the manager's container (10.0.20.100). One step per command; nothing goes on by itself. TLS is checked strictly.

    docker exec -it aa-r64 python /aa.py STEP

  status              what is on, stored and registered; changes nothing
  source              the import source for NPMplus; shows its token ONCE
  token               zone and install command for AA-DNS (asks for a new AdGuard Home password, without showing it)
  ready               waits for AdGuard Home on AA-DNS and notes its IPv6 address
  unbound-plan        asks for Unbound and shows the plan; installs nothing
  unbound-install H   approves exactly that plan and waits until Unbound is proved ready
  upstream-plan       shows how AdGuard Home's upstream list would change; changes nothing
  upstream-apply H    makes exactly that change: AdGuard Home asks the local Unbound only
  upstream-restore    puts the previous list back
  authorise DAYS      DoT, scope "test", at most 30 days, and AA-DNS for this one certificate
  deliver             the newest certificate into AA-DNS's store. The first time nothing uses it yet;
                      after a renewal this is the step that puts the new one into service
  dot NAME            AdGuard Home serves DoT on 853 as NAME (one restart of AdGuard Home)
  dot-off             takes DoT, the host's certificate and the authorisation back
"""
import getpass
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

E = os.environ.get
BASE, CAFILE, ENVFILE = E("AA_BASE", "https://127.0.0.1:8443"), E("AA_CA", "/tls/ca.pem"), E("AA_ENV", "/app/.env")
NAME, V4, V6, ZONE = E("AA_NAME", "aa-dns"), E("AA_V4", "10.0.1.205"), E("AA_V6", "2a02:a469:614a:1001::205"), "AA-DNS"
SYNC, NAMES = E("AA_SYNC", "10.0.10.115/32"), E("AA_NAMES", "*.fournine.cloud fournine.cloud").split()
WAIT = float(E("AA_SLOW", "1"))
CTX = ssl.create_default_context(cafile=CAFILE)
ENV = dict(x.rstrip("\n").split("=", 1) for x in open(ENVFILE) if "=" in x)
T = None


def call(path, body=None, method=None, form=False, soft=False):
    data = None if body is None else (urllib.parse.urlencode(body) if form else json.dumps(body)).encode()
    h = {"content-type": "application/x-www-form-urlencoded" if form else "application/json", **({"authorization": "Bearer " + T} if T else {})}
    try:
        text = urllib.request.urlopen(urllib.request.Request(BASE + path, data, h, method=method), context=CTX, timeout=90).read()
        return json.loads(text) if text else None
    except urllib.error.HTTPError as e:
        why = f"{e.code} {e.read()[:400].decode(errors='replace')}"
        if soft:
            return why
        sys.exit(f"STOP: {why}")


def one(rows, what):
    if len(rows) != 1:
        sys.exit(f"STOP: there must be exactly one {what}, there are {len(rows)}")
    return rows[0]


def server(): return one(call("/api/servers"), "DNS server")
def cert(): return one(call("/api/certificates")["certificates"], "certificate")
def zone(): return one(call("/api/zones"), "zone")
def ub(path): return f"/api/servers/{server()['id']}/unbound" + path


def until(what, seconds, f):
    end, last = time.monotonic() + seconds * WAIT, None
    while time.monotonic() < end:
        v = f()
        if v is True:
            print("ok    " + what)
            return
        if v != last:
            print(f"      {v}", flush=True)
            last = v
        time.sleep(3)
    sys.exit(f"STOP: not within {seconds} s: {what}. Nothing goes on by itself; run `status`, then decide")


def hostline():
    d = call(f"/api/certificates/{cert()['id']}/delivery")
    return d, next((h for h in d["hosts"] if h["server"] == NAME), None)


def status():
    lock, c = call("/api/encrypted-dns/release-eligibility"), call("/api/certificates")
    print(f"encrypted DNS locked: {lock['locked']}; certificate delivery on: {c['summary']['delivery_enabled']}")
    for s in call("/api/certificates/sources"):
        i = s["importer"]
        print(f"import source {s['id']} {s['name']}: from {', '.join(s['ip_allow'])}, names {', '.join(s['name_allow'])}; importer {i['state']} {i['reason'] or ''} {i['seen_at'] or ''}")
    print(f"certificates stored: {len(c['certificates'])}")
    for x in c["certificates"]:
        print(f"  generation {x['current']['number']}: {x['current']['leaf_fingerprint']}, until {x['current']['not_after']}")
    for a in call("/api/encrypted-dns")["authorization"]:
        if a["authorized"]:
            print(f"authorised: {a['protocol']}, scope {a['scope']}, until {a['expires_at']}")
    print(f"agents: {len(call('/api/agents'))}, DNS servers: {len(call('/api/servers'))}")
    for a in call("/api/agents"):
        print(f"agent {a['name']}: {a['status']}, {a['version']}, {a['address']}")
    for s in call("/api/servers"):
        st = s.get("agent_state") or {}
        print(f"server {s['name']}: {s['status']}; AdGuard Home {st.get('state')} {st.get('message') or ''}; {s.get('last_error') or 'no error'}")
        v = call(f"/api/servers/{s['id']}/unbound/install")
        print(f"  Unbound: {v['phase'] or 'not asked for'}; managed {v['managed']}; proved ready {v['verification']['ready']}")
    for x in c["certificates"]:
        _, h = hostline()
        if h:
            print(f"  certificate on {NAME}: generation {h.get('generation')}, {h['state']} {h.get('reason') or ''}" + ("" if h.get("generation") == x["current"]["number"] else "   <- not the newest: `deliver`"))
            for k in (h.get("report") or {}).get("checks") or []:
                print(f"    {k['protocol']} {k['family']}: {k['result']}")
            for k in (h.get("report") or {}).get("access") or []:
                print(f"    {k['user']} and the key: {k['result']} (expected {k['expected']})")


def source():
    if call("/api/certificates/sources"):
        sys.exit("STOP: there is an import source already; nothing was changed")
    s = call("/api/certificates/sources", {"name": "npmplus", "ip_allow": [SYNC], "name_allow": NAMES, "warn_days": 14, "critical_days": 5, **({"trust_anchors_pem": open(E("AA_ANCHOR")).read()} if E("AA_ANCHOR") else {})})
    print(f"source number {s['id']}, from {', '.join(s['ip_allow'])}, names {', '.join(s['name_allow'])}\ntoken (shown once):\n{s['token']}")


def token():
    if call("/api/agents") or call("/api/servers"):
        sys.exit("STOP: a host is registered already")
    pw = E("AA_PASSWORD") or getpass.getpass("New password for AdGuard Home on AA-DNS, account admin (not shown): ")
    if not E("AA_PASSWORD") and pw != getpass.getpass("Once more: "):
        sys.exit("STOP: the two are not the same; nothing was made")
    if len(pw) < 14:
        sys.exit("STOP: at least 14 characters; nothing was made")
    z = call("/api/zones")
    zid = z[0]["id"] if z else call("/api/zones", {"name": ZONE})["id"]
    t = call("/api/provision/tokens", {"name": NAME, "zone_id": zid, "roles": ["adguard"], "method": "bare_metal", "connect_address": V4, "expose_web_ui": False, "prune": False, "auto_update": False, "admin_password": pw})
    print("enrolment token (once, 24 hours):\n" + t["token"])


def ready():
    def f():
        s = call("/api/servers")
        if not s:
            return "AA-DNS has not enrolled yet"
        st = s[0].get("agent_state") or {}
        return True if s[0]["status"] == "online" and st.get("state") == "ready" else f"{s[0]['status']}; AdGuard Home {st.get('state')} {st.get('message') or ''}; {s[0].get('last_error') or ''}"
    until("AdGuard Home on AA-DNS is ready", 420, f)
    if V6:
        call(f"/api/servers/{server()['id']}", {"address6": V6}, method="PATCH")
    status()


def unbound_plan():
    call(ub("/install"), {}, method="PUT")
    until("there is a plan for this host", 120, lambda: (lambda v: True if v["phase"] == "awaiting_approval" and v["plan"] else f"{v['phase']} {v.get('plan_error') or ''}")(call(ub("/install"))))
    v = call(ub("/install"))
    p, plat = v["plan"], v.get("platform") or {}
    print(f"platform: {plat.get('pretty')} {plat.get('arch')}, supported: {plat.get('managed_install_supported')}\nhost: {p['host']}\nsettings: {p['settings']}\npackages: unbound, unbound-anchor, dns-root-data\nplan hash:\n{p['plan_hash']}")


def unbound_install(h):
    call(ub("/install/approve"), {"plan_hash": h})

    def f():
        v = call(ub("/install"))
        if v["phase"] in ("failed", "refused"):
            sys.exit(f"STOP: {v['phase']}: {v.get('reason') or ''} {v.get('refusal') or ''} {((v.get('agent') or {}).get('install') or {})}")
        return True if v["phase"] == "ready" and v["managed"] and v["verification"]["ready"] else f"Unbound: {v['phase']}"
    until("Unbound is installed and proved: loopback only, trust anchor, resolution, DNSSEC", 600, f)


def show_plan(p):
    print("AdGuard Home asks now:    " + (", ".join(p["before"]) or "nobody"))
    print("it would ask afterwards:  " + ", ".join(p["after"]))
    for w in p["warnings"]:
        print("note  " + w)


def upstream_plan(action="replace"):
    body = {"action": action, "port": 5335, "ipv6": False, "confirm_replace": True, "transport": "plain"} if action == "replace" else {"action": action}
    p, end = "", time.monotonic() + 120 * WAIT
    while isinstance(p, str):                                   # the evidence for it may still be a few seconds away; asking changes nothing
        p = call(ub("/upstream/preview"), body, soft=True)
        if isinstance(p, str):
            if time.monotonic() > end:
                sys.exit("STOP: " + p)
            time.sleep(5)
    show_plan(p)
    print("plan hash (30 minutes):\n" + p["hash"])
    return p


def upstream_apply(h):
    r = call(ub("/upstream/apply"), {"preview_hash": h})
    print("ok    AdGuard Home asks: " + ", ".join(r["after"]))


def upstream_restore():
    upstream_apply(upstream_plan("restore")["hash"])


def authorise(days):
    s, c = server(), cert()
    if s["status"] != "online":
        sys.exit(f"STOP: the host is {s['status']}")
    print("ok    DoT authorised until " + call("/api/encrypted-dns/authorization/dot", {"scope": "test", "days": int(days)})["expires_at"])
    r = call(f"/api/certificates/{c['id']}/assignments", {"server_id": s["id"], "consumers": ["adguard_tls"]}, soft=True)
    if isinstance(r, str) and "already_authorised" not in r:
        sys.exit("STOP: " + r)
    until("AA-DNS has the authorisation", 180, lambda: any(g.get("kind") == "dot" for a in call("/api/agents") for g in ((a.get("info") or {}).get("activation") or [])) or "waiting for the host")


def deliver():
    call(f"/api/certificates/{cert()['id']}/rollout", {"canary_server_id": server()["id"]})

    def f():
        d, h = hostline()
        if d["rollout"]["state"] == "completed" and h["state"] in ("stored", "verified") and h["generation"] == d["current_generation"]:
            return True
        return f"{h['state']} {h.get('reason') or ''}; distribution {d['rollout']['state']}"
    until("delivered", 900, f)
    status()


def dot(name):
    call(f"/api/encrypted-dns/zones/{zone()['id']}/dot", {"enabled": True, "service_hostname": name, "port": 853, "cert_warn_days": 14, "cert_critical_days": 5, "environment": "test"}, method="PUT")
    want, fams = cert()["current"]["leaf_fingerprint"], ["ipv4"] + (["ipv6"] if V6 else [])

    def f():
        _, h = hostline()
        got = {(k["protocol"], k["family"]): k["result"] for k in (h.get("report") or {}).get("checks") or []}
        if h["state"] == "verified" and h.get("fingerprint") == want and all(got.get(("dot", x)) == "served" for x in fams):
            return True
        st = server().get("agent_state") or {}
        return f"certificate {h['state']}, AdGuard Home {st.get('state')} {st.get('message') or ''}; " + ", ".join(f"{p} {x} {v}" for (p, x), v in got.items())
    until("AA-DNS proved what AdGuard Home serves (this takes about six minutes)", 900, f)
    status()


def dot_off():
    c, z = cert(), zone()
    p = next(p for p in call(f"/api/encrypted-dns/zones/{z['id']}")["protocols"] if p["protocol"] == "dot")
    if p.get("enabled"):
        call(f"/api/encrypted-dns/zones/{z['id']}/dot", {"enabled": False, "service_hostname": p["service_hostname"], "port": 853, "cert_warn_days": 14, "cert_critical_days": 5, "environment": "test"}, method="PUT")
    if (hostline()[0].get("rollout") or {}).get("state") in ("running", "paused"):
        call(f"/api/certificates/{c['id']}/rollout/cancel", {})
    for a in call(f"/api/certificates/{c['id']}")["assignments"]:
        if not a.get("revoked_at"):
            call(f"/api/certificates/{c['id']}/assignments/{a['id']}", method="DELETE")
    call("/api/encrypted-dns/authorization/dot", method="DELETE")
    print("ok    taken back in the manager. AdGuard Home keeps serving the certificate it has; only a rebuilt AA-DNS is free of it")


STEPS = {f.__name__.replace("_", "-"): f for f in (status, source, token, ready, unbound_plan, unbound_install, upstream_plan, upstream_apply, upstream_restore, authorise, deliver, dot, dot_off)}
if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in STEPS:
        sys.exit(__doc__)
    T = call("/api/auth/token", {"username": "admin", "password": ENV["ADMIN_PASSWORD"]}, form=True)["access_token"]
    STEPS[sys.argv[1]](*sys.argv[2:])
