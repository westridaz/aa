"""R6.4 stage 2, INSIDE the TEST manager's container. Every step is one command; nothing goes on by itself.

    docker cp stage2.py aa-npmplus-test:/tmp/stage2.py
    docker exec -it aa-npmplus-test python /tmp/stage2.py STEP

  status       what is on, what is registered, how the host and its certificate are; changes nothing
  token        zone and enrolment token for TEST-DNS (asks for AdGuard Home's existing password, without showing it)
  record PORT  AdGuard Home's web port as it is on the host; everything else stays unmanaged
  authorise    DoT, scope "test", 7 days, and this one host for this one certificate
  deliver      the certificate into the host's store; no service uses it yet
  cutover NAME AdGuard Home serves DoT as NAME from that store (one restart of AdGuard Home)
  stop         takes DoT, host and authorisation back in the manager; the host itself: dnshost.py back
  forget       the manager lets go of the host and contacts it no more; only after `dnshost.py back`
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
BASE, CAFILE, ENVFILE = E("S2_BASE", "https://127.0.0.1:8443"), E("S2_CA", "/tls/ca.pem"), E("S2_ENV", "/app/.env")
NAME, V4, V6, ZONE = E("S2_NAME", "test-dns"), E("S2_V4", "10.0.1.175"), E("S2_V6", "2a02:a469:614a:1001::175"), "NPMplus TEST"
WAIT = float(E("S2_SLOW", "1"))
CTX = ssl.create_default_context(cafile=CAFILE)
ENV = dict(x.rstrip("\n").split("=", 1) for x in open(ENVFILE) if "=" in x)
T = None


def call(path, body=None, method=None, form=False, soft=False):
    data = None if body is None else (urllib.parse.urlencode(body) if form else json.dumps(body)).encode()
    h = {"content-type": "application/x-www-form-urlencoded" if form else "application/json", **({"authorization": "Bearer " + T} if T else {})}
    try:
        text = urllib.request.urlopen(urllib.request.Request(BASE + path, data, h, method=method), context=CTX, timeout=60).read()
        return json.loads(text) if text else None
    except urllib.error.HTTPError as e:
        why = f"{e.code} {e.read()[:300].decode(errors='replace')}"
        if soft:
            return why
        sys.exit(f"STOP: {path}: {why}")


def one(rows, what):
    if len(rows) != 1:
        sys.exit(f"STOP: there must be exactly one {what}, there are {len(rows)}")
    return rows[0]


def server(): return one([s for s in call("/api/servers") if s["enabled"]], "DNS server")
def cert(): return one(call("/api/certificates")["certificates"], "certificate")
def zone(): return one([z for z in call("/api/zones") if z["name"] == ZONE], f"zone {ZONE!r}")


def until(what, seconds, f):
    end, last = time.monotonic() + seconds * WAIT, None
    while time.monotonic() < end:
        v = f()
        if v is True:
            print("ok    " + what)
            return
        if v != last:
            print(f"      {v}")
            last = v
        time.sleep(3)
    sys.exit(f"STOP: not within {seconds} s: {what}. Nothing goes on by itself; run `status`, then decide")


def hostline():
    d = call(f"/api/certificates/{cert()['id']}/delivery")
    return d, next((h for h in d["hosts"] if h["server"] == NAME), None)


def status():
    lock = call("/api/encrypted-dns/release-eligibility")
    c = call("/api/certificates")
    print(f"encrypted DNS locked: {lock['locked']}; delivery on: {c['summary']['delivery_enabled']}")
    for a in call("/api/agents"):
        print(f"agent {a['name']}: {a['status']}, {a['version']}, {a['address']}")
    for s in call("/api/servers"):
        man = [k for k in ("manage_upstreams", "manage_filtering", "manage_settings", "manage_clients", "manage_dhcp", "prune", "auto_update") if s.get(k)]
        print(f"server {s['name']}: {s['status']}, web port {s.get('web_port')}, managed: {', '.join(man) or 'nothing'}; {s.get('last_error') or 'no error'}")
        st = s.get("agent_state") or {}
        print(f"  AdGuard Home role: {st.get('state')} {st.get('message') or ''}")
    for z in call("/api/zones"):
        if z["name"] == ZONE:
            for p in call(f"/api/encrypted-dns/zones/{z['id']}")["protocols"]:
                if p.get("enabled"):
                    print(f"  {p['protocol']}: wanted, " + ", ".join(f"{x['name']} {x['state']}" + (f" ({'; '.join(x['detail'])})" if x.get("detail") and x["state"] != "done" else "") for x in p.get("stages", [])))
    for x in c["certificates"]:
        d, h = hostline()
        print(f"certificate generation {x['current']['number']}: {x['current']['leaf_fingerprint']}, until {x['current']['not_after']}")
        if h:
            print(f"  {NAME}: {h['state']} {h.get('reason') or ''}")
            for k in (h.get("report") or {}).get("checks") or []:
                print(f"    {k['protocol']} {k['family']}: {k['result']}")
            for k in (h.get("report") or {}).get("access") or []:
                print(f"    {k['user']} and the key: {k['result']} (expected {k['expected']})")


def token():
    if call("/api/agents") or [s for s in call("/api/servers") if s["enabled"]]:
        sys.exit("STOP: a host is registered already")
    pw = E("S2_PASSWORD") or getpass.getpass("AdGuard Home's existing password on TEST-DNS (not shown): ")
    z = [z for z in call("/api/zones") if z["name"] == ZONE]
    zid = z[0]["id"] if z else call("/api/zones", {"name": ZONE})["id"]
    t = call("/api/provision/tokens", {"name": NAME, "zone_id": zid, "roles": ["adguard"], "method": "bare_metal", "connect_address": V4, "expose_web_ui": False, "prune": False, "auto_update": False, "admin_password": pw})
    print("enrolment token (once, 24 hours):\n" + t["token"])


def record(port):
    s = server()
    call(f"/api/servers/{s['id']}", {"web_port": int(port), "dns_port": 53, "expose_web_ui": False, **({"address6": V6} if V6 else {}), "prune": False, "auto_update": False,
                                      **{k: False for k in ("manage_upstreams", "manage_filtering", "manage_settings", "manage_clients", "manage_dhcp")}}, method="PATCH")
    s = server()
    print(f"ok    {s['name']}: web port {s['web_port']}, web interface on loopback, nothing else managed")


def authorise():
    s, c = server(), cert()
    if s["status"] != "online":
        sys.exit(f"STOP: the host is {s['status']}")
    print("ok    DoT authorised until " + call("/api/encrypted-dns/authorization/dot", {"scope": "test", "days": 7})["expires_at"])
    r = call(f"/api/certificates/{c['id']}/assignments", {"server_id": s["id"], "consumers": ["adguard_tls"]}, soft=True)
    if isinstance(r, str) and "already_authorised" not in r:
        sys.exit("STOP: " + r)
    until("the host has the authorisation", 180, lambda: any(g.get("kind") == "dot" for a in call("/api/agents") for g in ((a.get("info") or {}).get("activation") or [])) or "waiting for the host")


def deliver():
    c, s = cert(), server()
    call(f"/api/certificates/{c['id']}/rollout", {"canary_server_id": s["id"]})

    def f():
        d, h = hostline()
        if d["rollout"]["state"] == "completed" and h["state"] in ("stored", "verified"):
            return True
        return f"{h['state']} {h.get('reason') or ''}; distribution {d['rollout']['state']}"
    until("delivered", 300, f)
    status()


def cutover(name):
    call(f"/api/encrypted-dns/zones/{zone()['id']}/dot", {"enabled": True, "service_hostname": name, "port": 853, "cert_warn_days": 14, "cert_critical_days": 5, "environment": "test"}, method="PUT")
    want = cert()["current"]["leaf_fingerprint"]

    def f():
        _, h = hostline()
        r = h.get("report") or {}
        got = {(k["protocol"], k["family"]): k["result"] for k in r.get("checks") or []}
        if h["state"] == "verified" and h.get("fingerprint") == want and got.get(("dot", "ipv4")) == "served":
            return True
        st = server().get("agent_state") or {}
        return f"certificate {h['state']}, AdGuard Home {st.get('state')} {st.get('message') or ''}"
    until("the host proved what AdGuard Home serves", 400, f)
    status()


def stop():
    c, z, s = cert(), zone(), server()
    p = next(p for p in call(f"/api/encrypted-dns/zones/{z['id']}")["protocols"] if p["protocol"] == "dot")
    if p.get("enabled"):
        call(f"/api/encrypted-dns/zones/{z['id']}/dot", {"enabled": False, "service_hostname": p["service_hostname"], "port": 853, "cert_warn_days": 14, "cert_critical_days": 5, "environment": "test"}, method="PUT")
    d, _ = hostline()
    if (d.get("rollout") or {}).get("state") in ("running", "paused"):
        call(f"/api/certificates/{c['id']}/rollout/cancel", {})
    for a in call(f"/api/certificates/{c['id']}")["assignments"]:
        if not a.get("revoked_at"):
            call(f"/api/certificates/{c['id']}/assignments/{a['id']}", method="DELETE")
    call("/api/encrypted-dns/authorization/dot", method="DELETE")
    print(f"ok    DoT, the authorisation and {s['name']} are taken back in the manager. AdGuard Home still serves the delivered certificate until `dnshost.py back`")


def forget():
    for a in call("/api/agents"):
        call(f"/api/agents/{a['id']}?force=true", method="DELETE")
    for s in call("/api/servers"):
        if isinstance(call(f"/api/servers/{s['id']}", method="DELETE", soft=True), str):      # known fault: a server that ever had a certificate assigned cannot be deleted (500)
            call(f"/api/servers/{s['id']}", {"enabled": False}, method="PATCH")
            print(f"note  {s['name']} stays in the list, switched off and without a host; it goes with this TEST manager's database")
    if call("/api/agents") or [s for s in call("/api/servers") if s["enabled"]]:
        sys.exit("STOP: something is still registered")
    print("ok    the TEST manager has no host any more and contacts none")


STEPS = {f.__name__: f for f in (status, token, record, authorise, deliver, cutover, stop, forget)}
if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in STEPS:
        sys.exit(__doc__)
    T = call("/api/auth/token", {"username": "admin", "password": ENV["ADMIN_PASSWORD"]}, form=True)["access_token"]
    STEPS[sys.argv[1]](*sys.argv[2:])
