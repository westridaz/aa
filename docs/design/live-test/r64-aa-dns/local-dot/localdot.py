"""R6.4.4 on AA-DNS: AdGuard Home asks the local Unbound over DoT. Runs in the manager's container, next to /aa.py, which it uses. Nothing is copied into it.

    docker exec -i aa-r64 python - STEP < localdot.py

  status            reads: authorisation, listener, certificate, trust, the list AdGuard Home asks
  listen            Unbound also answers DoT on loopback, port 8535, with a key made on AA-DNS. Unbound restarts once. AdGuard Home is not switched
  trust-plan        what would make AdGuard Home trust the private CA; changes nothing
  trust-apply HASH  does exactly that: AdGuard Home restarts once
  to-dot            AdGuard Home asks tls://NAME:8535 only. The list from before Unbound is in place for some seconds in between
  to-plain          AdGuard Home asks 127.0.0.1:5335 only, in the same way
  untrust-plan      what would take the trust back; changes nothing
  untrust-apply H   does exactly that: AdGuard Home restarts once
  listen-off        the DoT listener and Unbound's copy of its certificate and key are taken away; Unbound restarts once
"""
import os
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.environ.get("AA_LIB", "/"))
import aa  # noqa: E402

PLAIN = ["127.0.0.1:5335"]
_open = urllib.request.urlopen
urllib.request.urlopen = lambda *a, **k: _open(*a, **{**k, "timeout": 420})      # the trust step may take minutes; everything else ends sooner


def stop(t): sys.exit("STOP: " + t)
def dot(live=True): return aa.call(aa.ub("/dot?live=true" if live else "/dot"))
def up(): return aa.call(aa.ub("/upstream"))
def entry(d): return f"tls://{d['desired']['tls_name']}:8535"


def asks():
    a = up()["adguard"]
    if a["upstreams"] is None or a.get("file"):
        stop(f"AdGuard Home's list cannot be read: {a}")
    return a["upstreams"]


def authorised(days):
    a = dot(False)["authorization"]
    end = a["expires_at"] and datetime.fromisoformat(a["expires_at"].replace("Z", "+00:00"))
    if not a["active"] or end < datetime.now(timezone.utc) + timedelta(days=days):
        stop(f"the DoT authorisation must last at least {days} more days; it ends {a['expires_at']}. When it ends Unbound's DoT listener is taken away")


def status():
    d, u = dot(), up()
    a, l = d["authorization"], d["live"] or {}
    print(f"authorisation: {'until ' + a['expires_at'] if a['active'] else 'NONE'}")
    print(f"listener: wanted {d['desired']['enabled']}, name {d['desired']['tls_name'] or d['suggested_name']}; state {l.get('state')}, verified {l.get('listening')}, closed {l.get('listener_closed')}; plain DNS {l.get('plain_dns_ok')} {d['live_error'] or ''}")
    i, t = l.get("identity") or {}, l.get("trust") or {}
    print(f"own certificate: {i.get('state')}, {i.get('name')}, sha256 {i.get('fingerprint')}, until {i.get('not_after')}\n  its CA: {i.get('ca_fingerprint')}")
    print(f"AdGuard Home trusts the CA: installed {t.get('installed')}, active {t.get('active')}, CA {t.get('ca_fingerprint')}; last change {(t.get('last') or {}).get('action')} {(t.get('last') or {}).get('outcome')} {(t.get('last') or {}).get('reason') or ''}")
    print(f"AdGuard Home asks: {', '.join(u['adguard']['upstreams'] or [])}  (kept from before Unbound: {', '.join(u['previous'] or [])})")
    for p in l.get("problems") or []:
        print("PROBLEM " + p)
    for o in u["observations"]:
        print("note  " + o["text"])


def listen():
    authorised(3)
    if asks() != PLAIN:
        stop(f"AdGuard Home should ask {PLAIN} now, it asks {asks()}")
    name = dot(False)["suggested_name"]
    print(f"name: {name}")
    aa.call(aa.ub("/dot"), {"enabled": True, "tls_name": name}, method="PUT")

    def f():
        l = dot()["live"] or {}
        return True if l.get("listening") and l.get("state") == "ready" and l.get("tls_name") == name and l.get("plain_dns_ok") else f"{l.get('state')} {l.get('message') or ''}"
    aa.until("the listener answers with its own verified certificate; plain DNS too", 300, f)
    status()


def plan(action):
    p = aa.call(aa.ub("/dot/trust/preview"), {"action": action})
    print(f"file: {p['file']}\n--- before\n{p['before'] or '(none)'}\n--- after\n{p['after'] or '(none)'}\nCA {p['ca_fingerprint']}, only for {p['namespace']}\n{p['restart']}")
    for r in p["refusals"]:
        print("REFUSED " + r)
    if p["refusals"]:
        sys.exit(1)
    print("hash:\n" + p["hash"])


def apply(action, h):
    r = aa.call(aa.ub("/dot/trust/apply"), {"action": action, "hash": h, "approve_restart": True})
    print(f"{r['outcome']} {r['reason']}")
    if r["outcome"] != "done":
        stop("rolled_back: the old state is back and proved. Anything else: check DNS on AA-DNS now")
    if action == "install":
        aa.until("the running AdGuard Home has the CA", 60, lambda: bool((dot()["live"] or {}).get("trust", {}).get("active")) or "not yet")


def change(body, seconds):
    """Preview, then exactly that. Evidence may be a few seconds away, and a preview changes nothing, so it is asked again. Returns the reason when it did not work."""
    end = time.monotonic() + seconds * aa.WAIT
    while True:
        p = aa.call(aa.ub("/upstream/preview"), body, soft=True)
        if not isinstance(p, str):
            r = aa.call(aa.ub("/upstream/apply"), {"preview_hash": p["hash"]}, soft=True)
            if not isinstance(r, str):
                print("      AdGuard Home asks: " + ", ".join(p["after"]), flush=True)
                return None
            p = r
        if time.monotonic() > end:
            return p
        time.sleep(3)


PLAINBODY = {"action": "replace", "port": 5335, "ipv6": False, "confirm_replace": True, "transport": "plain"}


def switch(body, now, then):
    u = up()
    if u["adguard"]["upstreams"] != now or u["mode"] != "replace" or not u["previous"]:
        stop(f"expected {now}, set by this manager; found {u['adguard']['upstreams']}, {u['mode']}. Nothing was changed")
    print(f"      in between AdGuard Home asks: {', '.join(u['previous'])}")
    why = change({"action": "restore"}, 30)
    if why:
        stop(f"{why}\nIt asks: {', '.join(asks())}")
    t = time.monotonic()
    why = change(body, 120)
    if why:
        print(f"      it did not work: {why}")
        if body is not PLAINBODY and (again := change(PLAINBODY, 120)):
            print(f"      and plain neither: {again}")
        stop(f"AdGuard Home asks: {', '.join(asks())}")
    if asks() != then:
        stop(f"AdGuard Home asks {asks()}")
    print(f"ok    AdGuard Home asks {then[0]} only; {time.monotonic() - t:.0f} s in between")


def to_dot():
    authorised(3)
    d = dot()
    l = d["live"] or {}
    if not l.get("listening") or not (l.get("trust") or {}).get("active") or l.get("problems"):
        stop(f"not ready: verified {l.get('listening')}, trust {l.get('trust')}, {l.get('problems')}. Nothing was changed")
    switch({"action": "replace", "confirm_replace": True, "transport": "dot"}, PLAIN, [entry(d)])


def to_plain(): switch(PLAINBODY, [entry(dot(False))], PLAIN)


def listen_off():
    if asks() != PLAIN:
        stop("AdGuard Home does not ask plain Unbound now; first `to-plain`")
    aa.call(aa.ub("/dot"), {"enabled": False}, method="PUT")

    def f():
        l = dot()["live"] or {}
        return True if l.get("listener_closed") and not l.get("listening") else f"{l.get('state')} {l.get('message') or ''}"
    aa.until("the listener is gone; localcheck.py measures the rest", 300, f)


STEPS = {"status": status, "listen": listen, "trust-plan": lambda: plan("install"), "trust-apply": lambda h: apply("install", h), "to-dot": to_dot, "to-plain": to_plain,
         "untrust-plan": lambda: plan("remove"), "untrust-apply": lambda h: apply("remove", h), "listen-off": listen_off}
if len(sys.argv) < 2 or sys.argv[1] not in STEPS:
    sys.exit(__doc__)
aa.T = aa.call("/api/auth/token", {"username": "admin", "password": aa.ENV["ADMIN_PASSWORD"]}, form=True)["access_token"]
STEPS[sys.argv[1]](*sys.argv[2:])
