"""Runs INSIDE the TEST manager's container; signs in with the password from its own settings and checks TLS strictly.

    docker exec -i aa-npmplus-test python - status < manager.py       what is stored and what is off; changes nothing
    docker exec -i aa-npmplus-test python - source < manager.py       makes the import source and shows its token ONCE
"""
import json
import sqlite3
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE = "https://127.0.0.1:8443"
CTX = ssl.create_default_context(cafile="/tls/ca.pem")
ENV = dict(line.rstrip("\n").split("=", 1) for line in open("/app/.env") if "=" in line)
SYNC, NAMES = "10.0.10.115/32", ["*.fournine.cloud", "fournine.cloud"]


def call(path, body=None, form=False, token=None):
    data = None if body is None else (urllib.parse.urlencode(body) if form else json.dumps(body)).encode()
    h = {"content-type": "application/x-www-form-urlencoded" if form else "application/json", **({"authorization": "Bearer " + token} if token else {})}
    try:
        return json.load(urllib.request.urlopen(urllib.request.Request(BASE + path, data, h), context=CTX, timeout=20))
    except urllib.error.HTTPError as e:
        sys.exit(f"STOP: {path}: {e.code} {e.read()[:200].decode(errors='replace')}")


T = call("/api/auth/token", {"username": "admin", "password": ENV["ADMIN_PASSWORD"]}, form=True)["access_token"]
sources = call("/api/certificates/sources", token=T)
if sys.argv[1:] == ["source"]:
    if sources:
        sys.exit("STOP: there is an import source already; nothing was changed")
    s = call("/api/certificates/sources", {"name": "npmplus", "ip_allow": [SYNC], "name_allow": NAMES, "warn_days": 14, "critical_days": 5}, token=T)
    print(f"source number {s['id']}, from {s['ip_allow']}, names {s['name_allow']}\ntoken (shown once):\n{s['token']}")
elif sys.argv[1:] == ["status"]:
    c, servers, agents = call("/api/certificates", token=T), call("/api/servers", token=T), call("/api/agents", token=T)
    lock = call("/api/encrypted-dns/release-eligibility", token=T)
    bad = []

    def row(what, value, want):
        print(f"{'ok  ' if value == want else 'STOP'}  {what}: {value}")
        if value != want:
            bad.append(what)
    row("encrypted DNS locked", lock["locked"], True)
    row("certificate delivery on", c["summary"]["delivery_enabled"], False)
    row("DNS servers registered", len(servers), 0)
    row("agents registered", len(agents), 0)
    for s in sources:
        i = s["importer"]
        print(f"      source {s['id']} {s['name']}: from {s['ip_allow']}, names {s['name_allow']}; last result {s['last_result']}; importer {i['state']} {i['reason'] or ''} {i['seen_at'] or ''}")
    for x in c["certificates"]:
        g = x["current"]
        print(f"      certificate {x['id']}: generation {g['number']} of {x['generations_total']}, until {g['not_after']}, authorised hosts {x['assignments_active']}\n      sha256 {g['leaf_fingerprint']}")
    print(f"      certificates stored: {len(c['certificates'])}")
    q = sqlite3.connect(":memory:")
    opt = {r[0] for r in q.execute("PRAGMA compile_options")}
    fn, mod = {r[0] for r in q.execute("SELECT name FROM pragma_function_list")}, {r[0] for r in q.execute("SELECT name FROM pragma_module_list")}
    print(f"      SQLite {sqlite3.sqlite_version}; built with " + (", ".join(o for o in ("ENABLE_FTS5", "ENABLE_RBU", "ENABLE_SESSION", "ENABLE_SORTER_REFERENCES") if o in opt) or "none of the four options")
          + "; add-ons present: " + (", ".join(sorted((fn | mod) & {"decimal", "regexp", "ieee754", "zipfile", "expert", "diskused", "page_is_used"})) or "none"))
    sys.exit("STOP: " + ", ".join(bad) if bad else 0)
else:
    sys.exit("status or source")
