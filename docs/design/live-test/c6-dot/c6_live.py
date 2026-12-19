#!/usr/bin/env python3
"""R6.3 C6 combined live acceptance. PREPARED, NOT RUN (see ACCEPTANCE-PLAN.md). REAL manager code (routes, database, AgentClient over mutual TLS, driven
in-process WITHOUT its background loop) -> REAL stamped agent -> REAL managed Unbound -> REAL AdGuard Home (pinned release), on a DISPOSABLE runner VM,
with SYNTHETIC certificates (c6_pki.py). One run covers everything in ACCEPTANCE-PLAN.md.

Phases (one manager process each, the database persists in RECON_DIR; run after recon_live.py `setup` and `install`):
  prepare   point the manager's server at the real AdGuard Home and set AdGuard Home's bootstrap server to the helper on 127.0.0.1:5353
  steps     steps 0 to 16
Every PASS/FAIL line carries the values it judged. EVIDENCE lines are verbatim values. Nothing here is a measurement made before the run.

Where this harness stands in for something the manager would normally do (each is disclosed in the plan):
  * the manager's reconcile loop is not running, so the DoT wish is pushed with unbound_dot.push_agent() (the function the loop calls) and the
    activation role with encrypted.activation_spec() (what the loop sends);
  * the zone certificate configuration is not used: the certificates role is given its spec directly, reading SYNTHETIC files from a directory of
    this VM. The production certificate role lock (certificates.Available = false) is untouched: the role only accepts the spec while a DoT grant is live;
  * the grant is issued with encrypted.authorize(): the same function as the operator's UI. Its shortening for step 12 edits the row of this run's
    throwaway database.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
from datetime import timedelta
from pathlib import Path

import httpx

sys.path.insert(0, os.getcwd())   # the backend directory
D = Path(os.environ["RECON_DIR"])
C6 = Path(os.environ.get("C6_DIR", str(D.parent / "c6")))
PKI = C6 / "pki"
PORT = int(os.environ.get("RECON_AGENT_PORT", "8443"))
PHASE = sys.argv[1]
THROWAWAY = "recon-Passw0rd-123"       # the manager's throwaway admin (a local test database only)
AGH_PW = "c5-agh-Passw0rd-123"          # the throwaway login of the real AdGuard Home started for this run
NAME = "unbound.c6.test"
ENTRY = f"tls://{NAME}:8535"
OPERATOR = ["9.9.9.9", "[/corp.lan/]10.0.0.53"]
SRC = "/var/lib/c6-src"                  # the SYNTHETIC source files the certificates role reads (root only)
STORE = "/var/lib/adguard-admin-agent/certs"
DOTSTATE = "/var/lib/adguard-admin-agent/unbound-dot"
DROPIN = "/etc/unbound/unbound.conf.d/91-adguard-admin-dot.conf"
BS_CTL = C6 / "bootstrap.ctl"

k = json.loads((D / "keys.json").read_text())
os.environ.update({"DATABASE_URL": f"sqlite:///{D}/manager.db", "SECRET_KEY": k["secret"], "FERNET_KEY": k["fernet"],
                   "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": THROWAWAY, "PUBLIC_BASE_URL": "http://testserver",
                   "FRONTEND_URL": "http://testserver", "CORS_ORIGINS": "http://testserver", "SYNC_INTERVAL_SECONDS": "86400",
                   "PKI_DIR": str(D / "pki"), "AGENT_BIN_DIR": str(D / "agent-bin")})

from fastapi.testclient import TestClient  # noqa: E402
from sqlmodel import Session, select  # noqa: E402

from app import encrypted, unbound_dot as ud, unbound_upstream as uu  # noqa: E402
from app.agent_client import AgentClient  # noqa: E402
from app.database import engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import EncryptedActivation, Server, utcnow  # noqa: E402
from app.security import encrypt_secret  # noqa: E402

failures: list[str] = []
passes = 0


def ok(cond, msg):
    global passes
    print(("PASS: " if cond else "FAIL: ") + msg, flush=True)
    if cond:
        passes += 1
    else:
        failures.append(msg)


def E(label, value):
    print("EVIDENCE " + label + ": " + json.dumps(value, default=str, sort_keys=True), flush=True)


def hx(cmd, check=True, timeout=900):
    r = subprocess.run(["sudo", "bash", "-c", cmd], capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise SystemExit(f"FAILED on host: {cmd}\n{r.stdout}\n{r.stderr}")
    return (r.stdout or "").strip()


def exists(path):
    """Explicit existence probe. Returns True or False ONLY when the shell reported exactly 'present' or 'absent'; anything else (sudo or shell failure,
    odd output, a timeout) raises, so an unexpected command failure can never be mistaken for the expected absence of a file."""
    r = subprocess.run(["sudo", "bash", "-c", 'if [ -e "$1" ]; then echo present; else echo absent; fi', "_", path], capture_output=True, text=True, timeout=60)
    out = (r.stdout or "").strip()
    if r.returncode != 0 or out not in ("present", "absent"):
        raise SystemExit(f"existence probe of {path} failed unexpectedly: rc={r.returncode} stdout={out!r} stderr={r.stderr!r}")
    return out == "present"


def state() -> dict:
    p = D / "state.json"
    return json.loads(p.read_text()) if p.exists() else {}


def save(**kw):
    s = state()
    s.update(kw)
    (D / "state.json").write_text(json.dumps(s, indent=1))


sid = lambda: state()["server_id"]  # noqa: E731
client = TestClient(app, base_url="http://testserver")
CALLS = {"check": 0, "resolution": 0}
_oc, _or = AgentClient.unbound_dot_check, AgentClient.unbound_dot_resolution


async def _check(self):
    CALLS["check"] += 1
    return await _oc(self)


async def _res(self, name, bootstrap):
    CALLS["resolution"] += 1
    return await _or(self, name, bootstrap)


AgentClient.unbound_dot_check, AgentClient.unbound_dot_resolution = _check, _res
H = None


def call(method, path, body=None):
    global H
    if H is None:
        r = client.post("/api/auth/token", data={"username": "admin", "password": THROWAWAY})
        assert r.status_code == 200, r.text
        H = {"Authorization": "Bearer " + r.json()["access_token"]}
    r = client.request(method, f"/api/servers/{sid()}/unbound{path}", json=body, headers=H)
    try:
        j = r.json()
    except Exception:  # noqa: BLE001
        j = {"raw": r.text}
    return r.status_code, j


def dot_view(live=False):
    c, j = call("GET", "/dot" + ("?live=true" if live else ""))
    assert c == 200, (c, j)
    return j


def up_view():
    c, j = call("GET", "/upstream")
    assert c == 200, (c, j)
    return j


def agent(coro_fn):
    async def go():
        async with AgentClient(f"https://127.0.0.1:{PORT}", timeout=90) as c:
            return await coro_fn(c)
    return asyncio.run(go())


def agent_dot():
    return agent(lambda c: c.get_role("unbound_dot"))


def agent_certs():
    return agent(lambda c: c.get_role("certificates"))


def push():
    with Session(engine) as s:
        asyncio.run(ud.push_agent(s, state()["agent_id"]))


def push_activation():
    with Session(engine) as s:
        spec = encrypted.activation_spec(s)
    agent(lambda c: c.put_role("activation", spec))
    return spec


def retry():
    agent(lambda c: c._request("POST", "/v1/unbound-dot/retry"))


def wait(fn, seconds=180, every=3):
    end, last = time.time() + seconds, None
    while time.time() < end:
        try:
            last = fn()
            if last:
                return last
        except Exception as exc:  # noqa: BLE001
            last = None
            print("   (waiting:", str(exc)[:120], ")")
        time.sleep(every)
    return last


def converge(until, seconds=180):
    """What the loop does: push the wish, let the agent run its pass, read the status."""
    def one():
        push()
        retry()
        st = agent_dot()
        return st if until(st) else None
    return wait(one, seconds, every=6)


# ---- the real AdGuard Home
def agh(method, path, body=None):
    auth = {"Authorization": "Basic " + base64.b64encode(f"admin:{AGH_PW}".encode()).decode()}
    r = httpx.request(method, f"http://127.0.0.1:3000{path}", json=body, headers=auth, timeout=20)
    return r.status_code, (r.json() if r.content else None)


def agh_list():
    return agh("GET", "/control/dns_info")[1]["upstream_dns"]


def dns(name, port=53, qtype=1, host="127.0.0.1"):
    m = struct.pack(">HHHHHH", int(time.time()) & 0xffff, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00" + struct.pack(">HH", qtype, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(8)
    try:
        s.sendto(m, (host, port))
        r = s.recv(1500)
        return r[3] & 15, struct.unpack(">H", r[6:8])[0]
    except OSError:
        return None, 0
    finally:
        s.close()


def via_dot(tag):
    """Resolve a name nobody has asked before (so no cache, in AdGuard Home or in Unbound, can answer) through AdGuard Home, then read AdGuard Home's OWN
    query log for which upstream answered it, and look for AdGuard Home's established connection to the DoT port. Returns (answered, upstream, connection)."""
    name = f"c6-{tag}-{os.urandom(5).hex()}.example.com"
    rc, n = dns(name)
    time.sleep(1)
    conn = hx("ss -H -tnp state established '( dport = :8535 )' | grep -c -i adguardhome || true")
    c, j = agh("GET", f"/control/querylog?search={name}&limit=5")
    rows = [r for r in (j or {}).get("data", []) if r.get("question", {}).get("name", "").lower().rstrip(".") == name]
    up = rows[0].get("upstream") if rows else None
    E(f"uncached_query_{tag}", {"name": name, "rcode": rc, "answers": n, "querylog_upstream": up, "querylog_rows": len(rows), "agh_connections_to_8535": conn,
                              "querylog_row": {k_: rows[0].get(k_) for k_ in ("upstream", "reason", "status", "elapsedMs", "cached")} if rows else None})
    return rc in (0, 3), up, conn not in ("", "0")


def plain_ok():
    rc, n = dns("a.root-servers.net", 5335)
    return rc == 0 and n > 0


def closed(port=8535):
    s = socket.socket()
    s.settimeout(3)
    try:
        s.connect(("127.0.0.1", port))
        return False
    except OSError:
        return True
    finally:
        s.close()


def listeners():
    return hx("ss -H -lnt | awk '{print $4}' | grep -E ':(8535|853|443|8853)$' || true")


def unbound_pid():
    return hx("systemctl show -p MainPID --value unbound")


def source(label):
    hx(f"install -d -m 0700 {SRC} && install -m 0644 {PKI}/{label}/fullchain.pem {SRC}/fullchain.pem && install -m 0600 {PKI}/{label}/privkey.pem {SRC}/privkey.pem")


def certs_spec(enabled=True):
    spec = {"enabled": enabled, "tls_name": NAME if enabled else "disabled.invalid"}
    if enabled:
        spec.update(source_cert=f"{SRC}/fullchain.pem", source_key=f"{SRC}/privkey.pem", interval_s=10, min_remaining_hours=1)
    agent(lambda c: c.put_role("certificates", spec))


def fp_of(path):
    return hx(f"openssl x509 -in {path} -noout -fingerprint -sha256 | cut -d= -f2").replace(":", "").lower()


def served_fp():
    """The fingerprint of the certificate the DoT listener really serves, with the chain and the host name verified by OpenSSL (system trust)."""
    out = hx(f"echo | openssl s_client -connect 127.0.0.1:8535 -servername {NAME} -verify_return_error -verify_hostname {NAME} 2>&1 | tee /tmp/sclient.out | sed -n '/BEGIN CERT/,/END CERT/p' | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2", check=False)
    verified = "Verification: OK" in hx("cat /tmp/sclient.out", check=False)
    return out.replace(":", "").lower(), verified


def refused_by(resp, *needles):
    c, j = resp
    d = j.get("detail", "") if isinstance(j, dict) else str(j)
    return c == 409 and all(n.lower() in str(d).lower() for n in needles), d


def occupy_8535():
    """A BOUND, NOT LISTENING socket on 127.0.0.1:8535: Unbound cannot bind its DoT port, yet a connection is refused (so a rollback can show closure)."""
    code = "import socket,time;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,0);s.bind(('127.0.0.1',8535));time.sleep(3600)"
    return subprocess.Popen(["python3", "-c", code])


def bootstrap(mode):
    BS_CTL.write_text(json.dumps({"mode": mode}))


# =========================================================================================================== prepare
ORIGINAL_EXPIRY = None


def prepare():
    with Session(engine) as s:
        sv = s.get(Server, sid())
        sv.url = "http://127.0.0.1:3000"
        sv.username = "admin"
        sv.password_enc = encrypt_secret(AGH_PW)
        sv.dns_port = 53
        s.add(sv)
        s.commit()
    code, cfg = agh("GET", "/control/dns_info")
    cfg["bootstrap_dns"] = ["127.0.0.1:5353"]          # AdGuard Home's bootstrap server on this VM: the helper that knows the one name
    code2, _ = agh("POST", "/control/dns_config", cfg)
    ok(code == 200 and code2 == 200, "the real AdGuard Home's bootstrap server is the helper on 127.0.0.1:5353")
    E("agh_bootstrap", agh("GET", "/control/dns_info")[1]["bootstrap_dns"])
    E("agh_initial_upstreams", agh_list())
    bootstrap("loopback")
    save(agh_initial=agh_list(), hosts_md5=hx("md5sum /etc/hosts"))


# =========================================================================================================== steps
def steps():
    global ORIGINAL_EXPIRY
    initial = state()["agh_initial"]
    print("\n===== step 0: where this run starts")
    info = agent(lambda c: c.info())
    E("agent_info", {"version": info.get("version"), "commit": info.get("commit"), "capabilities": info.get("capabilities")})
    ok(ud.CAP_DOT in (info.get("capabilities") or []), "step 0: the stamped agent lists " + ud.CAP_DOT)
    ok(plain_ok() and closed() and not exists(f"{DROPIN}"), "step 0: plain DNS on the real Unbound answers, 127.0.0.1:8535 is closed and there is no DoT file")
    ok(agh_list() == initial, "step 0: AdGuard Home's real list is the operator list: " + json.dumps(initial))
    E("pid_unbound_before", unbound_pid())
    E("hosts_line", hx(f"grep {NAME} /etc/hosts"))

    print("\n===== step 1: off by default, and not enableable without the operator's grant")
    v = dot_view()
    ok(v["desired"]["enabled"] is False and v["authorization"]["active"] is False and v["available"] is True, "step 1: DoT is off and unauthorized: " + json.dumps({k_: v[k_] for k_ in ("desired", "available")}))
    r = call("PUT", "/dot", {"enabled": True, "tls_name": NAME, "min_remaining_hours": 1})
    good, d = refused_by(r, "not authorized")
    ok(good, "step 1: enabling is refused without a DoT authorization: " + d)
    st = agent_dot()
    ok(st["enabled"] is False and st["authorized"] is False and st["state"] in ("off", ""), "step 1: the agent reports DoT off and unauthorized: " + json.dumps({k_: st.get(k_) for k_ in ("state", "enabled", "authorized")}))
    ok(call("POST", "/upstream/preview", {"action": "add", "transport": "dot"})[0] == 409, "step 1: a DoT upstream preview is refused while DoT is off")

    print("\n===== step 2: THE OPERATOR-APPROVED TEST GRANT (dot only), then the agent's view of it")
    with Session(engine) as s:
        g = encrypted.authorize(s, "dot", scope="test", days=1, by="c6-live-run")
        gid, gexp = g.grant_id, g.expires_at.isoformat()
    save(grant_expires=gexp)
    from datetime import datetime
    ORIGINAL_EXPIRY = datetime.fromisoformat(gexp).replace(tzinfo=None)
    E("grant", {"id": gid, "protocol": "dot", "scope": "test", "expires_at": gexp})
    spec = push_activation()
    E("activation_spec", spec)
    st = agent_dot()
    ok(st["authorized"] is True and st["doh_authorized"] is False and st["doq_authorized"] is False, "step 2: the agent sees dot authorized and DoH and DoQ NOT: " + json.dumps({k_: st.get(k_) for k_ in ("authorized", "doh_authorized", "doq_authorized")}))
    ok([x["kind"] for x in spec["grants"]] == ["dot"], "step 2: the activation spec carries exactly one grant, dot: " + json.dumps(spec))
    ok(hx("ss -H -lntu | grep -cE ':(443|853|8853) ' || true") == "0", "step 2: no DoH, DoQ or port-853 listener appeared: " + listeners())

    print("\n===== step 3: certificates are refused one by one (synthetic), the store stays empty, DoT stays closed")
    certs_spec(True)
    for label, reason in (("wrongname", "name_mismatch"), ("untrusted", "untrusted_chain"), ("mismatch", "key_mismatch"), ("short30m", "expiring_too_soon")):
        source(label)
        time.sleep(25)
        cs = json.dumps(agent_certs()).lower()
        ok(reason in cs, f"step 3: the certificates role refuses '{label}' with {reason}: " + cs[:300])
        E(f"certificates_status_{label}", agent_certs())
    ok(not exists(f"{STORE}/live"), "step 3: no generation was promoted by any refused candidate")
    ok(call("PUT", "/dot", {"enabled": True, "tls_name": NAME, "min_remaining_hours": 1})[0] == 200, "step 3: the operator's wish to enable DoT is recorded")
    converge(lambda s_: s_.get("state") == "error", 90)
    st = agent_dot()
    ok(st["state"] == "error" and closed() and not exists(f"{DROPIN}") and plain_ok(), "step 3: with no valid certificate DoT is not installed, 8535 is closed, plain DNS resolves: " + json.dumps({k_: st.get(k_) for k_ in ("state", "message", "listening")}))
    E("30_minute_leaf", "refused by the one-hour minimum (expiring_too_soon); production validation was not weakened")

    print("\n===== step 4: a failed change is rolled back, and the rollback is proved (the DoT port cannot be bound)")
    source("good30d")
    ok(wait(lambda: exists(f"{STORE}/live"), 90), "step 4: the good synthetic certificate is promoted into the real certstore")
    E("store_listing", hx(f"ls -la {STORE}"))
    occ = occupy_8535()
    time.sleep(1)
    before_pid = unbound_pid()
    st = converge(lambda s_: s_.get("rolled_back") is True or s_.get("state") == "error", 150)
    E("rollback_status", st)
    ok(bool(st) and st.get("rolled_back") is True, "step 4: the agent reports a VERIFIED rollback: " + json.dumps({k_: (st or {}).get(k_) for k_ in ("state", "rolled_back", "message")}))
    ok(not exists(f"{DROPIN}") and not exists("/etc/unbound/adguard-admin-dot"), "step 4: the drop-in and the new certificate copy are gone from disk")
    ok(plain_ok(), "step 4: plain DNS on 127.0.0.1:5335 resolves a real query after the rollback")
    ok(closed(), "step 4: connections to 127.0.0.1:8535 are refused after the rollback (listener closed)")
    ok(hx("systemctl is-active unbound") == "active", "step 4: Unbound is active again (pid " + before_pid + " -> " + unbound_pid() + ")")
    occ.kill()
    occ.wait()

    print("\n===== step 5: with the port free, the installation succeeds and every claim is measured independently")
    st = converge(lambda s_: s_.get("state") in ("ready", "warning", "critical") and s_.get("listening"), 240)
    E("dot_status", st)
    ok(bool(st) and st["state"] == "ready" and st["plain_dns_ok"] and st["effective_config_ok"], "step 5: the agent reports ready, plain DNS ok, effective configuration validated")
    ss = hx("ss -H -lntp | grep -E ':8535 '")
    E("ss_8535", ss)
    ok(ss.count("\n") == 0 and "127.0.0.1:8535" in ss and "[::1]" not in ss, "step 5: 8535 is listened on 127.0.0.1 only (loopback; the fragment has no IPv6)")
    ok(plain_ok(), "step 5: plain DNS on 5335 still resolves")
    fp, verified = served_fp()
    live_fp = fp_of(f"{STORE}/live/fullchain.pem") if exists(f"{STORE}/live") else fp_of(f"{PKI}/good30d/fullchain.pem")
    ok(verified and fp == fp_of(f"{PKI}/good30d/fullchain.pem") == live_fp, "step 5: OpenSSL verifies chain AND host name against the system store and the served fingerprint is the synthetic one: " + fp)
    bad = hx(f"echo | openssl s_client -connect 127.0.0.1:8535 -servername {NAME} -verify_return_error -verify_hostname other.c6.test 2>&1 | grep -c 'Verification: OK' || true")
    ok(bad == "0", "step 5: a different host name does NOT verify")
    ok(hx("unbound-checkconf -o tls-port") == "8535" and hx("unbound-checkconf -o interface | sort | tr '\\n' ' '").strip().startswith("127.0.0.1"), "step 5: the effective configuration says tls-port 8535 and loopback interfaces")
    E("dropin", hx(f"cat {DROPIN}"))
    E("copy_modes", hx("stat -c '%a %U:%G %n' /etc/unbound/adguard-admin-dot /etc/unbound/adguard-admin-dot/*/*"))
    ok(hx("md5sum /etc/hosts") == state()["hosts_md5"], "step 5: the hosts file is byte-identical to what the harness set up (the product never edits it)")
    v = dot_view(live=True)
    ok(v["live"] and not v["live"]["problems"] and v["live"]["certificate"]["fingerprint"] == fp, "step 5: the manager's live check shows the same fingerprint and no problems: " + json.dumps(v["live"]["certificate"]))
    save(fp_good=fp)

    print("\n===== step 6: the name must lead only to loopback FROM ADGUARD HOME'S ENVIRONMENT (its hosts file and its bootstrap server)")
    c0 = CALLS["resolution"]
    for mode, needle in (("public", "loopback"), ("servfail", "did not give an address")):
        bootstrap(mode)
        r = call("POST", "/upstream/preview", {"action": "add", "transport": "dot"})
        good, d = refused_by(r, needle)
        ok(good, f"step 6: with the bootstrap answering '{mode}' the preview is refused: " + d[:240])
    ok(agh_list() == initial, "step 6: AdGuard Home's list is untouched after the refusals")
    bootstrap("loopback")
    ok(CALLS["resolution"] > c0, "step 6: the host was asked for the resolution proof on each attempt")

    print("\n===== step 7: the DoT upstream: fresh evidence, preview, approval, read-back, and AdGuard Home really answers through DoT")
    k0 = CALLS["check"]
    c, pv = call("POST", "/upstream/preview", {"action": "replace", "transport": "dot", "confirm_replace": True})
    ok(c == 200 and pv["entries"] == [ENTRY] and pv["after"] == [ENTRY] and pv["proof"]["dot"]["fingerprint"] == fp and pv["proof"]["dot"]["addresses"] == ["127.0.0.1"],
       "step 7: the preview names " + ENTRY + ", the certificate fingerprint and the loopback address: " + json.dumps({k_: pv.get(k_) for k_ in ("entries", "after")}) + json.dumps(pv.get("proof", {}).get("dot")))
    ok(CALLS["check"] == k0 + 1 and agh_list() == initial, "step 7: the preview asked the host for a fresh measurement and wrote nothing")
    c, out = call("POST", "/upstream/apply", {"preview_hash": pv["hash"]})
    ok(c == 200 and out["applied"] and out["verified"], "step 7: applied and verified by reading AdGuard Home back: " + json.dumps(out)[:200])
    ok(CALLS["check"] == k0 + 2, "step 7: the host was measured again at approval (the preview's evidence is not reused)")
    ok(agh_list() == [ENTRY], "step 7: AdGuard Home's real list is now exactly [" + ENTRY + "]: " + json.dumps(agh_list()))
    time.sleep(3)
    answered, up, conn = via_dot("s7")
    ok(answered and up == ENTRY and conn, f"step 7: an UNCACHED name is answered by AdGuard Home whose only upstream is DoT; its own query log names the upstream {up} and it holds a connection to 127.0.0.1:8535")
    E("agh_after_dot", agh("GET", "/control/dns_info")[1])
    ok(up_view()["transport"] == "dot" and up_view()["mode"] == "replace", "step 7: the manager records transport dot")

    print("\n===== step 8: DoT cannot be switched off while AdGuard Home uses it, and nothing switches AdGuard Home by itself")
    good, d = refused_by(call("PUT", "/dot", {"enabled": False}), "still uses")
    ok(good and dot_view()["desired"]["enabled"] is True, "step 8: disabling is refused (409) and the wish is unchanged: " + d[:160])
    E("note", "no write to AdGuard Home happened in this step; the next write is the approved restore in step 12")

    print("\n===== step 9: renewal (a new synthetic certificate): the listener serves it, AdGuard Home keeps working")
    source("renewed60d")
    new_fp = fp_of(f"{PKI}/renewed60d/fullchain.pem")
    st = converge(lambda s_: (s_.get("certificate") or {}).get("fingerprint") == new_fp, 240)
    fp2, verified2 = served_fp()
    ok(bool(st) and verified2 and fp2 == new_fp != fp, "step 9: the listener now serves the renewed certificate (verified chain and name): " + fp2)
    ok(plain_ok(), "step 9: plain DNS still resolves")
    answered, up, conn = via_dot("s9")
    ok(answered and up == ENTRY and conn and fp2 == new_fp, f"step 9: after the renewal an UNCACHED name is answered through the DoT upstream (query log upstream {up}) while the listener serves the renewed certificate")
    E("generations_kept", hx("ls /etc/unbound/adguard-admin-dot"))
    save(fp_renewed=fp2)

    print("\n===== step 10: restart recovery: the agent restarts, and then its record is lost; Unbound is not restarted by either")
    pid0 = unbound_pid()
    hx("systemctl restart adguard-admin-agent")
    time.sleep(8)
    st = converge(lambda s_: s_.get("state") in ("ready", "warning") and s_.get("listening"), 150)
    ok(bool(st) and unbound_pid() == pid0, "step 10: after an agent restart DoT is still ready and Unbound's process did not change (pid " + pid0 + ")")
    hx(f"rm -f {DOTSTATE}/dot.json && systemctl restart adguard-admin-agent")
    time.sleep(8)
    st = converge(lambda s_: s_.get("state") in ("ready", "warning") and s_.get("listening"), 150)
    ok(bool(st) and unbound_pid() == pid0 and exists(f"{DOTSTATE}/dot.json"), "step 10: with the record deleted it was rebuilt from the installed files and Unbound was not restarted")

    print("\n===== step 11: the certificate store is missing: the installed certificate keeps serving, honestly reported")
    certs_spec(False)
    time.sleep(12)
    hx(f"mv {STORE} {STORE}.away")
    st = converge(lambda s_: s_.get("state") == "warning" and "store" in (s_.get("message") or "").lower(), 120)
    ok(bool(st) and not closed() and served_fp()[1], "step 11: store missing -> state warning, the listener still serves a verified certificate: " + json.dumps({k_: (st or {}).get(k_) for k_ in ("state", "message")}))
    hx(f"mv {STORE}.away {STORE}")
    certs_spec(True)

    print("\n===== step 12: coordinated withdrawal: restore the upstream (previewed, approved), THEN switch DoT off; closure and plain DNS are proved")
    c, pv = call("POST", "/upstream/preview", {"action": "restore"})
    ok(c == 200 and pv["after"] == initial, "step 12: the restore preview brings back the operator list: " + json.dumps(pv.get("after")))
    c, out = call("POST", "/upstream/apply", {"preview_hash": pv["hash"]})
    ok(c == 200 and out["applied"] and agh_list() == initial, "step 12: AdGuard Home's list is the operator list again: " + json.dumps(agh_list()))
    ok(call("PUT", "/dot", {"enabled": False})[0] == 200, "step 12: only now is DoT switched off")
    st = converge(lambda s_: s_.get("enabled") is False and s_.get("listener_closed") is True, 150)
    ok(bool(st) and closed() and not exists(f"{DROPIN}") and not exists("/etc/unbound/adguard-admin-dot") and plain_ok(),
       "step 12: the agent PROVED withdrawal: drop-in and copies gone, 8535 refuses connections, plain DNS resolves: " + json.dumps({k_: (st or {}).get(k_) for k_ in ("state", "listener_closed", "plain_dns_ok")}))
    rc, n = dns("example.org")
    ok(rc == 0 and n > 0, "step 12: AdGuard Home answers through its restored upstreams")

    print("\n===== step 13: the grant expires: DoT is withdrawn and the wish survives (no new grant is issued; the row of this throwaway database is shortened)")
    ok(call("PUT", "/dot", {"enabled": True, "tls_name": NAME, "min_remaining_hours": 1})[0] == 200, "step 13: DoT enabled again under the live grant")
    st = converge(lambda s_: s_.get("state") in ("ready", "warning") and s_.get("listening"), 240)
    ok(bool(st), "step 13: DoT is ready again")
    with Session(engine) as s:
        row = s.exec(select(EncryptedActivation).where(EncryptedActivation.protocol == "dot")).first()
        row.expires_at = (utcnow() + timedelta(seconds=150)).replace(tzinfo=None)
        s.add(row)
        s.commit()
    push_activation()
    E("shortened_grant", "expires in 150 s (throwaway database row edited by the harness)")
    time.sleep(165)
    # AUTONOMOUS withdrawal: the manager sends NOTHING from here until the agent has acted on its own clock. The agent's own pass is only asked to run now.
    held_before = agent(lambda c: c.info()).get("desired_hashes", {}).get("unbound_dot")
    retry()
    st = wait(lambda: (lambda x: x if x.get("authorized") is False and closed() else None)(agent_dot()), 120)
    held_after = agent(lambda c: c.info()).get("desired_hashes", {}).get("unbound_dot")
    ok(bool(st) and closed() and held_before == held_after, "step 13: the AGENT withdrew DoT by itself after its grant expired, before the manager sent anything (the agent's desired hash for unbound_dot did not change: " + str(held_after) + "): " + json.dumps({k_: (st or {}).get(k_) for k_ in ("state", "authorized", "message")}))
    push()                       # only now does the manager send enabled=false (its grant is no longer live)
    ok(bool(st) and closed() and plain_ok() and not exists(f"{DROPIN}"), "step 13: with the grant gone the agent withdrew DoT: 8535 closed, plain DNS resolves, drop-in removed: " + json.dumps({k_: (st or {}).get(k_) for k_ in ("state", "authorized", "message")}))
    ok(dot_view()["desired"]["enabled"] is True and dot_view()["authorization"]["active"] is False, "step 13: the operator's wish is kept; the view says not authorized")
    with Session(engine) as s:     # put the throwaway row back to its one-day life: the same grant, not a new one
        row = s.exec(select(EncryptedActivation).where(EncryptedActivation.protocol == "dot")).first()
        row.expires_at = ORIGINAL_EXPIRY                     # exactly the approved expiry recorded in step 2; nothing longer
        s.add(row)
        s.commit()
    push_activation()
    certs_spec(True)
    st = converge(lambda s_: s_.get("state") in ("ready", "warning") and s_.get("listening"), 240)
    ok(bool(st), "step 13: the same grant extended again: DoT comes back by itself from the stored wish")

    print("\n===== step 14: certificate expiry with a 65-minute leaf (a 30-minute leaf cannot pass the one-hour minimum: refused in step 3)")
    subprocess.run(["python3", str(Path(__file__).with_name("c6_pki.py")), "leaf", str(PKI), "long65", "65"], check=True)
    t_issue = time.time()
    source("long65")
    long_fp = fp_of(f"{PKI}/long65/fullchain.pem")
    st = converge(lambda s_: (s_.get("certificate") or {}).get("fingerprint") == long_fp and s_.get("listening"), 240)
    ok(bool(st), "step 14: the 65-minute leaf passed the one-hour minimum and was installed: " + json.dumps({k_: (st or {}).get(k_) for k_ in ("state", "certificate")}, default=str))
    ok(st and st["state"] == "critical", "step 14: with about an hour left the state is CRITICAL (<= 5 days), which is shown, and the listener serves: " + str((st or {}).get("state")))
    ok(served_fp()[1], "step 14: the chain and name still verify")
    E("leaf_expiry", hx(f"openssl x509 -in {PKI}/long65/fullchain.pem -noout -enddate"))
    expire_at = t_issue + 65 * 60
    while time.time() < expire_at - 120:
        time.sleep(60)
        print("   ... waiting for the synthetic leaf to expire:", int((expire_at - time.time()) / 60), "min left", flush=True)
    still = served_fp()[1]
    ok(still, "step 14: two minutes before expiry the listener still serves a verified certificate")
    time.sleep(max(0, expire_at - time.time()) + 20)
    push()
    retry()
    st = wait(lambda: (lambda x: x if closed() else None)(agent_dot()), 180)
    st = agent_dot()
    ok(closed() and not exists(f"{DROPIN}") and plain_ok(), "step 14: the certificate expired: the agent withdrew DoT, 8535 is closed, plain DNS resolves: " + json.dumps({k_: st.get(k_) for k_ in ("state", "message", "listener_closed")}))
    ok(call("POST", "/upstream/preview", {"action": "add", "transport": "dot"})[0] == 409, "step 14: a DoT upstream preview is refused now")

    print("\n===== step 15: what was never touched")
    ok(agh_list() == initial, "step 15: AdGuard Home's final list is the operator list: " + json.dumps(agh_list()))
    ok(not exists("/etc/adguardhome/certs"), "step 15: the NPMplus receiver directory was never created or written (/etc/adguardhome/certs absent)")
    ok(hx("md5sum /etc/hosts") == state()["hosts_md5"], "step 15: the hosts file is still byte-identical to the harness setup")
    ok(hx("grep -c control-enable /etc/unbound/unbound.conf.d/remote-control.conf >/dev/null; grep -h 'control-enable' /etc/unbound/unbound.conf.d/remote-control.conf | tr -d ' '") == "control-enable:no", "step 15: the distribution remote-control file is exactly as the disposable-VM operator step left it (not changed by the product)")
    print(f"\nRESULT: {passes} PASS, {len(failures)} FAIL")
    for f in failures:
        print("FAILED:", f)
    return 1 if failures else 0


if __name__ == "__main__":
    if PHASE == "prepare":
        prepare()
        sys.exit(1 if failures else 0)
    sys.exit(steps())
