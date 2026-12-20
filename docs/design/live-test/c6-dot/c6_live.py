#!/usr/bin/env python3
"""R6.3 C6 combined live acceptance (see ACCEPTANCE-PLAN.md and ATTEMPTS.md). REAL manager code (routes, database, AgentClient over mutual TLS, driven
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

import c6_helpers as ch  # noqa: E402  (this directory is on sys.path as the script's own directory)

R = ch.Report()
ok = R.ok                      # PASS/FAIL accounting
E = R.evidence                 # verbatim measurements only; a sentence that asserts something goes through R.claim(passed, ...)
failures = R.failures


def hx(cmd, check=True, timeout=900):
    r = subprocess.run(["sudo", "bash", "-c", cmd], capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise SystemExit(f"FAILED on host: {cmd}\n{r.stdout}\n{r.stderr}")
    return (r.stdout or "").strip()


def _sudo(argv):
    r = subprocess.run(["sudo"] + argv, capture_output=True, text=True, timeout=60)
    return r.returncode, r.stdout, r.stderr


def exists(path):
    return ch.exists_probe(_sudo, path)


def sh(cmd, timeout=120):
    """A host command whose exit status is NOT an error (systemctl is-active, grep -c, ...): (rc, stdout)."""
    r = subprocess.run(["sudo", "bash", "-c", cmd], capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout or "").strip()


def agent_journal():
    return hx("journalctl -u adguard-admin-agent -o short-unix --no-pager --since -20min", timeout=60)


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
SENT = {"n": 0}                    # every non-GET request this harness's manager side makes to the agent
_orq = AgentClient._request


async def _counting_request(self, method, path, *a, **kw):
    if str(method).upper() != "GET":
        SENT["n"] += 1
    return await _orq(self, method, path, *a, **kw)


AgentClient._request = _counting_request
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


def trig():
    """What the manager's loop does: send the wish (only if it differs), and ask the agent for one attempt now."""
    push()
    retry()


def converge(until, seconds=240):
    """Trigger, then poll the agent's status until `until` holds (bounded). The trigger is repeated at most once a minute."""
    return ch.drive(until, agent_dot, trig, seconds, 60, log=print)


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


def dot_sockets():
    return hx("ss -H -tan state all '( dport = :8535 )' || true")


def via_dot(tag, timeout=60):
    """Ask AdGuard Home for a name nobody has asked before (so neither its cache nor Unbound's can answer), then read AdGuard Home's OWN query log for the
    upstream it forwarded THAT name to, and look for its connection to the DoT port. Each attempt uses a new name. Bounded polling, no fixed sleep.
    Returns the last attempt's dict: {name, rcode, answers, forwarded, connection, ok}."""
    last = {}

    def one():
        name = f"c6-{tag}-{os.urandom(5).hex()}.example.com"
        before = ch.parse_ss_sockets(dot_sockets())
        rc, n = dns(name)
        rows = []
        for _ in range(5):
            c, j = agh("GET", f"/control/querylog?search={name}&limit=5")
            rows = (j or {}).get("data", []) if c == 200 else []
            if any((r.get("question") or {}).get("name", "").lower().rstrip(".") == name for r in rows):
                break
            time.sleep(0.5)
        fwd = ch.forwarded_via(rows, name, ENTRY)
        conn = ch.new_connection_seen(before, dot_sockets())
        last.clear()
        last.update(name=name, rcode=rc, answers=n, forwarded=fwd, connection=conn, ok=rc in (0, 3) and fwd["ok"] and conn)
        return last["ok"]

    ch.poll(one, timeout, 2.0, log=print)
    E(f"uncached_query_{tag}", last)
    return last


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
    return agent(lambda c: c.put_role("certificates", spec))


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
# Every step is a function. A step that crashes (an unexpected host failure, an unreachable agent) is recorded as a FAIL with the exception and the run
# CONTINUES with the next step, whose own first checks will say what it found. Nothing is skipped to reach a passing result, and no criterion is relaxed.
PROBLEMS = {}


def journal_text():
    return agent_journal()


def port_held():
    """True if 127.0.0.1:8535 cannot be bound the way Unbound binds it (SO_REUSEADDR set): the occupant really holds it."""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("127.0.0.1", 8535))
        return False
    except OSError:
        return True
    finally:
        s.close()


def unbound_active(timeout=90):
    return ch.wait_active(lambda cmd: sh(cmd), "unbound", timeout)


def step0():
    initial = state()["agh_initial"]
    print("\n===== step 0: where this run starts")
    info = agent(lambda c: c.info())
    E("agent_info", {"version": info.get("version"), "commit": info.get("commit"), "capabilities": info.get("capabilities")})
    ok(ud.CAP_DOT in (info.get("capabilities") or []), "step 0: the stamped agent lists " + ud.CAP_DOT)
    ok(plain_ok() and closed() and not exists(DROPIN), "step 0: plain DNS on the real Unbound answers, 127.0.0.1:8535 is closed and there is no DoT file")
    ok(agh_list() == initial, "step 0: AdGuard Home's real list is the operator list: " + json.dumps(initial))
    E("pid_unbound_before", unbound_pid())
    E("hosts_line", hx(f"grep {NAME} /etc/hosts"))


def step1():
    print("\n===== step 1: off by default, and not enableable without the operator's grant")
    v = dot_view()
    ok(v["desired"]["enabled"] is False and v["authorization"]["active"] is False and v["available"] is True, "step 1: DoT is off and unauthorized: " + json.dumps({k_: v[k_] for k_ in ("desired", "available")}))
    r = call("PUT", "/dot", {"enabled": True, "tls_name": NAME, "min_remaining_hours": 1})
    good, d = refused_by(r, "not authorized")
    ok(good, "step 1: enabling is refused without a DoT authorization: " + d)
    st = agent_dot()
    ok(st["enabled"] is False and st["authorized"] is False and st["state"] in ("off", ""), "step 1: the agent reports DoT off and unauthorized: " + json.dumps({k_: st.get(k_) for k_ in ("state", "enabled", "authorized")}))
    ok(call("POST", "/upstream/preview", {"action": "add", "transport": "dot"})[0] == 409, "step 1: a DoT upstream preview is refused while DoT is off")


def step2():
    global ORIGINAL_EXPIRY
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


def step3():
    print("\n===== step 3: certificates are refused one by one (synthetic), each shown by a journal line written AFTER that candidate was installed")
    certs_spec(True)
    refused = {}
    for label, reason in (("wrongname", "name_mismatch"), ("untrusted", "untrusted_chain"), ("mismatch", "key_mismatch"), ("short30m", "expiring_too_soon")):
        t_inst = time.time()
        source(label)
        want = fp_of(f"{PKI}/{label}/fullchain.pem")
        res = ch.candidate_refused(journal_text, t_inst, reason, lambda want=want: fp_of(f"{SRC}/fullchain.pem") == want, 180)
        refused[label] = res["ok"]
        ok(res["ok"], f"step 3: the agent refused '{label}' with {reason}; its own journal line, written after this candidate was installed and while its files were still in place: {res['line']} (refusal reasons logged since: {res['reasons_seen']})")
        E(f"refusal_{label}", {"installed_at_epoch": round(t_inst, 3), "candidate_fingerprint": want, "journal_line": res["line"], "reasons_logged_since": res["reasons_seen"]})
    ok(not exists(f"{STORE}/live"), "step 3: no generation was promoted by any refused candidate")
    ok(call("PUT", "/dot", {"enabled": True, "tls_name": NAME, "min_remaining_hours": 1})[0] == 200, "step 3: the operator's wish to enable DoT is recorded")
    res = ch.attempt_result(trig, journal_text, agent_dot, "unbound_dot: converge failed", 150,
                            lambda s_: s_.get("state") == "error" and "no valid certificate generation" in (s_.get("message") or ""))
    st = res["status"] or {}
    ok(res["accepted"] and closed() and not exists(DROPIN) and plain_ok(), "step 3: with no valid certificate DoT is not installed, 8535 is closed, plain DNS resolves; the agent's own log of the attempt: " + str(res["line"]) + " " + json.dumps({k_: st.get(k_) for k_ in ("state", "message", "listening")}))
    R.claim(refused.get("short30m", False), "30_minute_leaf", "a 30-minute leaf was refused by the agent as expiring_too_soon (the one-hour minimum); production validation was not weakened")


def step4():
    print("\n===== step 4: a failed change is rolled back, and the rollback is proved (the DoT port cannot be bound)")
    t_inst = time.time()
    source("good30d")
    lines = ch.wait_for_log(journal_text, t_inst, "a renewed certificate was validated", 180)
    live_ok = exists(f"{STORE}/live") and fp_of(f"{STORE}/live/fullchain.pem") == fp_of(f"{PKI}/good30d/fullchain.pem")
    ok(bool(lines) and live_ok, "step 4: the good synthetic certificate was promoted into the real certstore (agent log after installation: " + str(lines[-1] if lines else None) + ")")
    E("store_listing", hx(f"ls -la {STORE}"))
    occ = occupy_8535()
    try:
        ok(ch.poll(port_held, 10, 0.5), "step 4: the test occupant really holds 127.0.0.1:8535 (a bind the way Unbound binds is refused), without listening")
        before_pid = unbound_pid()
        res = ch.attempt_result(trig, journal_text, agent_dot, "the new DoT configuration failed", 240,
                                lambda s_: s_.get("rolled_back") is True and s_.get("state") == "error" and "restored and verified" in (s_.get("message") or ""))
        st = res["status"] or {}
        E("rollback_status", {"journal_line": res["line"], "status": st})
        ok(res["accepted"], "step 4: the agent logged the failed change and reports a VERIFIED rollback: " + json.dumps({k_: st.get(k_) for k_ in ("state", "rolled_back", "message")}))
        act = unbound_active(90)
        ok(act == "active", "step 4: Unbound is active again after the rollback (last state seen: " + str(act) + "; pid " + before_pid + " -> " + unbound_pid() + ")")
        ok(bool(ch.poll(plain_ok, 60, 2.0)), "step 4: plain DNS on 127.0.0.1:5335 resolves a real query after the rollback")
        # INDEPENDENT filesystem measurement (the agent's own read-back is reported separately above): the failed drop-in and the new certificate generation
        # copy must be absent; the parent directory is the product's (it is created for the first generation and a rollback removes only the new generation),
        # so it may be absent or empty, and anything else in it is a failure. What is found is printed either way.
        gen = f"/etc/unbound/adguard-admin-dot/gen-{fp_of(f'{PKI}/good30d/fullchain.pem')[:12]}"
        dropin_present, gen_present = exists(DROPIN), exists(gen)
        parent = ch.dir_entries(sh, "/etc/unbound/adguard-admin-dot")
        E("filesystem_after_rollback", {"dropin_present": dropin_present, "new_generation_copy_present": gen_present, "parent_dir": "absent" if parent is None else parent})
        ok(not dropin_present and not gen_present and not parent, "step 4: measured on disk after the rollback: the failed DoT drop-in is gone, the new certificate generation copy is gone, and the parent directory is absent or empty: " + json.dumps({"dropin": dropin_present, "generation_copy": gen_present, "parent": "absent" if parent is None else parent}))
        rc1, tls_pem = sh("unbound-checkconf -o tls-service-pem")
        rc2, tls_port = sh("unbound-checkconf -o tls-port")
        rc3, _ = sh("unbound-checkconf")
        ok(rc1 == 0 and tls_pem.strip() in ("", '""') and tls_port.strip() != "8535" and rc3 == 0,
           "step 4: the effective Unbound configuration no longer carries the failed DoT configuration (tls-service-pem " + repr(tls_pem) + ", tls-port " + repr(tls_port) + ") and unbound-checkconf passes (rc " + str(rc3) + ")")
        ok(closed(), "step 4: connections to 127.0.0.1:8535 are refused after the rollback (the occupant does not listen; real listener closure is proved again in steps 12 to 14)")
    finally:
        occ.kill()
        occ.wait()
    ok(bool(ch.poll(lambda: not port_held(), 10, 0.5)), "step 4: the test occupant released 127.0.0.1:8535")


def step5():
    print("\n===== step 5: with the port free, the installation succeeds and every claim is measured independently")
    st = converge(lambda s_: s_.get("state") in ("ready", "warning", "critical") and s_.get("listening"), 300)
    E("dot_status", st)
    ok(bool(st) and st["state"] == "ready" and st["plain_dns_ok"] and st["effective_config_ok"], "step 5: the agent reports ready, plain DNS ok, effective configuration validated: " + json.dumps({k_: (st or {}).get(k_) for k_ in ("state", "plain_dns_ok", "effective_config_ok", "message")}))
    rc, ss = sh("ss -H -lntp | grep -E ':8535 ' || true")
    E("ss_8535", ss)
    addrs = ch.parse_listeners(ss)
    E("listeners_8535", sorted(addrs))
    ok(ch.loopback_listeners_only(addrs, 8535), "step 5: 8535 is listened on the IPv4 loopback 127.0.0.1 AND the IPv6 loopback [::1] (the drop-in names both) and on nothing else: " + json.dumps(sorted(addrs)))
    ok(plain_ok(), "step 5: plain DNS on 5335 still resolves")
    fp, verified = served_fp()
    live_fp = fp_of(f"{STORE}/live/fullchain.pem") if exists(f"{STORE}/live") else ""
    ok(verified and fp == fp_of(f"{PKI}/good30d/fullchain.pem") == live_fp, "step 5: OpenSSL verifies chain AND host name against the system store and the served fingerprint is the synthetic one: " + fp)
    rc, bad = sh(f"echo | openssl s_client -connect 127.0.0.1:8535 -servername {NAME} -verify_return_error -verify_hostname other.c6.test 2>&1 | grep -c 'Verification: OK'")
    ok(bad == "0", "step 5: a different host name does NOT verify (matches: " + bad + ")")
    ok(hx("unbound-checkconf -o tls-port") == "8535" and hx("unbound-checkconf -o interface | sort | tr '\\n' ' '").strip().startswith("127.0.0.1"), "step 5: the effective configuration says tls-port 8535 and loopback interfaces")
    E("dropin", hx(f"cat {DROPIN}"))
    E("copy_modes", hx("stat -c '%a %U:%G %n' /etc/unbound/adguard-admin-dot /etc/unbound/adguard-admin-dot/*/*"))
    ok(hx("md5sum /etc/hosts") == state()["hosts_md5"], "step 5: the hosts file is byte-identical to what the harness set up (the product never edits it)")
    v = dot_view(live=True)
    lv = v.get("live") or {}
    ok(bool(lv) and not lv.get("problems") and (lv.get("certificate") or {}).get("fingerprint") == fp, "step 5: the manager's live check shows the same fingerprint and no problems: " + json.dumps(lv.get("certificate")) + " problems=" + json.dumps(lv.get("problems")))
    save(fp_good=fp)


def step6():
    initial = state()["agh_initial"]
    print("\n===== step 6: the name must lead only to loopback FROM ADGUARD HOME'S ENVIRONMENT (its hosts file and its bootstrap server)")
    c0 = CALLS["resolution"]
    for mode, needle in (("public", "loopback"), ("servfail", "did not give an address")):
        bootstrap(mode)
        r = call("POST", "/upstream/preview", {"action": "add", "transport": "dot"})
        good, d = refused_by(r, needle)
        ok(good, f"step 6: with the bootstrap answering '{mode}' the preview is refused: " + d[:240])
    bootstrap("loopback")
    ok(agh_list() == initial, "step 6: AdGuard Home's list is untouched after the refusals")
    ok(CALLS["resolution"] >= c0 + 2, "step 6: the host was asked for the resolution proof on each attempt (" + str(CALLS["resolution"] - c0) + " requests)")


def step7():
    initial = state()["agh_initial"]
    fp = state()["fp_good"]
    print("\n===== step 7: the DoT upstream: fresh evidence, preview, approval, read-back, and AdGuard Home really answers through DoT")
    k0 = CALLS["check"]
    c, pv = call("POST", "/upstream/preview", {"action": "replace", "transport": "dot", "confirm_replace": True})
    dotp = ((pv or {}).get("proof") or {}).get("dot") or {}
    ok(c == 200 and pv.get("entries") == [ENTRY] and pv.get("after") == [ENTRY] and dotp.get("fingerprint") == fp and dotp.get("addresses") == ["127.0.0.1"],
       "step 7: the preview names " + ENTRY + ", the certificate fingerprint and the loopback address: " + json.dumps({k_: (pv or {}).get(k_) for k_ in ("entries", "after", "detail")}) + json.dumps(dotp))
    ok(CALLS["check"] == k0 + 1 and agh_list() == initial, "step 7: the preview asked the host for a fresh measurement (" + str(CALLS["check"] - k0) + " request) and wrote nothing")
    c, out = call("POST", "/upstream/apply", {"preview_hash": (pv or {}).get("hash")})
    ok(c == 200 and out.get("applied") and out.get("verified"), "step 7: applied and verified by reading AdGuard Home back: " + json.dumps(out)[:200])
    ok(CALLS["check"] == k0 + 2, "step 7: the host was measured again at approval (" + str(CALLS["check"] - k0) + " requests in total; the preview's evidence is not reused)")
    ok(agh_list() == [ENTRY], "step 7: AdGuard Home's real list is now exactly [" + ENTRY + "]: " + json.dumps(agh_list()))
    q = via_dot("s7")
    ok(bool(q.get("ok")), f"step 7: an UNCACHED name ({q.get('name')}) was answered (rcode {q.get('rcode')}) by AdGuard Home, whose query log names the upstream {(q.get('forwarded') or {}).get('upstream')}, and a connection to 127.0.0.1:8535 was seen: " + json.dumps(q.get("forwarded")) + " connection=" + str(q.get("connection")))
    E("agh_after_dot", agh("GET", "/control/dns_info")[1])
    v = up_view()
    ok(v.get("transport") == "dot" and v.get("mode") == "replace", "step 7: the manager records transport dot: " + json.dumps({k_: v.get(k_) for k_ in ("transport", "mode")}))


def step8():
    print("\n===== step 8: DoT cannot be switched off while AdGuard Home uses it, and nothing switches AdGuard Home by itself")
    before = agh_list()
    good, d = refused_by(call("PUT", "/dot", {"enabled": False}), "still uses")
    ok(good and dot_view()["desired"]["enabled"] is True, "step 8: disabling is refused (409) and the wish is unchanged: " + d[:160])
    R.claim(agh_list() == before == [ENTRY], "step_8_no_write", "no write to AdGuard Home happened in this step (its list is unchanged: " + json.dumps(before) + "); the next write is the approved restore in step 12")


def step9():
    print("\n===== step 9: renewal (a new synthetic certificate): the listener serves it, AdGuard Home keeps working")
    fp = state()["fp_good"]
    source("renewed60d")
    new_fp = fp_of(f"{PKI}/renewed60d/fullchain.pem")
    st = converge(lambda s_: (s_.get("certificate") or {}).get("fingerprint") == new_fp and s_.get("listening"), 300)
    ok(bool(st), "step 9: the agent installed the renewed certificate: " + json.dumps({k_: (st or {}).get(k_) for k_ in ("state", "certificate", "message")}, default=str))
    fp2, verified2 = ch.poll(lambda: (lambda r: r if r[1] and r[0] == new_fp else None)(served_fp()), 60, 3.0) or served_fp()
    ok(verified2 and fp2 == new_fp != fp, "step 9: the listener now serves the renewed certificate (chain and name verified): " + fp2)
    ok(bool(ch.poll(plain_ok, 30, 2.0)), "step 9: plain DNS still resolves")
    q = via_dot("s9")
    ok(bool(q.get("ok")) and fp2 == new_fp, f"step 9: after the renewal an UNCACHED name ({q.get('name')}) was forwarded by AdGuard Home to {(q.get('forwarded') or {}).get('upstream')} (its own query log), with a connection to 127.0.0.1:8535 seen, while the listener serves the renewed certificate")
    E("generations_kept", hx("ls /etc/unbound/adguard-admin-dot"))
    save(fp_renewed=fp2)


def step10():
    print("\n===== step 10: restart recovery: the agent restarts, and then its record is lost; Unbound is not restarted by either")
    pid0 = unbound_pid()
    ready = lambda s_: s_.get("state") in ("ready", "warning") and s_.get("listening")  # noqa: E731
    a0 = hx("systemctl show -p MainPID --value adguard-admin-agent")
    hx("systemctl restart adguard-admin-agent")
    a1 = hx("systemctl show -p MainPID --value adguard-admin-agent")
    st = converge(ready, 240)
    ok(a0 != a1 and bool(st) and unbound_pid() == pid0, "step 10: after an agent restart (agent pid " + a0 + " -> " + a1 + ") DoT is ready again and Unbound's process did not change (pid " + pid0 + "): " + json.dumps({k_: (st or {}).get(k_) for k_ in ("state", "message")}))
    hx(f"rm -f {DOTSTATE}/dot.json")
    ok(not exists(f"{DOTSTATE}/dot.json"), "step 10: the record is deleted")
    hx("systemctl restart adguard-admin-agent")
    st = converge(lambda s_: ready(s_) and exists(f"{DOTSTATE}/dot.json"), 240)
    ok(bool(st) and unbound_pid() == pid0 and exists(f"{DOTSTATE}/dot.json"), "step 10: with the record deleted it was rebuilt from the installed files and Unbound was not restarted (pid " + unbound_pid() + ")")
    ok(not closed() and served_fp()[1], "step 10: the listener still serves a verified certificate")


def step11():
    print("\n===== step 11: the certificate store is missing: the installed certificate keeps serving, honestly reported")
    h = certs_spec(False).get("hash")
    ch.poll(lambda: agent(lambda c: c.info()).get("desired_hashes", {}).get("certificates") == h, 30, 1.0)
    hx(f"mv {STORE} {STORE}.away")
    reappeared = ch.poll(lambda: exists(STORE), 20, 2.0)        # bounded observation: with the certificates role disabled nothing may recreate the store
    ok(not reappeared, "step 11: with the certificates role disabled nothing recreated the store while it was away")
    if reappeared:
        hx(f"rm -rf {STORE}")
    st = converge(lambda s_: s_.get("state") == "warning" and "store" in (s_.get("message") or "").lower(), 150)
    ok(bool(st) and not closed() and served_fp()[1], "step 11: store missing -> state warning, the listener still serves a verified certificate: " + json.dumps({k_: (st or {}).get(k_) for k_ in ("state", "message")}))
    hx(f"rm -rf {STORE}; mv {STORE}.away {STORE}" if reappeared else f"mv {STORE}.away {STORE}")
    certs_spec(True)
    st = converge(lambda s_: s_.get("state") in ("ready", "warning", "critical") and s_.get("listening") and "store is missing" not in (s_.get("message") or ""), 240)
    ok(bool(st), "step 11: with the store back DoT reports normally again: " + json.dumps({k_: (st or {}).get(k_) for k_ in ("state", "message")}))


def step12():
    initial = state()["agh_initial"]
    print("\n===== step 12: coordinated withdrawal: restore the upstream (previewed, approved), THEN switch DoT off; closure and plain DNS are proved")
    c, pv = call("POST", "/upstream/preview", {"action": "restore"})
    ok(c == 200 and pv.get("after") == initial, "step 12: the restore preview brings back the operator list: " + json.dumps(pv.get("after")))
    c, out = call("POST", "/upstream/apply", {"preview_hash": pv.get("hash")})
    ok(c == 200 and out.get("applied") and agh_list() == initial, "step 12: AdGuard Home's list is the operator list again: " + json.dumps(agh_list()))
    ok(call("PUT", "/dot", {"enabled": False})[0] == 200, "step 12: only now is DoT switched off")
    st = converge(lambda s_: s_.get("enabled") is False and s_.get("state") == "off" and s_.get("listener_closed") is True, 240)
    ok(bool(st) and closed() and not exists(DROPIN) and not exists("/etc/unbound/adguard-admin-dot") and plain_ok(),
       "step 12: the agent PROVED withdrawal: drop-in and copies gone, 8535 refuses connections, plain DNS resolves: " + json.dumps({k_: (st or {}).get(k_) for k_ in ("state", "listener_closed", "plain_dns_ok")}))
    rc, n = dns("example.org")
    ok(rc == 0 and n > 0, "step 12: AdGuard Home answers through its restored upstreams")


def step13():
    print("\n===== step 13: the grant expires: the AGENT withdraws DoT by itself, before the manager sends anything; the wish survives (no new grant; the throwaway row is shortened, then put back to its approved expiry)")
    ok(call("PUT", "/dot", {"enabled": True, "tls_name": NAME, "min_remaining_hours": 1})[0] == 200, "step 13: DoT enabled again under the live grant")
    st = converge(lambda s_: s_.get("state") in ("ready", "warning", "critical") and s_.get("listening"), 300)
    ok(bool(st), "step 13: DoT is ready again: " + json.dumps({k_: (st or {}).get(k_) for k_ in ("state", "message")}))
    expiry = time.time() + 150
    with Session(engine) as s:
        row = s.exec(select(EncryptedActivation).where(EncryptedActivation.protocol == "dot")).first()
        row.expires_at = (utcnow() + timedelta(seconds=150)).replace(tzinfo=None)
        s.add(row)
        s.commit()
    push_activation()
    E("shortened_grant", {"expires_in_seconds": 150, "note": "throwaway database row edited by the harness; restored to the approved expiry below"})
    held_before = agent(lambda c: c.info()).get("desired_hashes", {}).get("unbound_dot")
    # From here until the agent has acted, THIS HARNESS SENDS NOTHING (no push, no retry, no activation): SENT must not move.
    res = ch.autonomous_withdrawal(agent_dot, lambda: (lambda s_: s_.get("authorized") is False and s_.get("state") == "withdrawn")(agent_dot()) and closed(), lambda: SENT["n"], expiry, 180)
    held_after = agent(lambda c: c.info()).get("desired_hashes", {}).get("unbound_dot")
    st = res["status"] or {}
    ok(res["withdrawn"] and res["quiet"] and held_before == held_after,
       "step 13: the AGENT withdrew DoT by itself " + str(res["seconds_after_expiry"]) + " s after its grant expired; the manager side sent nothing meanwhile (requests sent: unchanged=" + str(res["quiet"]) + "); the agent's desired hash for unbound_dot did not change (" + str(held_after) + "): " + json.dumps({k_: st.get(k_) for k_ in ("state", "authorized", "message")}))
    ok(closed() and ch.poll(plain_ok, 30, 2.0) and not exists(DROPIN) and not exists("/etc/unbound/adguard-admin-dot"), "step 13: with the grant gone 8535 is closed, plain DNS resolves and the drop-in and copies are removed")
    push()                       # only now does the manager send enabled=false (its grant is no longer live)
    st2 = ch.poll(lambda: (lambda s_: s_ if s_.get("enabled") is False else None)(agent_dot()), 60, 2.0)
    ok(bool(st2), "step 13: only after that did the manager's enabled=false arrive: " + json.dumps({k_: (st2 or {}).get(k_) for k_ in ("state", "enabled")}))
    v = dot_view()
    ok(v["desired"]["enabled"] is True and v["authorization"]["active"] is False, "step 13: the operator's wish is kept; the view says not authorized")
    with Session(engine) as s:     # put the throwaway row back to its approved life: the same grant, exactly its original expiry, not a new one
        row = s.exec(select(EncryptedActivation).where(EncryptedActivation.protocol == "dot")).first()
        row.expires_at = ORIGINAL_EXPIRY
        s.add(row)
        s.commit()
    ok(dot_view()["authorization"]["active"] is True and dot_view()["authorization"]["expires_at"].startswith(state()["grant_expires"][:19]), "step 13: the grant is back at exactly the approved expiry " + state()["grant_expires"])
    push_activation()
    st = converge(lambda s_: s_.get("state") in ("ready", "warning", "critical") and s_.get("listening"), 300)
    ok(bool(st), "step 13: the same grant extended again: DoT comes back by itself from the stored wish: " + json.dumps({k_: (st or {}).get(k_) for k_ in ("state", "message")}))


def step14():
    print("\n===== step 14: certificate expiry with a 65-minute leaf (a 30-minute leaf cannot pass the one-hour minimum: refused in step 3)")
    subprocess.run(["python3", str(Path(__file__).with_name("c6_pki.py")), "leaf", str(PKI), "long65", "65"], check=True)
    t_issue = time.time()
    source("long65")
    long_fp = fp_of(f"{PKI}/long65/fullchain.pem")
    st = converge(lambda s_: (s_.get("certificate") or {}).get("fingerprint") == long_fp and s_.get("listening"), 300)
    ok(bool(st), "step 14: the 65-minute leaf passed the one-hour minimum and was installed: " + json.dumps({k_: (st or {}).get(k_) for k_ in ("state", "certificate")}, default=str))
    ok(bool(st) and st["state"] == "critical", "step 14: with about an hour left the state is CRITICAL (<= 5 days), which is shown, and the listener serves: " + str((st or {}).get("state")))
    ok(served_fp()[1], "step 14: the chain and name still verify")
    E("leaf_expiry", hx(f"openssl x509 -in {PKI}/long65/fullchain.pem -noout -enddate"))
    if not st:
        print("   (the leaf was not installed, so there is no expiry to wait for; the remaining step 14 checks are not run)")
        return
    na = ((st or {}).get("certificate") or {}).get("not_after")
    expire_at = datetime.fromisoformat(na.replace("Z", "+00:00")).timestamp() if na else t_issue + 65 * 60   # the leaf's own end, as the agent reports it
    while time.time() < expire_at - 120:
        time.sleep(60)
        print("   ... waiting for the synthetic leaf to expire:", int((expire_at - time.time()) / 60), "min left", flush=True)
    ok(served_fp()[1], "step 14: two minutes before expiry the listener still serves a verified certificate")
    # the leaf's own clock, then the agent's own periodic pass (every 30 s): this harness sends nothing and triggers nothing. The grant is still valid here,
    # so "withdrawn" is judged WITHOUT any authorization condition: the listener closed and the agent's state 'withdrawn'.
    res = ch.autonomous_withdrawal(agent_dot, lambda: closed() and agent_dot().get("state") == "withdrawn", lambda: SENT["n"], expire_at + 1, 240)
    st = agent_dot()
    lat = ch.log_latency(journal_text, expire_at - 5, "unbound_dot: converge failed", reference=expire_at)
    E("withdrawal_latency_by_the_agents_own_journal", {"seconds_after_expiry": lat[0] if lat else None, "line": lat[1] if lat else None})
    ok(res["withdrawn"] and res["quiet"] and lat is not None, "step 14: the certificate expired and the AGENT withdrew DoT by itself; its own journal line is " + (str(lat[0]) if lat else "missing") + " s after the leaf's end (harness observed it " + str(res["seconds_after_expiry"]) + " s after; nothing was sent: " + str(res["quiet"]) + "): " + json.dumps({k_: st.get(k_) for k_ in ("state", "message", "listener_closed")}))
    ok(closed() and not exists(DROPIN) and not exists("/etc/unbound/adguard-admin-dot") and ch.poll(plain_ok, 30, 2.0), "step 14: 8535 is closed, the drop-in and copies are gone and plain DNS resolves")
    ok(call("POST", "/upstream/preview", {"action": "add", "transport": "dot"})[0] == 409, "step 14: a DoT upstream preview is refused now")


def step15():
    initial = state()["agh_initial"]
    print("\n===== step 15: what was never touched")
    ok(agh_list() == initial, "step 15: AdGuard Home's final list is the operator list: " + json.dumps(agh_list()))
    ok(not exists("/etc/adguardhome/certs"), "step 15: the NPMplus receiver directory was never created or written (/etc/adguardhome/certs absent)")
    ok(hx("md5sum /etc/hosts") == state()["hosts_md5"], "step 15: the hosts file is still byte-identical to the harness setup")
    rc, line = sh("grep -h 'control-enable' /etc/unbound/unbound.conf.d/remote-control.conf | tr -d ' '")
    ok(line == "control-enable:no", "step 15: the distribution remote-control file is exactly as the disposable-VM operator step left it (not changed by the product): " + repr(line))


STEPS = [("0", step0), ("1", step1), ("2", step2), ("3", step3), ("4", step4), ("5", step5), ("6", step6), ("7", step7), ("8", step8), ("9", step9),
         ("10", step10), ("11", step11), ("12", step12), ("13", step13), ("14", step14), ("15", step15)]


def steps():
    for n, fn in STEPS:
        try:
            fn()
        except BaseException as exc:  # noqa: BLE001  (SystemExit from hx() included)
            if isinstance(exc, KeyboardInterrupt):
                raise
            R.ok(False, f"step {n}: the step stopped on an unexpected error and its remaining checks did not run: {type(exc).__name__}: {str(exc)[:400]}")
    print(f"\nRESULT: {R.passes} PASS, {len(R.failures)} FAIL")
    for f in R.failures:
        print("FAILED:", f)
    return 1 if R.failures else 0


if __name__ == "__main__":
    if PHASE == "prepare":
        prepare()
        sys.exit(1 if R.failures else 0)
    sys.exit(steps())
