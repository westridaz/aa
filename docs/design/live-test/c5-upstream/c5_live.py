#!/usr/bin/env python3
"""R6.3 C5 / C5-R2 focused live acceptance. REAL manager code (routes, database, PKI, AgentClient over mutual TLS, driven in-process WITHOUT its
background loop) -> REAL agent binary (the stamped build) -> REAL managed Unbound -> REAL AdGuard Home (pinned release), on a disposable runner VM.
A small proxy in front of AdGuard Home's web port loses one answer on request. Nothing here touches a TEST or production host.

Phases (one manager process each; the database persists in RECON_DIR; run after recon_live.py `setup` and `install`):
  prepare      point the manager's server at the real AdGuard Home (through the proxy)
  steps        the 15 steps of ACCEPTANCE-PLAN.md up to the lost answer, plus the C5-R2 live checks
  hold-apply   preview, then start an apply whose answer the proxy holds back (the shell kills this process while it waits: a manager restart)
  after-restart  a new manager process settles the open operation by reading, and withdraws
Every PASS/FAIL line carries the values it judged. EVIDENCE lines are verbatim values.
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
from pathlib import Path

import httpx

sys.path.insert(0, os.getcwd())   # the backend directory
D = Path(os.environ["RECON_DIR"])
PORT = int(os.environ.get("RECON_AGENT_PORT", "8443"))
PHASE = sys.argv[1]
THROWAWAY = "recon-Passw0rd-123"       # the manager's throwaway admin (a local test database only)
AGH_PW = "c5-agh-Passw0rd-123"          # the throwaway login of the real AdGuard Home started for this run
AGH = D.parent / "c5" / "agh"
CTL = D.parent / "c5" / "proxy.ctl"
PLOG = D.parent / "c5" / "proxy.log"
OPERATOR = ["9.9.9.9", "[/corp.lan/]10.0.0.53"]
MINE = "127.0.0.1:5335"

k = json.loads((D / "keys.json").read_text())
os.environ.update({"DATABASE_URL": f"sqlite:///{D}/manager.db", "SECRET_KEY": k["secret"], "FERNET_KEY": k["fernet"],
                   "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": THROWAWAY, "PUBLIC_BASE_URL": "http://testserver",
                   "FRONTEND_URL": "http://testserver", "CORS_ORIGINS": "http://testserver", "SYNC_INTERVAL_SECONDS": "86400",
                   "PKI_DIR": str(D / "pki"), "AGENT_BIN_DIR": str(D / "agent-bin")})

from fastapi.testclient import TestClient  # noqa: E402
from sqlmodel import Session, select  # noqa: E402

from app import unbound_install as ui, unbound_upstream as uu  # noqa: E402
from app.agent_client import AgentClient  # noqa: E402
from app.database import engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Server, UnboundConfig  # noqa: E402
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


def state() -> dict:
    p = D / "state.json"
    return json.loads(p.read_text()) if p.exists() else {}


def save(**kw):
    s = state()
    s.update(kw)
    (D / "state.json").write_text(json.dumps(s, indent=1))


def sid():
    return state()["server_id"]


client = TestClient(app, base_url="http://testserver")
CALLS = {"proof": 0}
_orig_proof = AgentClient.unbound_upstream_proof


async def _counted(self):
    CALLS["proof"] += 1
    return await _orig_proof(self)


AgentClient.unbound_upstream_proof = _counted


def headers():
    r = client.post("/api/auth/token", data={"username": "admin", "password": THROWAWAY})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


H = None


def api(method, path, body=None):
    global H
    H = H or headers()
    r = client.request(method, f"/api/servers/{sid()}/unbound/upstream{path}", json=body, headers=H)
    try:
        j = r.json()
    except Exception:  # noqa: BLE001
        j = {"raw": r.text}
    return r.status_code, j


def view():
    c, j = api("GET", "")
    assert c == 200, (c, j)
    return j


def preview(action="add", port=5335, ipv6=False, confirm=False):
    return api("POST", "/preview", {"action": action, "port": port if action != "restore" else None, "ipv6": ipv6, "confirm_replace": confirm})


def apply_(h):
    return api("POST", "/apply", {"preview_hash": h})


def cancel(h):
    return api("POST", "/preview/cancel", {"preview_hash": h})


def doc():
    with Session(engine) as s:
        return json.loads(json.dumps(s.exec(select(UnboundConfig).where(UnboundConfig.server_id == sid())).first().upstream or {}))


def settle_periodically():
    """What the manager's reconcile pass does for an open operation (the background loop is not running in this harness)."""
    with Session(engine) as s:
        asyncio.run(uu.reconcile_agent(s, state()["agent_id"]))


def drive():
    with Session(engine) as s:
        return asyncio.run(ui.drive_server(s, s.get(Server, sid())))


# ---- the real AdGuard Home, directly (not through the proxy)
def agh(method, path, body=None):
    auth = {"Authorization": "Basic " + base64.b64encode(f"admin:{AGH_PW}".encode()).decode()}
    r = httpx.request(method, f"http://127.0.0.1:3000{path}", json=body, headers=auth, timeout=15)
    return r.status_code, (r.json() if r.content else None)


def agh_list():
    return agh("GET", "/control/dns_info")[1]["upstream_dns"]


def wait_agh(seconds=90):
    """Wait for the real AdGuard Home to answer after a restart; show its journal if it never does."""
    for _ in range(seconds):
        try:
            agh("GET", "/control/status")
            return True
        except Exception:  # noqa: BLE001
            time.sleep(1)
    print("EVIDENCE agh_journal_when_not_answering:", hx("journalctl -u c5-agh --no-pager | tail -25", check=False)[-3000:])
    return False


def agh_yaml():
    return (AGH / "AdGuardHome.yaml").read_bytes().decode()


def yaml_upstreams():
    m = re.search(r"^  upstream_dns:\n((?:    - .*\n)+)", agh_yaml(), re.M)
    out = []
    for l in (m.group(1).splitlines() if m else []):
        v = l.strip()[2:]
        out.append(v[1:-1] if len(v) > 1 and v[0] == v[-1] and v[0] in "'\"" else v)  # YAML quoting is not part of the value
    return out


def yaml_sha():
    return hashlib.sha256((AGH / "AdGuardHome.yaml").read_bytes()).hexdigest()


def posts(mode=None):
    if not PLOG.exists():
        return []
    rows = [json.loads(l) for l in PLOG.read_text().splitlines() if l.strip()]
    return [r for r in rows if r["method"] == "POST" and r["path"].split("?")[0] == "/control/dns_config" and (mode is None or r["mode"] == mode)]


def proxy(mode, delay=0):
    CTL.write_text(json.dumps({"dns_config": mode, "delay": delay}))


def dns_query(name):
    m = struct.pack(">HHHHHH", int(time.time()) & 0xffff, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(8)
    try:
        s.sendto(m, ("127.0.0.1", 53))
        return len(s.recv(512)) > 12
    except OSError:
        return False
    finally:
        s.close()


def proof_direct(timeout=240):
    """The agent's proof endpoint asked directly, until the installation verifies (an Unbound that was just restarted needs a moment)."""
    end = time.time() + timeout
    last = None
    while time.time() < end:
        async def go():
            async with AgentClient(f"https://127.0.0.1:{PORT}") as c:
                return await c.unbound_upstream_proof()
        try:
            last = asyncio.run(go())
            if last["verification"]["ready"] and last["verification"]["dns_checked"]:
                return last
        except Exception as exc:  # noqa: BLE001
            last = {"error": str(exc)[:200]}
        time.sleep(5)
    return last


def proof_once():
    """One direct proof call, whatever it says (the agent keeps the report it just made, which is what the manager's last-report readiness reads)."""
    async def go():
        async with AgentClient(f"https://127.0.0.1:{PORT}") as c:
            return await c.unbound_upstream_proof()
    try:
        return asyncio.run(go())
    except Exception as exc:  # noqa: BLE001
        return {"error": str(exc)[:200]}


def unbound(action):
    hx(f"systemctl {action} unbound")
    if action in ("start", "restart"):
        for _ in range(60):
            if hx("ss -H -lntu | grep -c ':5335 ' || true") not in ("", "0"):
                break
            time.sleep(1)
    time.sleep(2)


DROPIN = "/etc/unbound/unbound.conf.d/91-c5-live.conf"


def dropin(text):
    hx(f"cat > {DROPIN} <<'E'\n{text}\nE\nunbound-checkconf >/dev/null && echo checkconf-ok")


def clean_dropin():
    hx(f"rm -f {DROPIN}")
    unbound("restart")


def refused(resp, *needles):
    c, j = resp
    d = j.get("detail", "") if isinstance(j, dict) else str(j)
    return c == 409 and all(n.lower() in str(d).lower() for n in needles), d


# =========================================================================================================== prepare
def prepare():
    with Session(engine) as s:
        sv = s.get(Server, sid())
        sv.url = "http://127.0.0.1:3001"          # AdGuard Home's web API, through the answer-losing proxy (which relays everything but one request)
        sv.username = "admin"
        sv.password_enc = encrypt_secret(AGH_PW)
        sv.dns_port = 53
        s.add(sv)
        s.commit()
    ok(True, "the manager's server now points at the real AdGuard Home (through the proxy)")
    E("agh_version", httpx.get("http://127.0.0.1:3000/control/status", auth=("admin", AGH_PW)).json().get("version"))
    E("agh_initial_upstreams", yaml_upstreams())
    E("agh_yaml_sha_initial", yaml_sha())
    save(agh_yaml_initial=agh_yaml(), agh_sha_initial=yaml_sha())


# =========================================================================================================== steps
def steps():
    proxy("pass")
    initial_sha, initial_list = state()["agh_sha_initial"], yaml_upstreams()

    print("\n===== step 0: the agent's capability and a direct proof")
    p = proof_direct()
    E("agent_proof", {"checked_at": p.get("checked_at"), "ready": p["verification"]["ready"], "dns_checked": p["verification"]["dns_checked"],
                      "checks": {c["id"]: c["status"] for c in p["verification"]["checks"]},
                      "listeners": p["listeners"], "zones": {k_: v for k_, v in p["zones"].items() if k_ != "zones"}, "zone_clauses": p["zones"]["zones"]})
    need = ["config_valid", "process_running", "sockets_expected", "no_port53", "no_external_listener", "trust_anchor", "resolution", "dnssec_valid", "dnssec_bogus"]
    st = {c["id"]: c["status"] for c in p["verification"]["checks"]}
    ok(all(st.get(n) == "passed" for n in need), "step 0: the nine required checks passed on the real host: " + json.dumps({n: st.get(n) for n in need}))
    ok(any(l["proto"] == "tcp" and l["addr"] == "127.0.0.1" and l["port"] == 5335 for l in p["listeners"]) and any(l["proto"] == "udp" and l["addr"] == "127.0.0.1" and l["port"] == 5335 for l in p["listeners"]),
       "step 0: tcp and udp 127.0.0.1:5335 are listed by the real ss")
    ok(p["zones"]["complete"] is True and p["zones"]["zones"] == [], "step 0: the real configuration is read completely and forwards nowhere: " + json.dumps({k_: v for k_, v in p["zones"].items() if k_ != "zones"}))
    info = asyncio.run(_info())
    E("agent_info", {"version": info.get("version"), "commit": info.get("commit"), "capabilities": info.get("capabilities")})
    ok(uu.CAP_PROOF in (info.get("capabilities") or []), "step 0: the real agent lists " + uu.CAP_PROOF)

    print("\n===== step 1: the card's state, nothing written")
    v = view()
    ok(v["mode"] == "off" and v["adguard"]["upstreams"] == initial_list, "step 1: mode off, AdGuard Home's real list shown: " + json.dumps(v["adguard"]["upstreams"]))
    ok(yaml_sha() == initial_sha and not posts(), "step 1: AdGuard Home's configuration file is byte-identical and no write reached it")

    print("\n===== step 2: preview an add")
    n0 = CALLS["proof"]
    c, pv = preview()
    ok(c == 200 and pv["added"] == [MINE] and pv["after"] == initial_list + [MINE], f"step 2: preview before/after exact: {json.dumps({'before': pv.get('before'), 'after': pv.get('after')})}")
    ok(CALLS["proof"] == n0 + 1 and pv["proof"]["checks"] and pv["proof"]["forwarding"] == [], "step 2: the host was asked once, proof shown, forwarding none")
    ok(yaml_sha() == initial_sha and not posts(), "step 2: AdGuard Home's file unchanged by the preview")
    E("preview_hash", pv.get("hash"))

    print("\n===== step 3: approve")
    n1 = CALLS["proof"]
    c, r = apply_(pv["hash"])
    ok(c == 200 and r.get("applied") and r.get("verified"), f"step 3: applied and read back: {json.dumps(r)}")
    ok(CALLS["proof"] == n1 + 1, "step 3: the host was asked again at approval")
    ok(yaml_upstreams() == initial_list + [MINE], "step 3: AdGuard Home's file lists the entry once at the end and nothing else changed: " + json.dumps(yaml_upstreams()))
    E("agh_yaml_upstreams_after_add", yaml_upstreams())
    used = False
    for i in range(60):
        dns_query(f"c5-{i}-{int(time.time())}.example.com")
    for e in agh("GET", "/control/querylog?limit=100")[1].get("data", []):
        if e.get("upstream") == MINE:
            used = True
            E("querylog_entry_answered_by_unbound", {k_: e.get(k_) for k_ in ("question", "upstream", "elapsedMs", "status")})
            break
    ok(used, "step 3: a query through AdGuard Home was answered by the Unbound upstream (query log)")
    ok(len(posts()) == 1, "step 3: exactly one dns_config write reached AdGuard Home")

    print("\n===== step 4: Unbound stopped")
    unbound("stop")
    E("proof_with_unbound_stopped", (lambda r: {"ready": (r.get("verification") or {}).get("ready"), "error": r.get("error")})(proof_once()))
    drive()
    v = view()
    codes = [o["code"] for o in v["observations"]]
    ok("unbound_not_ready" in codes, "step 4: the card reports Unbound not verified ready: " + json.dumps(codes))
    ok(yaml_upstreams() == initial_list + [MINE], "step 4: AdGuard Home's list is unchanged (never switched automatically)")
    c, pv = preview("restore")
    ok(c == 200 and v["can_restore"], "step 4: a restore preview is still offered with Unbound stopped")

    print("\n===== step 5: restore with Unbound still stopped")
    n = CALLS["proof"]
    c, r = apply_(pv["hash"])
    ok(c == 200 and r["applied"] and CALLS["proof"] == n, f"step 5: restored without asking the host: {json.dumps(r)}")
    ok(yaml_upstreams() == initial_list and view()["mode"] == "off", "step 5: AdGuard Home's list is the original again: " + json.dumps(yaml_upstreams()))
    unbound("start")
    proof_direct()

    print("\n===== step 6: the config changed on disk (C5-R2), then a one-line loop (C5-R2 syntax)")
    dropin('forward-zone: name: "." forward-addr: 127.0.0.1@53')           # a valid one-line clause forwarding to AdGuard Home itself
    p = proof_direct()
    ok(p["zones"]["complete"] is False and any("changed after the running Unbound started" in i for i in p["zones"]["issues"]),
       "step 6: a configuration file newer than the running Unbound makes the evidence incomplete: " + json.dumps(p["zones"]["issues"]))
    c, j = preview()
    r_ok, d = refused((c, j), "forwarding")
    ok(r_ok or c == 409, "step 6: the manager refuses the preview before restart: " + str(d)[:300])
    unbound("restart")
    p = proof_direct()
    E("zones_after_restart_one_line_loop", p["zones"])
    ok(p["zones"]["complete"] is True and p["zones"]["zones"] and p["zones"]["zones"][0]["addrs"] == ["127.0.0.1@53"],
       "step 6: after the restart the one-line clause is read in full: " + json.dumps(p["zones"]["zones"]))
    c, j = preview()
    r_ok, d = refused((c, j), "loop")
    ok(r_ok, "step 6: the loop is refused with its reason: " + str(d)[:400])
    clean_dropin()

    print("\n===== step 7: a forward to an ordinary upstream is allowed and shown")
    dropin('forward-zone:\n  name: "."\n  forward-addr: 9.9.9.9')
    unbound("restart")
    proof_direct()
    n7 = len(posts())
    c, pv = preview()
    ok(c == 200 and pv["proof"]["forwarding"], f"step 7: preview allowed and lists the zone: {c} " + (json.dumps(pv.get("proof", {}).get("forwarding")) if c == 200 else str(pv)[:500]))
    if c == 200:
        cancel(pv["hash"])
    ok(yaml_upstreams() == initial_list and len(posts()) == n7, f"step 7: nothing was applied (dns_config writes before {n7}, after {len(posts())})")
    clean_dropin()
    proof_direct()

    print("\n===== step 7b (C5-R2): unsupported or truncated evidence is refused, live")
    dropin("remote-control:\n  control-enable: yes\n  control-interface: 127.0.0.1\n  control-use-cert: no")
    unbound("restart")
    p = proof_direct()
    iss = (p or {}).get("zones", {}).get("issues", []) if isinstance(p, dict) else []
    ok(isinstance(p, dict) and p.get("zones", {}).get("complete") is False and any("control-enable" in i for i in iss), "step 7b: control-enable yes makes the evidence incomplete: " + json.dumps(iss))
    c, j = preview()
    ok(c == 409, "step 7b: the manager refuses: " + str(j.get("detail", ""))[:300])
    clean_dropin()
    proof_direct()
    many = "forward-zone:\n  name: \"big.example\"\n" + "".join(f"  forward-addr: 10.99.0.{i}\n" for i in range(1, 66))
    dropin(many)
    unbound("restart")
    p = proof_direct()
    iss = (p or {}).get("zones", {}).get("issues", []) if isinstance(p, dict) else []
    ok(isinstance(p, dict) and p.get("zones", {}).get("complete") is False and any("more than 64" in i for i in iss), "step 7b: a clause with 65 addresses (valid for Unbound) is not read as complete: " + json.dumps(iss))
    clean_dropin()
    proof_direct()

    print("\n===== step 8: a file-based upstream configuration")
    hx("mkdir -p /etc/c5 && printf '9.9.9.9\\n' > /etc/c5/upstreams.txt")
    y = agh_yaml()
    if re.search(r"^  upstream_dns_file:.*$", y, re.M):  # AdGuard Home rewrote its file and already has the key (run 4: a second one made it refuse to start)
        y2 = re.sub(r"^  upstream_dns_file:.*$", "  upstream_dns_file: /etc/c5/upstreams.txt", y, count=1, flags=re.M)
    else:
        y2 = y.replace("  upstream_mode: load_balance\n", "  upstream_mode: load_balance\n  upstream_dns_file: /etc/c5/upstreams.txt\n", 1)
    (AGH / "AdGuardHome.yaml").write_text(y2)
    hx("systemctl restart c5-agh")
    E("agh_back_after_file_setting", wait_agh())
    c, j = preview()
    r_ok, d = refused((c, j), "file")
    ok(r_ok, "step 8: refused, AdGuard Home takes its upstreams from a file: " + str(d)[:300])
    (AGH / "AdGuardHome.yaml").write_text(y)
    hx("systemctl restart c5-agh")
    wait_agh()
    ok(agh_list() == initial_list, "step 8: AdGuard Home is back to its own list")

    print("\n===== step 9: the list changes between preview and approval")
    c, pv = preview()
    agh("POST", "/control/dns_config", {"upstream_dns": initial_list + ["8.8.8.8"]})
    wn = len(posts())
    c, r = apply_(pv["hash"])
    ok(c == 409 and "changed" in str(r.get("detail", "")).lower(), "step 9: stale, nothing written: " + str(r.get("detail", ""))[:300])
    ok(agh_list() == initial_list + ["8.8.8.8"] and len(posts()) == wn, "step 9: the operator's new upstream is untouched and the manager wrote nothing")
    agh("POST", "/control/dns_config", {"upstream_dns": initial_list})

    print("\n===== step 10: operator edits across add, replace and restore")
    c, pv = preview()
    apply_(pv["hash"])
    agh("POST", "/control/dns_config", {"upstream_dns": agh_list() + ["8.8.4.4"]})
    # the restore of the add is not what is asked; replace needs the integration off, so withdraw first, then replace with edits made in between
    c, pv = preview("restore")
    c, r = apply_(pv["hash"])
    ok(c == 200 and "8.8.4.4" in agh_list() and MINE not in agh_list(), "step 10: a withdrawal keeps the operator's later edit: " + json.dumps(agh_list()))
    agh("POST", "/control/dns_config", {"upstream_dns": initial_list})
    c, pv = preview("replace", confirm=True)
    ok(c == 200 and set(pv["removed"]) == set(initial_list), "step 10: replace shows what it removes: " + json.dumps(pv.get("removed")))
    apply_(pv["hash"])
    agh("POST", "/control/dns_config", {"upstream_dns": agh_list() + ["1.0.0.1"]})
    c, pv = preview("restore")
    c, r = apply_(pv["hash"])
    got = agh_list()
    ok(c == 200 and all(x in got for x in initial_list) and "1.0.0.1" in got and MINE not in got, "step 10: restore after replace brings the original back around the later edit: " + json.dumps(got))
    agh("POST", "/control/dns_config", {"upstream_dns": initial_list})

    print("\n===== step 11: AdGuard Home unreachable at approval")
    c, pv = preview()
    hx("systemctl stop c5-agh")
    wn = len(posts())
    c, r = apply_(pv["hash"])
    ok(c == 409, "step 11: refused with AdGuard Home down: " + str(r.get("detail", ""))[:300])
    # the unit is transient (--collect): once stopped it is gone, so it is started again the way agh-start.py started it
    hx(f"systemd-run --uid={os.getuid()} --unit=c5-agh --collect --property=Restart=no --property=AmbientCapabilities=CAP_NET_BIND_SERVICE "
       f"{os.environ['C5_AGH_BIN']} --no-check-update -c {AGH}/AdGuardHome.yaml -w {AGH}/work --no-permcheck")
    wait_agh()
    d_ = doc()
    ok(len(posts()) == wn and (d_.get("operation") or {}).get("state") not in uu.OPEN_OPS, "step 11: nothing written and no operation left open: " + json.dumps((d_.get("operation") or {}).get("state")))
    c, v = api("GET", "")
    if v.get("preview"):
        cancel(v["preview"]["hash"])

    print("\n===== step 12: a lost answer for a write that DID reach AdGuard Home")
    proxy("drop_response")
    c, pv = preview()
    before = len(posts())
    c, r = apply_(pv["hash"])
    op = (doc().get("operation") or {})
    settle_periodically()
    op = (doc().get("operation") or {})
    ok(op.get("state") in ("applied", "applied_unverified"), f"step 12: settled by reading AdGuard Home: state {op.get('state')} note {op.get('note')}")
    ok(len(posts()) == before + 1, f"step 12: exactly one dns_config write reached AdGuard Home (proxy log): {len(posts()) - before}")
    ok(MINE in agh_list(), "step 12: AdGuard Home has the entry: " + json.dumps(agh_list()))
    E("lost_answer_landed_operation", {k_: op.get(k_) for k_ in ("state", "note", "action")})
    proxy("pass")
    c, pv = preview("restore")
    apply_(pv["hash"])
    ok(agh_list() == initial_list, "step 12: withdrawn, original list: " + json.dumps(agh_list()))

    print("\n===== step 12b (C5-R2): a lost answer for a write that did NOT reach AdGuard Home; the quiet period, in real time")
    proxy("swallow")
    c, pv = preview()
    before = len(posts())
    c, r = apply_(pv["hash"])
    t0 = time.time()
    op = doc()["operation"]
    ok(op["state"] == "ambiguous" and agh_list() == initial_list, f"step 12b: unchanged list, operation stays ambiguous: {op['state']}")
    ok(len(posts()) == before + 1, "step 12b: one write attempt reached the proxy and none reached AdGuard Home")
    c, j = preview()
    ok(c == 409 and "settled" in str(j.get("detail", "")), "step 12b: new changes wait: " + str(j.get("detail", ""))[:200])
    timeline = []
    closed = None
    while time.time() - t0 < 480:
        time.sleep(65)
        settle_periodically()
        op = doc()["operation"]
        timeline.append({"elapsed_s": int(time.time() - t0), "state": op["state"], "reads": (op.get("quiet") or {}).get("reads")})
        if op["state"] not in uu.OPEN_OPS:
            closed = op
            break
    E("quiet_period_timeline", timeline)
    ok(closed is not None and closed["state"] == "failed" and closed.get("late_write_possible") is True, "step 12b: recorded as not applied only after the quiet period, with the late-write possibility: " + json.dumps(closed and {k_: closed.get(k_) for k_ in ("state", "late_write_possible", "note")}))
    ok(all(t_["state"] == "ambiguous" for t_ in timeline[:-1]) and timeline and timeline[-1]["elapsed_s"] >= uu.QUIET_SECONDS, "step 12b: it stayed open until at least " + str(uu.QUIET_SECONDS) + " s: " + json.dumps(timeline))
    rec = (doc().get("recovery") or [{}])[-1]
    ok(rec.get("kind") == "late_write_possible" and rec.get("before") == initial_list, "step 12b: a recovery record was kept: " + json.dumps({k_: rec.get(k_) for k_ in ("kind", "before", "after", "observed")}))
    ok(len(posts()) == before + 1 and agh_list() == initial_list, "step 12b: never sent again")
    proxy("pass")
    save(after_12b_posts=len(posts()))


async def _info():
    async with AgentClient(f"https://127.0.0.1:{PORT}") as c:
        return await c.info()


# =========================================================================================================== step 13
def hold_apply():
    """Runs until the shell kills it: an apply whose answer the proxy holds back, so the process dies while the write is in flight."""
    proxy("pass")
    c, pv = preview()
    assert c == 200, (c, pv)
    proxy("delay", 90)
    save(hold_posts_before=len(posts()))
    print("HOLD: apply starts now; the proxy will hold the answer", flush=True)
    apply_(pv["hash"])      # blocks until the manager's own timeout or the kill


def after_restart():
    print("\n===== step 13: after the manager was killed mid-write")
    proxy("pass")
    s = state()
    d_ = doc()
    op = d_.get("operation") or {}
    ok(op.get("state") == "writing", f"step 13: the record the dead manager left says writing: {op.get('state')}")
    ok(len(posts()) == s["hold_posts_before"] + 1, "step 13: the write reached AdGuard Home exactly once (proxy log)")
    v = view()
    ok(v["operation"]["state"] in uu.OPEN_OPS and uu.OPEN_OPS, "step 13: a new manager finds it open (leased) and does not touch it: " + v["operation"]["state"])
    c, j = preview()
    ok(c == 409, "step 13: new changes wait: " + str(j.get("detail", ""))[:200])
    age = 0.0
    t_write = op.get("write_at") or op.get("updated_at")
    while True:
        age = (time.time() - __import__("datetime").datetime.fromisoformat(t_write).timestamp())
        if age > uu.OP_LEASE_SECONDS + 5:
            break
        time.sleep(5)
    settle_periodically()
    op = doc()["operation"]
    ok(op["state"] in ("applied", "applied_unverified"), f"step 13: settled by reading after the lease ({int(age)} s): {op['state']} {op.get('note')}")
    ok(len(posts()) == s["hold_posts_before"] + 1, "step 13: still exactly one write: no blind retry")
    ok(MINE in agh_list(), "step 13: AdGuard Home has the entry: " + json.dumps(agh_list()))
    E("restart_operation", {k_: op.get(k_) for k_ in ("state", "note", "action", "write_at", "finished_at")})

    print("\n===== step 14: withdraw and compare with the beginning")
    c, pv = preview("restore")
    c, r = apply_(pv["hash"])
    ok(c == 200 and r["applied"], "step 14: withdrawn: " + json.dumps(r))
    ok(yaml_upstreams() == OPERATOR and agh_list() == OPERATOR, "step 14: AdGuard Home's list is the original, byte for byte in its upstream_dns: " + json.dumps(yaml_upstreams()))
    E("agh_yaml_upstreams_final", yaml_upstreams())
    E("totals", {"dns_config_writes_through_proxy": len(posts()), "proof_calls_by_the_manager": CALLS["proof"]})


PH = {"prepare": prepare, "steps": steps, "hold-apply": hold_apply, "after-restart": after_restart}
PH[PHASE]()
print(f"\n{PHASE}: {passes} passed, {len(failures)} failed", flush=True)
for f in failures:
    print("   FAILED: " + f)
sys.exit(1 if failures else 0)
