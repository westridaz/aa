#!/usr/bin/env python3
"""R6.3 C2 reconciliation, REAL manager code -> REAL agent binary -> REAL Unbound (17 December 2026).

The live acceptance found that the manager never recognised a finished installation. The manager's unit tests used a fake agent whose
PUT answered with a full status, a contract the agent never had. This driver uses nothing fake on the path under test:

  * the manager is the real application (routes, database, PKI, AgentClient over mutual TLS), driven in-process with TestClient and
    WITHOUT its background sync loop, so nothing but the Unbound installation is ever sent to the host;
  * the agent is the real binary, enrolled with a certificate the manager's real CA signed, running as a systemd service;
  * Unbound is installed by the agent from the real distribution packages.

Each invocation is one phase and one NEW manager process (so a manager restart is part of every phase); the database, CA and keys
persist in RECON_DIR.  Phases:  setup | install | reconcile | recover | agent-restart | negative | after-reboot
          adopt-fixture | adopt | adopt-after-reboot   (R6.3 C3: adoption of an Unbound the OPERATOR installed; no installation by the agent)

Environment: RECON_DIR, RECON_MODE=local|ssh, RECON_SSH (ssh command prefix, ssh mode), RECON_AGENT_PORT (the port the manager uses),
RECON_ENROLL_HOST (how the host reaches this process during enrollment). Run from the backend directory. Run only on disposable hosts.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import shlex
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, os.getcwd())   # the backend directory: `app` is the manager package
D = Path(os.environ["RECON_DIR"])
D.mkdir(parents=True, exist_ok=True)
MODE = os.environ.get("RECON_MODE", "local")
SSH = os.environ.get("RECON_SSH", "")
PORT = int(os.environ.get("RECON_AGENT_PORT", "8443"))
ENROLL_HOST = os.environ.get("RECON_ENROLL_HOST", "127.0.0.1")
PHASE = sys.argv[1]
THROWAWAY = "recon-Passw0rd-123"     # a throwaway local test database only

keys = D / "keys.json"
if not keys.exists():
    from cryptography.fernet import Fernet
    keys.write_text(json.dumps({"fernet": Fernet.generate_key().decode(), "secret": os.urandom(32).hex()}))
k = json.loads(keys.read_text())
os.environ.update({"DATABASE_URL": f"sqlite:///{D}/manager.db", "SECRET_KEY": k["secret"], "FERNET_KEY": k["fernet"],
                   "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": THROWAWAY, "PUBLIC_BASE_URL": "http://testserver",
                   "FRONTEND_URL": "http://testserver", "CORS_ORIGINS": "http://testserver", "SYNC_INTERVAL_SECONDS": "86400",
                   "PKI_DIR": str(D / "pki"), "AGENT_BIN_DIR": str(D / "agent-bin")})

from fastapi.testclient import TestClient  # noqa: E402
from sqlmodel import Session, select  # noqa: E402

from app import unbound_install as ui  # noqa: E402
from app.agent_client import AgentClient  # noqa: E402
from app.capabilities import agent_capabilities  # noqa: E402
from app.certs import AGENT_MTLS_MARKER  # noqa: E402
from app.database import engine, init_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Agent, InstallMethod, Role, Server, UnboundConfig, User, Zone  # noqa: E402
from app.pki import load_pki, sign_agent_csr  # noqa: E402
from app.security import encrypt_secret, hash_password  # noqa: E402

failures: list[str] = []


def ok(cond, msg):
    print(("PASS: " if cond else "FAIL: ") + msg, flush=True)
    if not cond:
        failures.append(msg)


def hx(cmd, check=True, timeout=900):
    """Run a command as root on the host under test."""
    argv = ["sudo", "bash", "-c", cmd] if MODE == "local" else shlex.split(SSH) + ["sudo bash -c " + shlex.quote(cmd)]
    r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise SystemExit(f"FAILED on host: {cmd}\n{r.stdout}\n{r.stderr}")
    return (r.stdout or "").strip()


def snap():
    """What must NOT change while the manager reconciles an installation that is already healthy."""
    return {
        "unbound_pid": hx("systemctl show -p MainPID --value unbound"),
        "unbound_since": hx("systemctl show -p ActiveEnterTimestampMonotonic --value unbound"),
        "resolved_pid": hx("systemctl show -p MainPID --value systemd-resolved"),
        "resolved_since": hx("systemctl show -p ActiveEnterTimestampMonotonic --value systemd-resolved"),
        "dpkg_log": hx("wc -c < /var/log/dpkg.log"),
        "apt_history": hx("wc -c < /var/log/apt/history.log"),
        "fragment": hx("sha256sum /etc/unbound/unbound.conf.d/90-adguard-admin.conf | cut -d' ' -f1"),
        "resolv": hx("sha256sum /etc/resolv.conf | cut -d' ' -f1"),
        "pkg_ops": hx("ps -eo args | grep -E '(^| )(apt|apt-get|dpkg)( |$)' | grep -v grep | wc -l"),
    }


def state() -> dict:
    p = D / "state.json"
    return json.loads(p.read_text()) if p.exists() else {}


def save(**kw):
    s = state()
    s.update(kw)
    (D / "state.json").write_text(json.dumps(s, indent=1))


client = TestClient(app, base_url="http://testserver")   # no lifespan: the sync loop never runs


def headers():
    r = client.post("/api/auth/token", data={"username": "admin", "password": THROWAWAY})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def sid():
    return state()["server_id"]


def view(h):
    return client.get(f"/api/servers/{sid()}/unbound/install", headers=h).json()


def drive():
    with Session(engine) as s:
        return asyncio.run(ui.drive_server(s, s.get(Server, sid())))


def ops(h):
    return [o for o in client.get("/api/encrypted-dns/operations", headers=h).json()["operations"] if o["type"] == "unbound_install"]


def agent_get():
    async def go():
        async with AgentClient(f"https://127.0.0.1:{PORT}") as c:
            return await c.get_role("unbound")
    return asyncio.run(go())


def wait_ready(h, seconds, label, allowed=("installing", "retrying", "not_verified", "unavailable", "ready")):
    seen, end = [], time.time() + seconds
    while time.time() < end:
        p = drive()
        if not seen or seen[-1] != p:
            seen.append(p)
            print(f"   [{label}] manager phase: {p}", flush=True)
        ok_ = all(x in allowed for x in seen)
        if p == "ready":
            return seen
        if not ok_:
            break
        time.sleep(3)
    return seen


# ------------------------------------------------------------------------------------------------------------------------------ setup
def setup():
    init_db()
    with Session(engine) as s:
        s.add(User(username="admin", role=Role.admin, is_active=True, hashed_password=hash_password(THROWAWAY)))
        s.commit()
        pki = load_pki(s)

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            cert = sign_agent_csr(pki.ca_cert_pem, pki.ca_key_pem, req["csr_pem"], name="recon-host", address="127.0.0.1")
            body = json.dumps({"agent_id": 1, "name": "recon-host", "cert_pem": cert, "ca_pem": pki.ca_cert_pem, "not_after": "2036-01-01T00:00:00Z"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("0.0.0.0", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    ok(hx("dpkg -s unbound >/dev/null 2>&1; echo $?") != "0", "Unbound is NOT installed before anything is approved")
    hx("test -x /usr/local/bin/adguard-admin-agent")
    out = hx(f"/usr/local/bin/adguard-admin-agent enroll --url http://{ENROLL_HOST}:{port} --token recon --listen 0.0.0.0:8443 --address 127.0.0.1 --name recon-host")
    print(out)
    srv.shutdown()
    hx("""cat > /etc/systemd/system/adguard-admin-agent.service <<'U'
[Unit]
Description=adguard-admin agent (reconciliation test)
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=/usr/local/bin/adguard-admin-agent serve
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
U
systemctl daemon-reload && systemctl enable --now adguard-admin-agent""")
    # the certificate the agent actually holds is the one the manager must record
    cert_pem = hx("cat /etc/adguard-admin-agent/agent.crt")
    zone = Zone(name="Recon", slug="recon")
    with Session(engine) as s:
        s.add(zone)
        s.commit()
        s.refresh(zone)
        agent = Agent(name="recon-host", url=f"https://127.0.0.1:{PORT}", address="127.0.0.1", port=PORT, zone_id=zone.id, cert_pem=cert_pem,
                      hostname="recon-host", os="linux", arch="amd64", version="recon")
        s.add(agent)
        s.commit()
        s.refresh(agent)
        for _ in range(60):
            try:
                async def info():
                    async with AgentClient(agent.url) as c:
                        return await c.info()
                agent.info = asyncio.run(info())
                break
            except Exception as exc:  # noqa: BLE001
                last = exc
                time.sleep(2)
        else:
            raise SystemExit(f"the real agent never answered over mutual TLS: {last}")
        ok(ui.CAP_INSTALL in agent_capabilities(agent.info), "the real agent lists " + ui.CAP_INSTALL + " over real mutual TLS")
        s.add(agent)
        server = Server(name="recon-host", zone_id=zone.id, enabled=True, url="http://127.0.0.1:3000", username="admin",
                        password_enc=encrypt_secret("unused"), agent_id=agent.id, tls_cert=AGENT_MTLS_MARKER,
                        install_method=InstallMethod.docker, dns_port=53, agent_state={"state": "ready"})
        s.add(server)
        s.commit()
        s.refresh(server)
        save(server_id=server.id, agent_id=agent.id, boot_before=hx("cat /proc/sys/kernel/random/boot_id"))


# ------------------------------------------------------------------------------------------------------------------------------ install
def install():
    h = headers()
    r = client.put(f"/api/servers/{sid()}/unbound/install", json={}, headers=h)
    ok(r.status_code == 200, "the operator asks for an installation (intent only)")
    v = view(h)
    ok(v["phase"] == "awaiting_approval" and v["plan"], f"the host's facts produce a plan; phase {v['phase']}")
    ok(hx("dpkg -s unbound >/dev/null 2>&1; echo $?") != "0", "asking, and seeing the plan, installed nothing")
    ok(agent_get().get("desired_hash") in (None, ""), "the agent was sent no specification before approval")
    r = client.post(f"/api/servers/{sid()}/unbound/install/approve", json={"plan_hash": v["plan"]["plan_hash"]}, headers=h)
    ok(r.status_code == 200, "explicit approval bound to the plan hash")
    seen, active = [], False
    end = time.time() + 900
    while time.time() < end:
        p = drive()
        if not seen or seen[-1] != p:
            seen.append(p)
            print(f"   [install] manager phase: {p}", flush=True)
        if p != "ready" and ops(h):
            active = True
        if p == "ready":
            break
        if p in ("failed", "blocked", "refused"):
            break
        time.sleep(3)
    ok(seen and seen[-1] == "ready", f"the manager reaches Ready by itself after the asynchronous installation; phases seen {seen}")
    ok(active, "Active operations showed the installation while it ran")
    ok(not ops(h), "Active operations cleared after verified completion")
    v = view(h)
    ok(v["managed"] is True and v["verification"]["ready"] is True and not v["verification"]["stale"], "ownership established from verified evidence")
    st = agent_get()
    ok(st["install"]["plan_hash"] == v["approval"]["plan_hash"], "the host's installation record carries the approved plan hash")
    ok(st["desired_hash"] == st["applied_hash"], "the agent applied what it was sent")
    ok(hx("systemctl is-active unbound") == "active" and hx("systemctl is-enabled unbound") == "enabled", "Unbound is active and enabled")
    ok(hx("ss -H -lntup | grep -E ':53 ' | grep -ci unbound || true") == "0", "no Unbound listener on port 53")
    save(after_install=snap(), boot_id=hx("cat /proc/sys/kernel/random/boot_id"))


# ------------------------------------------------------------------------------------------------------------------------------ reconcile
def reconcile():
    with __import__("sqlite3").connect(D / "manager.db") as c:   # durable state, read before this process has talked to anyone
        row = c.execute("select managed, state from unboundconfig").fetchone()
    ok(row and row[0] == 1 and row[1] == "managed", f"the new manager process finds ownership in its database alone: {row}")
    h = headers()
    before = snap()
    for i in range(6):
        ok(drive() == "ready", f"reconciliation pass {i + 1} stays Ready")
        time.sleep(1)
    after = snap()
    ok(before == after, "repeated reconciliation changed nothing on the host (no package operation, no service restart, no file change)")
    ok(not ops(h) and view(h)["phase"] == "ready", "Active operations stay clear; the Resolver view says Ready and managed")
    ok(after["unbound_pid"] == state()["after_install"]["unbound_pid"], "Unbound kept its process id")
    ok(before["dpkg_log"] == state()["after_install"]["dpkg_log"], "dpkg was not run again")


def recover():
    """The state the old build left on TEST-UNBOUND: installed and healthy on the host, the manager stuck on 'installing'."""
    h = headers()
    before = snap()
    with Session(engine) as s:
        cfg = s.exec(select(UnboundConfig)).one()
        inst = dict(cfg.install)
        inst.update(phase="installing", agent={}, reason=None)
        cfg.install, cfg.managed, cfg.state = inst, False, "discovered_unmanaged"
        s.add(cfg)
        s.commit()
    v = view(h)
    ok(v["phase"] == "installing" and v["managed"] is False, "reproduced the live symptom: installing, not managed")
    p = drive()
    ok(p == "ready", f"the corrected manager recognises the existing healthy installation: {p}")
    v = view(h)
    ok(v["managed"] is True and v["phase"] == "ready", "managed and Ready, ownership re-established from matching approval, record and fresh report")
    ok(not ops(h), "Active operations cleared")
    ok(before == snap(), "recovery changed nothing on the host (same Unbound PID, no packages, no restart, resolver untouched)")


def agent_restart():
    h = headers()
    before = snap()
    hx("systemctl restart adguard-admin-agent")
    seen = wait_ready(h, 180, "agent-restart")
    ok(seen and seen[-1] == "ready", f"after an agent restart the manager returns to Ready; phases {seen}")
    ok(all(p in ("ready", "installing", "unavailable") for p in seen), "no failed or unverified state was reported for a healthy host")
    ok(before == snap(), "an agent restart changed nothing on Unbound or the resolver")
    ok(view(h)["managed"] is True, "ownership survived the agent restart")


def negative():
    h = headers()
    before = snap()
    hx("systemctl stop unbound")
    seen = []
    end = time.time() + 150
    while time.time() < end:
        p = drive()
        if not seen or seen[-1] != p:
            seen.append(p)
        if p not in ("ready",):
            break
        time.sleep(3)
    ok(seen and "ready" not in seen[-1:], f"a stopped Unbound never reads as Ready; phase {seen[-1] if seen else None}")
    v = view(h)
    ok(v["managed"] is True, "ownership is kept; the phase tells the truth")
    ok(bool(ops(h)), "Active operations shows the unhealthy installation")
    hx("systemctl start unbound")
    seen = wait_ready(h, 240, "restored")
    ok(seen and seen[-1] == "ready", f"verified again after the operator restarts Unbound; phases {seen}")
    # an approval that no longer matches the host's record is not trusted
    with Session(engine) as s:
        cfg = s.exec(select(UnboundConfig)).one()
        good = dict(cfg.install)
        bad = dict(good)
        bad["approval"] = dict(good["approval"], plan_hash="f" * 64)
        cfg.install = bad
        s.add(cfg)
        s.commit()
    p = drive()
    ok(p != "ready", f"a mismatched approved plan is never Ready: {p}")
    with Session(engine) as s:
        cfg = s.exec(select(UnboundConfig)).one()
        cfg.install = good
        s.add(cfg)
        s.commit()
    ok(drive() == "ready", "restoring the matching approval restores Ready")
    ok(snap()["dpkg_log"] == before["dpkg_log"], "no package operation happened during the negative cases")
    save(after_install=snap())     # the operator's own stop/start above legitimately gave Unbound a new process id: the baseline moves


def after_reboot():
    h = headers()
    s0 = state()
    now = hx("cat /proc/sys/kernel/random/boot_id")
    ok(now != s0["boot_id"], f"the host really rebooted: {s0['boot_id'][:8]} -> {now[:8]}")
    seen = wait_ready(h, 420, "after-reboot")
    ok(seen and seen[-1] == "ready", f"the manager returns to Ready after the reboot; phases {seen}")
    after = snap()
    ok(hx("systemctl is-active unbound") == "active" and hx("systemctl is-enabled unbound") == "enabled", "Unbound came back by itself")
    ok(after["dpkg_log"] == s0["after_install"]["dpkg_log"], "no package operation after the reboot")
    ok(after["fragment"] == s0["after_install"]["fragment"] and after["resolv"] == s0["after_install"]["resolv"], "configuration and resolver unchanged")
    st = agent_get()
    ok(any(b.get("boot_id") == now for b in st["install"].get("reboot_verified") or []), "the agent recorded the new boot as verified")
    v = view(h)
    ok(v["managed"] is True and v["phase"] == "ready" and not ops(h), "Managed, Ready, and no active operation")


# ------------------------------------------------------------------------------------------------------------------------------ R6.3 C3 adoption
OPCONF = """# The operator's own configuration. AdGuard Admin never edits this file.
server:
    interface: 127.0.0.1
    interface: ::1
    interface: 127.0.0.1@8535
    interface: ::1@8535
    port: 5335
    tls-port: 8535
    tls-service-key: "/etc/unbound/local-dot.key"
    tls-service-pem: "/etc/unbound/local-dot.pem"
    do-ip6: yes
    num-threads: 1
    prefetch: no
    hide-identity: yes
    verbosity: 1
    access-control: 127.0.0.0/8 allow
    access-control: ::1/128 allow
"""
FRAG = "/etc/unbound/unbound.conf.d/zz-adguard-admin-adopted.conf"


def adopt_fixture():
    """The operator installs and configures Unbound by hand, exactly as on TEST-DNS (plain DNS on 5335, DoT on 8535). No agent involved."""
    hx("""export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
apt-get install -y -q -o DPkg::Lock::Timeout=300 --no-install-recommends unbound unbound-anchor dns-root-data openssl ca-certificates >/dev/null
systemctl stop unbound || true""", timeout=900)
    hx("cat > /etc/unbound/unbound.conf.d/10-operator.conf <<'U'\n" + OPCONF + "U")
    hx("""cd /etc/unbound && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout local-dot.key -out local-dot.pem -subj /CN=operator-dot -days 30 -addext "subjectAltName=IP:127.0.0.1" 2>/dev/null
chown root:unbound local-dot.key && chmod 0640 local-dot.key && chmod 0644 local-dot.pem
mkdir -p /var/lib/unbound && cp /usr/share/dns/root.key /var/lib/unbound/root.key && chown -R unbound:unbound /var/lib/unbound
unbound-checkconf >/dev/null && systemctl enable unbound >/dev/null 2>&1; systemctl restart unbound; sleep 2""")
    ok(hx("systemctl is-active unbound") == "active", "the operator's own Unbound is running")
    save(boot_id=hx("cat /proc/sys/kernel/random/boot_id"), adopt_before=asnap())


def asnap():
    """Everything adoption must not change (the agent's own fragment is excluded from the file tree)."""
    return {
        "service": hx("systemctl show unbound -p MainPID -p ActiveEnterTimestamp | tr '\\n' ' '"),
        "tree": hx("cd /etc/unbound && find . -type f ! -name zz-adguard-admin-adopted.conf | sort | xargs sha256sum | sha256sum | cut -d' ' -f1"),
        "dot_serial": hx("echo | openssl s_client -connect 127.0.0.1:8535 -servername x 2>/dev/null | openssl x509 -noout -serial"),
        "listeners": hx("ss -H -lntup | grep unbound | awk '{print $1, $5}' | sort | tr '\\n' ';'"),
        "resolv": hx("sha256sum /etc/resolv.conf | cut -d' ' -f1"),
        "dpkg_log": hx("wc -c < /var/log/dpkg.log"),
    }


def aview(h):
    return client.get(f"/api/servers/{sid()}/unbound/adopt", headers=h).json()


def apost(h, path, body=None):
    time.sleep(3.2)   # the manager's discovery throttle
    return client.post(f"/api/servers/{sid()}/unbound/adopt/{path}", json=body or {}, headers=h)


def agent_adopt_status():
    async def go():
        async with AgentClient(f"https://127.0.0.1:{PORT}") as c:
            return await c.unbound_adopt("status")
    return asyncio.run(go())


def mgr_poll():
    from app import unbound_adopt as ua
    with Session(engine) as s:
        asyncio.run(ua.poll(s, s.get(Server, sid())))


def db_state():
    with __import__("sqlite3").connect(D / "manager.db") as c:
        return c.execute("select state, managed from unboundconfig").fetchone()


def fragment_apply(h, opts, override=None, label=""):
    r = apost(h, "preview", {"level": "fragment", "options": opts, "override": override or {}})
    ok(r.status_code == 200, f"{label}preview accepted by the real agent through the real manager: {r.status_code} {r.text[:200]}")
    pv = r.json()["preview"]["response"]
    return pv


def adopt():
    h = headers()
    before = state()["adopt_before"]
    ok(agent_adopt_status()["state"] == "none", "the real agent reports nothing adopted yet")
    # --- discovery through the real manager and real agent
    r = client.post(f"/api/servers/{sid()}/unbound/discover", headers=h)
    ok(r.status_code == 200, f"manager discovery of the operator's Unbound: {r.status_code}")
    v = aview(h)
    ok(v["state"] == "discovered_unmanaged" and v["available"] and v["capability"]["listed"], f"discovered, unmanaged, adoption available: {v['state']} {v['refusal']}")
    ok(asnap() == before, "discovery changed nothing on the host")

    # --- observe-only adoption
    r = apost(h, "preview", {"level": "observe"})
    ok(r.status_code == 200 and r.json()["preview"]["response"]["refusals"] == [], f"observe preview: {r.status_code}")
    ph = r.json()["preview"]["response"]["preview_hash"]
    ok(not hx(f"test -e {FRAG} && echo yes || true"), "the preview wrote no fragment")
    r = apost(h, "apply", {"preview_hash": ph})
    ok(r.status_code == 200 and r.json()["state"] == "observed_only", f"observe-only adoption: {r.status_code} {r.json().get('state')}")
    ok(asnap() == before and not hx(f"test -e {FRAG} && echo yes || true"), "observe-only adoption wrote nothing on the host (PID, tree, DoT certificate, listeners identical)")
    ok(agent_adopt_status()["state"] == "observed_only" and db_state() == ("observed_only", 0), f"agent and manager database agree: {db_state()}")
    rec_path = r.json()["record"]["backup"]["path"]
    ok(rec_path == "", "observe-only took no rollback record because it changes nothing")
    r = apost(h, "release", {})
    ok(r.status_code == 200 and r.json()["state"] == "discovered_unmanaged", "observe-only release returns the host to discovered_unmanaged")

    # --- fragment adoption: preview, conflict, stale approval
    pv = fragment_apply(h, {"msg-cache-size": "64m", "hide-version": "yes", "prefetch": "yes"}, label="conflicting ")
    ok(any(x for x in pv["refusals"]) , f"prefetch conflicts with the operator's value and blocks without an override: {pv['refusals']}")
    pv = fragment_apply(h, {"msg-cache-size": "64m", "hide-version": "yes", "prefetch": "yes"}, {"prefetch": True}, "approved-override ")
    ok(pv["refusals"] == [] and "msg-cache-size: 64m" in pv["fragment"], "the exact fragment is shown")
    ok(asnap() == before and not hx(f"test -e {FRAG} && echo yes || true"), "the preview wrote nothing")
    orig = hx("cat /etc/unbound/unbound.conf.d/10-operator.conf | base64 -w0")
    hx("echo '    # edited by the operator after the preview' >> /etc/unbound/unbound.conf.d/10-operator.conf")
    r = apost(h, "apply", {"preview_hash": pv["preview_hash"]})
    ok(r.status_code == 409, f"a stale approval is rejected over the real wire: {r.status_code}")
    ok(not hx(f"test -e {FRAG} && echo yes || true"), "the stale approval wrote no fragment")
    hx(f"echo {orig} | base64 -d > /etc/unbound/unbound.conf.d/10-operator.conf")
    ok(asnap()["tree"] == before["tree"], "the operator file was put back byte for byte")

    pv = fragment_apply(h, {"msg-cache-size": "64m", "hide-version": "yes", "prefetch": "yes"}, {"prefetch": True}, "fresh ")
    r = apost(h, "apply", {"preview_hash": pv["preview_hash"]})
    body = r.json()
    ok(r.status_code == 200 and body["state"] == "adopted_fragment" and not body["result"]["problems"], f"fragment adoption (real reload): {r.status_code} {body.get('state')} {(body.get('result') or {}).get('problems') or body.get('detail')}")
    after = asnap()
    ok(after == before, f"adoption did not change PID, start time, operator files, DoT certificate, listeners or resolver: {[k for k in after if after[k] != before[k]]}")
    ok(hx("unbound-checkconf -o msg-cache-size /etc/unbound/unbound.conf") == "67108864", "the real daemon's effective msg-cache-size is the approved one")
    ok(hx(f"stat -c %a {FRAG}") == "644" and "Managed by AdGuard Admin" in hx(f"head -1 {FRAG}"), "the single fragment is agent-owned and marked")
    ok(db_state() == ("adopted_fragment", 0), f"manager state is adopted_fragment and managed stays false: {db_state()}")
    rb_path = body["record"]["backup"]["path"]
    state_root = rb_path.rsplit("/adopt-backups/", 1)[0]
    ok(hx(f"test -f {rb_path} && stat -c %a {rb_path}") == "600", "the rollback record exists, root-only")
    ok(hx(f"grep -rl 'PRIVATE KEY' {state_root} 2>/dev/null || true") == "", "no private key material under the agent's unbound state")
    ok(hx(f"grep -c 'local-dot.key' {rb_path}") != "0" and hx(f"grep -c 'BEGIN' {rb_path} || true") == "0", "the record lists the operator's key by path and hash only")
    ok(bool(hx("grep -l 'PRIVATE KEY' /etc/unbound/local-dot.key")), "the operator's own key is still where it was")

    # --- the manager's reconcile hook reports drift and repairs nothing
    frag_good = hx(f"base64 -w0 {FRAG}")
    hx(f"echo '    verbosity: 3' >> {FRAG}")
    mgr_poll()
    ok(aview(h)["status"]["state"] == "drifted", f"drift is reported: {aview(h)['status']}")
    ok(hx(f"grep -c 'verbosity: 3' {FRAG}") == "1", "the manager did not repair the drift")
    hx(f"echo {frag_good} | base64 -d > {FRAG}")
    mgr_poll()
    ok(aview(h)["status"]["state"] == "adopted_fragment", "status returns to adopted_fragment when the fragment is as written")

    # --- rollback to the operator's own state
    r = apost(h, "rollback")
    rj = r.json() if r.status_code == 200 else {}
    ok(r.status_code == 200 and rj.get("state") == "discovered_unmanaged",
       f"rollback: http {r.status_code}, state {rj.get('state')}, problems {(rj.get('result') or {}).get('problems') or r.text[:300]}")
    ok(not hx(f"test -e {FRAG} && echo yes || true"), "the fragment is gone")
    ok(asnap() == before, "after rollback the host is exactly the operator's (PID, files, certificate, listeners)")
    ok(hx("unbound-checkconf -o msg-cache-size /etc/unbound/unbound.conf") != "67108864", "the fragment's value is no longer in force")

    # --- adopt again, release and remove
    pv = fragment_apply(h, {"msg-cache-size": "32m"}, label="second ")
    r = apost(h, "apply", {"preview_hash": pv["preview_hash"]})
    ok(r.status_code == 200 and r.json()["state"] == "adopted_fragment", "adopted again")
    r = apost(h, "release", {"remove_fragment": True})
    gone, a2 = not hx(f"test -e {FRAG} && echo yes || true"), asnap()
    ok(r.status_code == 200 and gone and a2 == before,
       f"release with removal leaves the operator's host untouched: http {r.status_code}, fragment gone {gone}, changed {[k for k in a2 if a2[k] != before[k]]}, "
       f"state {r.json().get('state') if r.status_code == 200 else r.text[:300]}, result {(r.json().get('result') or {}).get('problems') if r.status_code == 200 else ''}")

    # --- leave it adopted for the reboot
    pv = fragment_apply(h, {"msg-cache-size": "64m", "hide-version": "yes"}, label="final ")
    r = apost(h, "apply", {"preview_hash": pv["preview_hash"]})
    ok(r.status_code == 200 and r.json()["state"] == "adopted_fragment", "left adopted at the fragment level")
    ok(asnap() == before, "final adoption changed nothing of the operator's")
    save(adopt_final=asnap(), adopt_fragment_sha=hx(f"sha256sum {FRAG} | cut -d' ' -f1"), boot_id=hx("cat /proc/sys/kernel/random/boot_id"))


def adopt_after_reboot():
    h = headers()
    s0 = state()
    now = hx("cat /proc/sys/kernel/random/boot_id")
    ok(now != s0["boot_id"], f"the host really rebooted: {s0['boot_id'][:8]} -> {now[:8]}")
    end = time.time() + 240
    while time.time() < end and hx("systemctl is-active unbound || true") != "active":
        time.sleep(3)
    ok(hx("systemctl is-active unbound") == "active", "the operator's Unbound is active after the reboot")
    ok(db_state() == ("adopted_fragment", 0), f"the new manager process finds the adoption in its database alone: {db_state()}")
    time.sleep(5)
    mgr_poll()
    v = aview(h)
    ok(v["status"]["state"] == "adopted_fragment", f"agent and manager agree after the reboot: {v['status']}")
    ok(hx(f"sha256sum {FRAG} | cut -d' ' -f1") == s0["adopt_fragment_sha"], "the fragment survived the reboot unchanged")
    a = asnap()
    ok(a["tree"] == s0["adopt_final"]["tree"] and a["dot_serial"] == s0["adopt_final"]["dot_serial"], "operator files and the DoT certificate are unchanged across the reboot")
    ok(hx("unbound-checkconf -o msg-cache-size /etc/unbound/unbound.conf") == "67108864", "the adopted option is in force after the reboot")
    ok(a["dpkg_log"] == s0["adopt_final"]["dpkg_log"], "no package operation happened")
    r = apost(h, "release", {"remove_fragment": True})
    ok(r.status_code == 200 and not hx(f"test -e {FRAG} && echo yes || true"), "release with removal after the reboot")



try:
    {"setup": setup, "install": install, "reconcile": reconcile, "recover": recover, "agent-restart": agent_restart,
     "negative": negative, "after-reboot": after_reboot, "adopt-fixture": adopt_fixture, "adopt": adopt,
     "adopt-after-reboot": adopt_after_reboot}[PHASE]()
except SystemExit:
    raise
except Exception as exc:  # noqa: BLE001
    import traceback
    traceback.print_exc()
    failures.append(f"exception: {exc}")
print(f"=== phase {PHASE}: {'FAILED' if failures else 'PASSED'} ({len(failures)} failures)")
sys.exit(1 if failures else 0)
