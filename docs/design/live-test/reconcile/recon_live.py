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
          cfg-adopted | cfg-managed   (R6.3 C4: the managed configuration lifecycle, run after `adopt` and after `reconcile` respectively; the
          reboot phases check what C4 left behind)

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
        "apt_history": hx("wc -c < /var/log/apt/history.log 2>/dev/null || echo 0"),  # a fresh Debian cloud image may not have the file before the first apt run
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
    cfg_after_reboot(h)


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
    # These disposable hosts have no IPv6 route to the internet. Measured: on Unbound 1.13.1 a cold lookup of dnssec-failed.org then never finishes
    # without this line (qname-minimisation: no or do-ip6: no also fix it); on 1.17 and newer it is only slow. See docs/design/encrypted-dns-r63-c4.md.
    prefer-ip4: yes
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
    cfg_after_reboot(h)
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
    if not (r.status_code == 200 and not hx(f"test -e {FRAG} && echo yes || true")):
        print("   [diagnostic] release answered", r.status_code, "history tail:", json.dumps((r.json().get("history") or [])[-3:])[:1800])
    ok(r.status_code == 200 and not hx(f"test -e {FRAG} && echo yes || true"), "release with removal after the reboot")



# ------------------------------------------------------------------------------------------------------------------------------ R6.3 C4 configuration
PROBE = r"""
import socket, struct, sys, time, json, os
port, stop, out = int(sys.argv[1]), sys.argv[2], sys.argv[3]
def query(family, addr):
    q = struct.pack(">HHHHHH", 0x4321, 0x0100, 1, 0, 0, 0) + b"\x0acloudflare\x03com\x00" + struct.pack(">HH", 1, 1)
    s = socket.socket(family, socket.SOCK_DGRAM); s.settimeout(1.5)
    try:
        s.sendto(q, (addr, port)); r = s.recv(512)
        return "ok" if (r[3] & 15) == 0 and struct.unpack(">H", r[6:8])[0] > 0 else "wrong"
    except socket.timeout:
        return "timeout"
    except OSError:
        return "error"
    finally:
        s.close()
n = {"ok": 0, "wrong": 0, "timeout": 0, "error": 0}
longest = 0.0; t0 = time.time(); i = 0
while not os.path.exists(stop):
    a = time.time()
    r = query(*((socket.AF_INET, "127.0.0.1") if i % 2 == 0 else (socket.AF_INET6, "::1"))); i += 1
    n[r] += 1; longest = max(longest, time.time() - a); time.sleep(0.05)
n.update(seconds=round(time.time() - t0, 1), slowest_s=round(longest, 3), queries=i)
open(out, "w").write(json.dumps(n))
"""


class Probe:
    """Continuous DNS regression measurement on the host while operations run: a query every ~50 ms over IPv4 and IPv6, from the host itself.
    It is evidence DURING the operations; the before/after checks around them are separate statements."""
    def __init__(self, port):
        self.port = port
        hx("rm -f /tmp/c4probe.stop /tmp/c4probe.json; cat > /tmp/c4probe.py <<'P'\n" + PROBE + "P")
        hx(f"nohup python3 /tmp/c4probe.py {port} /tmp/c4probe.stop /tmp/c4probe.json >/dev/null 2>&1 &")
        time.sleep(2)

    def stop(self, label):
        hx("touch /tmp/c4probe.stop")
        for _ in range(30):
            r = hx("cat /tmp/c4probe.json 2>/dev/null || true")
            if r:
                break
            time.sleep(1)
        res = json.loads(r) if r else {}
        print(f"   [continuous DNS during {label}] {res}", flush=True)
        ok(bool(res) and res["queries"] > 50, f"{label}: the continuous probe ran ({res.get('queries')} queries over {res.get('seconds')} s)")
        ok(res.get("wrong", 1) == 0 and res.get("error", 1) == 0, f"{label}: no wrong answer and no socket error during the operations ({res.get('wrong')} wrong, {res.get('error')} errors)")
        print(f"   [{label}] timeouts during operations (reported, not asserted): {res.get('timeout')} of {res.get('queries')}; slowest query {res.get('slowest_s')} s", flush=True)
        return res


def cview(h):
    return client.get(f"/api/servers/{sid()}/unbound/config", headers=h).json()


def cpost(path, body=None):
    return client.post(f"/api/servers/{sid()}/unbound/config/{path}", json=body or {}, headers=headers())


def cwait(h, op_id, seconds=900):
    """GET-only reconciliation of one operation, as the page does it: never a second apply."""
    end, last = time.time() + seconds, None
    while time.time() < end:
        r = client.get(f"/api/servers/{sid()}/unbound/config/operations/{op_id}", headers=h)
        last = r.json()
        if r.status_code == 200 and last.get("outcome"):
            return last
        time.sleep(2)
    return last


def cfg_change(h, label, set_=None, unset=None, override=None, expand=None, kind="apply", expect="committed"):
    r = cpost("preview", {"kind": kind, "set": set_ or {}, "unset": unset or [], "override": override or {}, "expand": expand or []})
    ok(r.status_code == 200, f"{label}: preview accepted by the real agent through the real manager: {r.status_code} {r.text[:200]}")
    pv = r.json()["preview"]["response"]
    ok(pv["refusals"] == [], f"{label}: no refusals: {pv['refusals']}")
    before_calls = None
    r = cpost("apply", {"preview_hash": pv["preview_hash"]})
    ok(r.status_code == 202, f"{label}: the apply is accepted as a START (202), not as a result: {r.status_code} {r.text[:200]}")
    op = r.json()["operations"][0]
    ok(op["outcome"] in ("", "committed"), f"{label}: the start answer is not claimed as a failure: {op['outcome']!r}")
    done = cwait(h, op["id"])
    ok(done and done["outcome"] == expect, f"{label}: outcome {done and done['outcome']} (wanted {expect}); problems {done and done.get('problems')}")
    if expect == "committed":
        ok(done["approval"] == "approved" and done["application"] == "reloaded" and done["verification"] == "passed",
           f"{label}: approval, application and verification are separate facts and all passed: {done['approval']}/{done['application']}/{done['verification']}")
    return pv, done


def cfg_host_facts():
    return {"service": hx("systemctl show unbound -p MainPID -p ActiveEnterTimestamp | tr '\\n' ' '"),
            "dpkg_log": hx("wc -c < /var/log/dpkg.log"), "resolv": hx("sha256sum /etc/resolv.conf | cut -d' ' -f1"),
            "listeners": hx("ss -H -lntup | grep unbound | awk '{print $1, $5}' | sort | tr '\\n' ';'")}


def runtime(name):
    return hx(f"unbound-control get_option {name} 2>/dev/null || true")


CHANGES = [("msg-cache-size", "96m", "100663296"), ("rrset-cache-size", "48m", "50331648"), ("prefetch-key", "yes", "yes"), ("cache-min-ttl", "30", "30"),
           ("cache-max-ttl", "7200", "7200"), ("serve-expired", "yes", "yes"), ("qname-minimisation", "no", "no"), ("harden-below-nxdomain", "yes", "yes"),
           ("harden-glue", "no", "no"), ("hide-version", "yes", "yes"), ("verbosity", "2", "2"), ("log-servfail", "yes", "yes")]


def cfg_common(h, target, expand_needed):
    """Everything C4 promises, through the real manager, the real agent and a real Unbound. `expand_needed`: adding an option is an expansion."""
    port = hx("unbound-checkconf -o port /etc/unbound/unbound.conf")
    ok(port.isdigit(), f"the resolver's plain DNS port is {port}")
    facts0 = cfg_host_facts()
    # a new manager process starts with no stored document: the first GET shows nothing until the operator refreshes (the page does the same)
    client.post(f"/api/servers/{sid()}/unbound/config/refresh", headers=h)
    v = cview(h)
    ok(v["available"] and v["document"] and v["document"]["writable"] and v["document"]["target"] == target, f"the document says target {v['document']['target']}, writable: {v['refusal']}")
    ok(len(v["document"]["options"]) == 17, "the real agent lists all 17 catalog options")
    rev0 = v["document"]["revision"]
    ok(v["document"]["in_sync"], f"the real runtime and the files agree before any change: {v['document']['reasons']}")
    list0 = hx("cd /etc/unbound && find . -type f ! -name zz-adguard-admin-adopted.conf ! -name 90-adguard-admin.conf | sort | xargs sha256sum")
    files0 = hx("cd /etc/unbound && find . -type f ! -name zz-adguard-admin-adopted.conf ! -name 90-adguard-admin.conf | sort | xargs sha256sum | sha256sum | cut -d' ' -f1")
    probe = Probe(int(port))
    try:
        # a preview changes nothing
        r = cpost("preview", {"set": {"cache-min-ttl": "30"}, "expand": ["cache-min-ttl"]})
        ok(r.status_code == 200 and cfg_host_facts() == facts0, "a preview changed nothing on the host")
        # a no-op is refused, not applied
        cur = [o for o in v["document"]["options"] if o["name"] == "hide-identity"][0]["effective"]
        r = cpost("preview", {"set": {"hide-identity": cur}, "expand": ["hide-identity"]})
        ok(r.status_code == 200 and any("nothing to change" in x or "already" in x for x in r.json()["preview"]["response"]["refusals"]),
           f"a no-op is refused: {r.json()['preview']['response']['refusals']}")
        # an option outside the catalog, and a listener, are refused before the agent is asked to apply anything
        for name, val in (("interface", "0.0.0.0"), ("port", "5336"), ("harden-dnssec-stripped", "no"), ("num-threads", "4")):
            r = cpost("preview", {"set": {name: val}})
            bad = r.status_code != 200 or bool(r.json()["preview"]["response"]["refusals"])
            ok(bad, f"{name}={val} is refused")
        if expand_needed:
            pvx = cpost("preview", {"set": {"cache-min-ttl": "30"}}).json()["preview"]["response"]
            ok(any("ownership expansion" in x for x in pvx["refusals"]), f"adding an option to the adopted fragment needs an explicit expansion: {pvx['refusals']}")
        # every change, one at a time, through the real transaction
        pids = set()
        for name, val, rt in CHANGES:
            eff = [o for o in cview(h)["document"]["options"] if o["name"] == name][0]["effective"]
            if eff.lower() == rt:   # a value already in effect is a no-op: use the opposite flag (or the next integer) so every change is a real one
                val = rt = {"yes": "no", "no": "yes"}.get(rt) or str(int(rt) + 1)
            exp = [name] if expand_needed and name not in [o["name"] for o in v["document"]["options"] if o["managed"]] else []
            ov = {name: True} if any(o["name"] == name and o["source"] == "operator_defined" for o in cview(h)["document"]["options"]) else {}
            if ov:
                exp = [name] if expand_needed else []
            pv, done = cfg_change(h, f"{name}={val}", {name: val}, override=ov, expand=exp)
            now = cfg_host_facts()
            ok(now["service"] == facts0["service"], f"{name}: same PID and service start time after the reload (not a restart)")
            got = runtime(name)
            ok(got.lower() == rt, f"{name}: the RUNNING process reports {got!r} (wanted {rt!r})")
            ok(now["listeners"] == facts0["listeners"] and now["resolv"] == facts0["resolv"] and now["dpkg_log"] == facts0["dpkg_log"], f"{name}: listeners, resolver and packages unchanged")
        # an operator edit after the preview makes the approval stale, and nothing is written
        r = cpost("preview", {"set": {"cache-min-ttl": "45"}, "expand": ["cache-min-ttl"] if expand_needed else []})
        pv = r.json()["preview"]["response"]
        fsha = hx("sha256sum /etc/unbound/unbound.conf.d/*adguard-admin*.conf | sha256sum | cut -d' ' -f1")
        had_op = hx("test -f /etc/unbound/unbound.conf.d/10-operator.conf && echo y || echo n") == "y"
        hx("echo '# edited by the operator after the preview' >> /etc/unbound/unbound.conf.d/10-operator.conf 2>/dev/null || echo '# edited by the operator after the preview' >> /etc/unbound/unbound.conf")
        time.sleep(1)
        r = cpost("apply", {"preview_hash": pv["preview_hash"]})
        op = (r.json().get("operations") or [{}])[0] if r.status_code == 202 else {}
        done = cwait(h, op["id"]) if op else None
        ok(done is not None and done["outcome"] in ("stale", "refused"), f"a stale approval is not applied: HTTP {r.status_code}, outcome {done and done['outcome']}")
        ok(hx("sha256sum /etc/unbound/unbound.conf.d/*adguard-admin*.conf | sha256sum | cut -d' ' -f1") == fsha, "the stale approval wrote nothing")
        hx("sed -i '/edited by the operator after the preview/d' /etc/unbound/unbound.conf.d/10-operator.conf /etc/unbound/unbound.conf 2>/dev/null || true")
        if not had_op:  # the harness created that file itself: leave the host as it was found
            hx("rm -f /etc/unbound/unbound.conf.d/10-operator.conf")
        # an explicit rollback goes back one revision through the same transaction
        rev = cview(h)["document"]["revision"]
        pv, done = cfg_change(h, "explicit rollback", kind="rollback")
        ok(cview(h)["document"]["revision"] == rev + 1 and done["kind"] == "rollback", "the rollback is a new revision, not a rewind of history")
        ok(runtime("log-servfail") == "no", f"after the rollback the running process no longer has the last change: log-servfail={runtime('log-servfail')}")
    finally:
        res = probe.stop(f"the {target} configuration operations")
    list1 = hx("cd /etc/unbound && find . -type f ! -name zz-adguard-admin-adopted.conf ! -name 90-adguard-admin.conf | sort | xargs sha256sum")
    if list1 != list0:
        print("   [diagnostic] operator-file listing before:\n" + list0 + "\n   [diagnostic] after:\n" + list1)
    ok(hx("cd /etc/unbound && find . -type f ! -name zz-adguard-admin-adopted.conf ! -name 90-adguard-admin.conf | sort | xargs sha256sum | sha256sum | cut -d' ' -f1") == files0,
       "no operator file changed during any operation")
    return port, rev0, res


def cfg_adopted():
    h = headers()
    before = state()["adopt_before"]
    ok(db_state() == ("adopted_fragment", 0), f"adopted at fragment level before C4 starts: {db_state()}")
    port, rev0, res = cfg_common(h, "adopted", True)
    # drift: a hand-edited fragment is reported and never repaired or written over
    frag_good = hx(f"base64 -w0 {FRAG}")
    hx(f"echo '    # hand edit' >> {FRAG}")
    mgr_poll()
    doc = client.post(f"/api/servers/{sid()}/unbound/config/refresh", headers=h).json()["document"]
    ok(doc["writable"] is False and "drift" in doc["why"].lower(), f"a hand-edited fragment is not writable: {doc['why']}")
    ok(hx(f"grep -c 'hand edit' {FRAG}") == "1", "the hand edit was not repaired")
    r = cpost("preview", {"set": {"verbosity": "3"}, "expand": ["verbosity"]})
    ok(r.status_code == 200 and r.json()["preview"]["response"]["refusals"], "no change is previewed on a drifted target")
    hx(f"echo {frag_good} | base64 -d > {FRAG}")
    client.post(f"/api/servers/{sid()}/unbound/config/refresh", headers=h)
    # leave it as the C3 phase left it (64m / hide-version) so the reboot phase can verify it
    pv, done = cfg_change(h, "restore msg-cache-size 64m", {"msg-cache-size": "64m"})
    v = cview(h)
    ok(v["document"]["in_sync"] and v["open_operation"] is None, f"in sync again, nothing open: {v['document']['reasons']}")
    a = asnap()
    ok(a["tree"] == before["tree"] and a["dot_serial"] == before["dot_serial"], "the operator's files and the DoT certificate are byte-identical after every C4 operation")
    ok(hx("unbound-checkconf -o msg-cache-size /etc/unbound/unbound.conf") == "67108864", "msg-cache-size is back at the C3 value")
    save(adopt_fragment_sha=hx(f"sha256sum {FRAG} | cut -d' ' -f1"), adopt_final=a, boot_id=hx("cat /proc/sys/kernel/random/boot_id"),
         cfg_revision=v["document"]["revision"], cfg_target="adopted")


def cfg_managed():
    h = headers()
    ok(view(h)["managed"] is True and view(h)["phase"] == "ready", "a fresh AdGuard Admin installation is managed and Ready before C4 starts")
    port, rev0, res = cfg_common(h, "managed", False)
    # C2's own check stays truthful: the manager still says Ready, and the agent's own record matches the file it now owns
    # the installation reconciler refreshes its own verification every 30 s; wait for that refresh (up to 3 minutes) and report what it said
    dv = drive()
    for _ in range(18):
        if dv == "ready":
            break
        time.sleep(10)
        dv = drive()
    if dv != "ready":
        print("   [diagnostic] drive() returned", dv, "failing checks:", [(c.get("id"), c.get("detail")) for c in (view(h).get("checks") or []) if c.get("status") not in ("pass", "skip", None)][:6], "phase:", view(h).get("phase"))
    ok(dv == "ready", "the installation reconciler agrees the managed file is as recorded (Ready)")
    pv, done = cfg_change(h, "managed cache back to defaults", {"msg-cache-size": "64m"})
    v = cview(h)
    ok(v["document"]["in_sync"], f"in sync: {v['document']['reasons']}")
    dv2 = drive()
    for _ in range(18):
        if dv2 == "ready":
            break
        time.sleep(10)
        dv2 = drive()
    ok(dv2 == "ready" and not ops(h), "still Ready, and no installation operation is active")
    save(after_install={**state().get("after_install", {}), **snap()}, cfg_revision=v["document"]["revision"], cfg_target="managed")


def cfg_after_reboot(h):
    """What C4 leaves behind must survive a REAL reboot and a NEW manager process."""
    s0 = state()
    if "cfg_revision" not in s0:
        return
    ok(db_state()[0] in ("adopted_fragment", "managed"), f"the manager still knows the host as {db_state()}")
    v = client.post(f"/api/servers/{sid()}/unbound/config/refresh", headers=h).json()
    d = v["document"]
    ok(d["target"] == s0["cfg_target"] and d["writable"] and d["revision"] == s0["cfg_revision"], f"revision {d['revision']} and target {d['target']} survived the reboot (wanted {s0['cfg_revision']})")
    ok(d["in_sync"], f"after the reboot the files and the freshly started process agree: {d['reasons']}")
    ok(v["open_operation"] is None and len(v["operations"]) >= 12, f"{len(v['operations'])} operation records are durable and none is open")
    ok(all(o["outcome"] for o in v["operations"]), "every operation has an outcome after the reboot")
    ok(runtime("msg-cache-size") == "67108864", f"the running process after the reboot has the approved value: {runtime('msg-cache-size')}")


# ------------------------------------------------------------------------------------------------------------------------------ R6.3 C4 corrective: DNSSEC measurement
DIAG = r"""
import socket, struct, sys, time, json, subprocess
def build(name, do=True):
    q = struct.pack(">HHHHHH", 0x5151, 0x0100, 1, 0, 0, 1 if do else 0)
    for l in name.split("."): q += bytes([len(l)]) + l.encode()
    q += b"\x00" + struct.pack(">HH", 1, 1)
    if do: q += b"\x00" + struct.pack(">HHIH", 41, 4096, 0x8000, 0)
    return q
def ask(proto, addr, port, name, timeout):
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    t0 = time.time(); kind = "answered"; rc = ad = None
    try:
        if proto == "udp":
            s = socket.socket(fam, socket.SOCK_DGRAM); s.settimeout(timeout); s.sendto(build(name), (addr, port)); r = s.recv(4096)
        else:
            s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(timeout); s.connect((addr, port)); q = build(name); s.sendall(struct.pack(">H", len(q)) + q)
            hdr = b""
            while len(hdr) < 2: hdr += s.recv(2 - len(hdr))
            n = struct.unpack(">H", hdr)[0]; r = b""
            while len(r) < n: r += s.recv(n - len(r))
        rc, ad = r[3] & 15, bool(r[3] & 0x20)
    except socket.timeout: kind = "timeout"
    except ConnectionRefusedError: kind = "refused"
    except OSError as e: kind = "transport:" + str(e)[:40]
    finally:
        try: s.close()
        except Exception: pass
    return {"proto": proto, "addr": addr, "name": name, "kind": kind, "rcode": rc, "ad": ad, "secs": round(time.time() - t0, 2)}
def sh(c): return subprocess.run(["bash", "-c", c], capture_output=True, text=True).stdout.strip()
out = []
def rec(label, r): r["step"] = label; out.append(r); print("DIAG " + json.dumps(r), flush=True)
print("DIAG-START " + json.dumps(sh("systemctl is-active unbound; ss -lntup | grep -E ':5335|:53 ' | head; journalctl -u unbound --no-pager -n 15 | tail -15")), flush=True)
def wait_port():
    for _ in range(60):
        if ask("tcp", "127.0.0.1", 5335, "cloudflare.com", 2)["kind"] == "answered": return
        time.sleep(1)
for fam, a in (("v4", "127.0.0.1"), ("v6", "::1")):
    for pr in ("udp", "tcp"):
        rec("warm-valid-" + fam, ask(pr, a, 5335, "cloudflare.com", 25))
        for i in range(3): rec("warm-bogus-" + fam, ask(pr, a, 5335, "dnssec-failed.org", 25))
for i in range(3):
    sh("systemctl reload unbound"); time.sleep(0.5)
    rec("cold-after-reload-bogus", ask("udp", "127.0.0.1", 5335, "dnssec-failed.org", 25))
    rec("after-reload-valid", ask("udp", "127.0.0.1", 5335, "cloudflare.com", 25))
    rec("after-reload-bogus-second", ask("udp", "127.0.0.1", 5335, "dnssec-failed.org", 25))
sh("systemctl restart unbound"); wait_port()
rec("cold-after-restart-bogus", ask("udp", "127.0.0.1", 5335, "dnssec-failed.org", 25))
rec("cold-after-restart-bogus-tcp6", ask("tcp", "::1", 5335, "dnssec-failed.org", 25))
for up in ("1.1.1.1", "9.9.9.9", "8.8.8.8"):
    rec("direct-upstream-bogus", ask("udp", up, 53, "dnssec-failed.org", 15))
    rec("direct-upstream-valid", ask("udp", up, 53, "cloudflare.com", 15))
print("DIAG-JOURNAL " + json.dumps(sh("journalctl -u unbound --no-pager -n 25 | tail -25")))
print("DIAG-VERSION " + json.dumps(sh("unbound -V | head -3; uname -r; nproc; free -m | head -2; ip -4 route; ip -6 route | head -3")))
json.dump(out, open("/tmp/c4diag.json", "w"))
"""


def dnssec_diag():
    """Measurement, not a pass/fail oracle for timing: valid and invalid names, cold and warm, IPv4/IPv6, UDP/TCP, and straight to public upstreams.
    The only assertions are the safety ones: a valid name must never come back without AD, and an invalid name must never come back NOERROR."""
    hx("cat > /tmp/c4diag.py <<'P'\n" + DIAG + "P")
    hx("rm -f /tmp/c4diag.out /tmp/c4diag.json /tmp/c4diag.done; (nohup sh -c 'python3 /tmp/c4diag.py > /tmp/c4diag.out 2>&1; touch /tmp/c4diag.done' >/dev/null 2>&1 &)")
    shown, end = 0, time.time() + 1300
    while time.time() < end:   # stream the measurement as it happens: a measurement that is killed must still have said what it saw
        lines = hx("cat /tmp/c4diag.out 2>/dev/null || true").splitlines()
        for ln in lines[shown:]:
            print(ln, flush=True)
        shown = len(lines)
        if hx("test -e /tmp/c4diag.done && echo y || true") == "y":
            break
        time.sleep(15)
    ok(hx("test -e /tmp/c4diag.done && echo y || true") == "y", "the DNSSEC measurement finished inside its limit")
    if hx("test -e /tmp/c4diag.json && echo y || true") != "y":
        print(hx("journalctl -u unbound --no-pager -n 40; systemctl status unbound --no-pager | head -12; ss -lntup | head -20", check=False)); return
    res = json.loads(hx("cat /tmp/c4diag.json"))
    valid = [r for r in res if r["name"] == "cloudflare.com" and r["addr"] in ("127.0.0.1", "::1") and r["kind"] == "answered"]
    ok(bool(valid) and all(r["rcode"] == 0 and r["ad"] for r in valid), f"every answered valid-name query is NOERROR with AD ({len(valid)} answered)")
    bogus = [r for r in res if r["name"] == "dnssec-failed.org" and r["addr"] in ("127.0.0.1", "::1") and r["kind"] == "answered"]
    ok(all(r["rcode"] == 2 for r in bogus), f"every answered invalid-name query is SERVFAIL, never NOERROR ({len(bogus)} answered)")
    unanswered = [r for r in res if r["name"] == "dnssec-failed.org" and r["addr"] in ("127.0.0.1", "::1") and r["kind"] != "answered"]
    print(f"   [dnssec diag] invalid-name queries: {len(bogus)} answered SERVFAIL, {len(unanswered)} unanswered inside 25 s: {[(r['step'], r['kind']) for r in unanswered]}", flush=True)
    slow = sorted(r["secs"] for r in bogus)
    print(f"   [dnssec diag] invalid-name answer times (s): {slow}", flush=True)

TRACE = r"""
import socket, struct, time, json, subprocess, re
def build(name, qtype=1, cd=False):
    q = struct.pack(">HHHHHH", 0x5252, 0x0110 if cd else 0x0100, 1, 0, 0, 1)
    for l in name.split("."): q += bytes([len(l)]) + l.encode()
    q += b"\x00" + struct.pack(">HH", qtype, 1) + b"\x00" + struct.pack(">HHIH", 41, 4096, 0x8000, 0)
    return q
def ask(name, qtype, cd, timeout):
    t0 = time.time(); kind = "answered"; rc = ad = None; n = 0
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(timeout)
    try:
        s.sendto(build(name, qtype, cd), ("127.0.0.1", 5335)); r = s.recv(65535); rc, ad, n = r[3] & 15, bool(r[3] & 0x20), (r[6] << 8) | r[7]
    except socket.timeout: kind = "timeout"
    return {"name": name, "qtype": qtype, "cd": cd, "kind": kind, "rcode": rc, "ad": ad, "answers": n, "secs": round(time.time() - t0, 2)}
def sh(c): return subprocess.run(["bash", "-c", c], capture_output=True, text=True).stdout.strip()
def rec(label, r): r["step"] = label; print("TRACE " + json.dumps(r), flush=True)
sh("printf 'server:\\n    verbosity: 4\\n    log-time-ascii: yes\\n' > /etc/unbound/unbound.conf.d/zz-c4trace.conf; systemctl restart unbound")
for _ in range(60):
    if ask("cloudflare.com", 1, False, 3)["kind"] == "answered": break
    time.sleep(1)
t0 = time.strftime("%Y-%m-%d %H:%M:%S")
rec("bogus-with-CD-bit-checking-disabled", ask("dnssec-failed.org", 1, True, 150))
rec("bogus-DNSKEY", ask("dnssec-failed.org", 48, True, 150))
rec("bogus-DS-of-parent-side", ask("dnssec-failed.org", 43, True, 150))
rec("bogus-validating", ask("dnssec-failed.org", 1, False, 200))
rec("bogus-validating-again", ask("dnssec-failed.org", 1, False, 25))
log = sh("journalctl -u unbound --no-pager --since '%s'" % t0)
open("/tmp/c4trace.log", "w").write(log)
print("TRACE-LINES %d" % len(log.splitlines()), flush=True)
for pat in ("timeout", "reply from", "sending query", "servfail", "validat", "bogus", "failed", "rto", "lame", "tcp"):
    print("TRACE-COUNT %s %d" % (pat, len(re.findall(pat, log, re.I))), flush=True)
tg = {}
for ln in log.splitlines():
    m = re.search(r"sending to target: <([^>]*)> (\S+)#53", ln)
    if m: tg.setdefault((m.group(1), m.group(2)), [0, 0])[0] += 1
    m = re.search(r"reply from <([^>]*)> (\S+)#53", ln)
    if m: tg.setdefault((m.group(1), m.group(2)), [0, 0])[1] += 1
for (zone, ip), (sent, got) in sorted(tg.items(), key=lambda kv: -kv[1][0])[:40]:
    print("TRACE-TARGET " + json.dumps({"zone": zone, "ip": ip, "sent": sent, "replies": got}), flush=True)
def direct(ip, proto, qtype):
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    t0 = time.time(); kind = "answered"; size = 0; tc = False
    try:
        if proto == "udp":
            s = socket.socket(fam, socket.SOCK_DGRAM); s.settimeout(6); s.sendto(build("dnssec-failed.org", qtype, True), (ip, 53)); r = s.recv(65535)
        else:
            s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(6); s.connect((ip, 53)); q = build("dnssec-failed.org", qtype, True); s.sendall(struct.pack(">H", len(q)) + q)
            h = b""
            while len(h) < 2: h += s.recv(2 - len(h))
            n = struct.unpack(">H", h)[0]; r = b""
            while len(r) < n: r += s.recv(n - len(r))
        size = len(r); tc = bool(r[2] & 2)
    except socket.timeout: kind = "timeout"
    except OSError as e: kind = "transport:" + str(e)[:30]
    return {"ip": ip, "proto": proto, "qtype": qtype, "kind": kind, "size": size, "truncated": tc, "secs": round(time.time() - t0, 2)}
for (zone, ip), _ in sorted(tg.items(), key=lambda kv: -kv[1][0])[:6]:
    if zone.rstrip(".") not in ("dnssec-failed.org", "org") and "failed" not in zone: continue
    for proto in ("udp", "tcp"):
        for qt in (1, 48):
            print("TRACE-DIRECT " + json.dumps(direct(ip, proto, qt)), flush=True)
print("TRACE-TIMEOUT-ADDRS " + json.dumps(sorted(set(re.findall(r"timeout[^\\n]*?(\\d+\\.\\d+\\.\\d+\\.\\d+|[0-9a-f:]{6,})", log, re.I)))[:40]), flush=True)
for ln in log.splitlines()[:60]: print("TRACE-HEAD " + ln[:220], flush=True)
for ln in [l for l in log.splitlines() if re.search(r"servfail|bogus|rrset failed|failed to|sending to target|reply from", l, re.I)][:150]: print("TRACE-KEY " + ln[:240], flush=True)
sh("rm -f /etc/unbound/unbound.conf.d/zz-c4trace.conf; systemctl restart unbound")
open("/tmp/c4trace.done", "w").write("1")
"""


def dnssec_trace():
    """Measurement: why does Unbound inside a QEMU guest need so long to answer the invalid-DNSSEC name?"""
    hx("cat > /tmp/c4trace.py <<'P'\n" + TRACE + "P")
    hx("rm -f /tmp/c4trace.out /tmp/c4trace.done; (nohup sh -c 'python3 /tmp/c4trace.py > /tmp/c4trace.out 2>&1' >/dev/null 2>&1 &)")
    shown, end = 0, time.time() + 1000
    while time.time() < end:
        lines = hx("cat /tmp/c4trace.out 2>/dev/null || true").splitlines()
        for ln in lines[shown:]:
            print(ln, flush=True)
        shown = len(lines)
        if hx("test -e /tmp/c4trace.done && echo y || true") == "y":
            break
        time.sleep(10)
    hx("rm -f /etc/unbound/unbound.conf.d/zz-c4trace.conf; systemctl restart unbound || true", check=False)
    ok(hx("test -e /tmp/c4trace.done && echo y || true") == "y", "the DNSSEC trace finished inside its limit")

VARIANTS = r"""
import socket, struct, time, json, subprocess, re, os
def build(name, qtype=1, cd=False):
    q = struct.pack(">HHHHHH", 0x5353, 0x0110 if cd else 0x0100, 1, 0, 0, 1)
    for l in name.split("."): q += bytes([len(l)]) + l.encode()
    q += b"\x00" + struct.pack(">HH", qtype, 1) + b"\x00" + struct.pack(">HHIH", 41, 4096, 0x8000, 0)
    return q
def ask(name, cd, timeout):
    t0 = time.time(); kind = "answered"; rc = None
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(timeout)
    try:
        s.sendto(build(name, 1, cd), ("127.0.0.1", 5335)); r = s.recv(65535); rc = r[3] & 15
    except socket.timeout: kind = "timeout"
    return kind, rc, round(time.time() - t0, 2)
def sh(c): return subprocess.run(["bash", "-c", c], capture_output=True, text=True).stdout.strip()
D = "/etc/unbound/unbound.conf.d/zz-c4variant.conf"
variants = [("baseline", ""), ("qname-minimisation-no", "qname-minimisation: no"), ("prefer-ip4", "prefer-ip4: yes"), ("do-ip6-no", "do-ip6: no"),
            ("harden-referral-path-no-and-glue", "harden-glue: no|    harden-referral-path: no"), ("target-fetch-policy-0", "target-fetch-policy: 0 0 0 0 0"), ("aggressive-nsec-no", "aggressive-nsec: no")]
for label, body in variants:
    open(D, "w").write("server:\n    " + (body or "verbosity: 1").replace("|", "\n") + "\n"); sh("systemctl restart unbound")
    for _ in range(60):
        if ask("cloudflare.com", False, 3)[0] == "answered": break
        time.sleep(1)
    print("VARIANT " + json.dumps({"variant": label, "cd_query": ask("dnssec-failed.org", True, 60), "validating_query": ask("dnssec-failed.org", False, 30), "second": ask("dnssec-failed.org", False, 10)}), flush=True)
sh("rm -f %s; systemctl restart unbound" % D)
open("/tmp/c4var.done", "w").write("1")
"""


def dnssec_variants():
    """Measurement: which Unbound setting makes the cold lookup of the invalid name finish on this version?"""
    hx("cat > /tmp/c4var.py <<'P'\n" + VARIANTS + "P")
    hx("rm -f /tmp/c4var.out /tmp/c4var.done; (nohup sh -c 'python3 /tmp/c4var.py > /tmp/c4var.out 2>&1' >/dev/null 2>&1 &)")
    shown, end = 0, time.time() + 1500
    while time.time() < end:
        lines = hx("cat /tmp/c4var.out 2>/dev/null || true").splitlines()
        for ln in lines[shown:]:
            print(ln, flush=True)
        shown = len(lines)
        if hx("test -e /tmp/c4var.done && echo y || true") == "y":
            break
        time.sleep(10)
    hx("rm -f /etc/unbound/unbound.conf.d/zz-c4variant.conf; systemctl restart unbound || true", check=False)
    ok(hx("test -e /tmp/c4var.done && echo y || true") == "y", "the variant measurement finished inside its limit")



def hermetic_v6():
    """These disposable hosts have IPv6 addresses and a router advertisement but NO IPv6 route to the internet (measured: every query Unbound sent to an
    IPv6 authoritative address went unanswered, 0 replies in 160+ sends each, while every IPv4 address of the same zone answered). A resolver with do-ip6: yes
    then spends its time on dead IPv6 targets before it reaches an IPv4 one. Make the lack of IPv6 egress explicit, the way a v4-only host behaves
    (immediate ENETUNREACH instead of a silent black hole). Loopback ::1 is untouched. RECON_KEEP_V6=1 leaves the host as it is."""
    if os.environ.get("RECON_KEEP_V6") == "1":
        return
    hx("sysctl -qw net.ipv6.conf.all.accept_ra=0 net.ipv6.conf.default.accept_ra=0; for i in $(ls /sys/class/net); do sysctl -qw net.ipv6.conf.$i.accept_ra=0 2>/dev/null || true; done; "
       "while ip -6 route del default 2>/dev/null; do :; done; ip -6 route replace unreachable default metric 1 2>/dev/null || true; ip -6 route show default | head -2", check=False)



try:
    hermetic_v6()
    {"setup": setup, "install": install, "reconcile": reconcile, "recover": recover, "agent-restart": agent_restart,
     "negative": negative, "after-reboot": after_reboot, "adopt-fixture": adopt_fixture, "adopt": adopt,
     "adopt-after-reboot": adopt_after_reboot, "cfg-adopted": cfg_adopted, "cfg-managed": cfg_managed, "dnssec-diag": dnssec_diag, "dnssec-trace": dnssec_trace, "dnssec-variants": dnssec_variants}[PHASE]()
except SystemExit:
    raise
except Exception as exc:  # noqa: BLE001
    import traceback
    traceback.print_exc()
    failures.append(f"exception: {exc}")
print(f"=== phase {PHASE}: {'FAILED' if failures else 'PASSED'} ({len(failures)} failures)")
sys.exit(1 if failures else 0)
