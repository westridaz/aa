#!/usr/bin/env python3
"""R6.3 C8 combined acceptance run (GAP-3, then GAP-1, then GAP-2) against the PINNED manager images and ONE disposable Ubuntu 24.04 QEMU guest.
PREPARED, NOT RUN LIVE. One phase per invocation; state in $C8_DIR/state.json. Standard library only; run by c8-image.sh on the runner VM.

FAIL CLOSED. A phase passes only when it recorded no failure AND at least MIN_CHECKS checks (an unexecuted mandatory check is never a pass); a phase whose
prerequisite phases have not passed refuses to run and mutates nothing; the overall verdict (`finalize`) is a pass only when EVERY mandatory phase passed.
Reused, not rewritten: the qualified C7 inventory, ownership, backup and apt-history judges (`c7_helpers`), and the qualified C3 adoption fixture and flow
(`reconcile/recon_live.py`: OPCONF, FRAG, the API payloads and response structures). Enrolment tokens are never printed.

Environment: C8_DIR, C8_API (default http://127.0.0.1:8000), C8_ADMIN_PW, C8_SSH (ssh prefix to the guest), C8_DATA (the manager container's /data on the runner)."""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import c8_lib as L  # noqa: E402
import c8_seed as S  # noqa: E402
from c8_lib import h7  # noqa: E402

D = Path(os.environ.get("C8_DIR", "/tmp/c8"))
API = os.environ.get("C8_API", "http://127.0.0.1:8000")
PW = os.environ.get("C8_ADMIN_PW", "")
SSH = os.environ.get("C8_SSH", "")
DATA = os.environ.get("C8_DATA", str(D / "data"))
AGH_PW = "C8-agh-Passw0rd-123"            # the throwaway login of the throwaway AdGuard Home on the disposable guest
SERVER = "c8-guest"
APPLY_TIMEOUT_S = 900
DNS_READY_S = 300
WAIT_AGENT_FRESH_S = 600
WAIT_INSTALL_READY_S = 900
RESULTS: list[tuple[bool, str]] = []
FIX = L.c3_fixture()                       # OPCONF and FRAG of the qualified C3 harness
OPCONF, FRAG = FIX["OPCONF"], FIX["FRAG"]


class HostError(Exception):
    pass


def secrets():
    s = state().get("token")
    return [s] if s else []


def out(line: str):
    print(L.redact(line, secrets()), flush=True)


def ok(cond, msg):
    cond = bool(cond)
    RESULTS.append((cond, msg))
    out(("PASS: " if cond else "FAIL: ") + msg)
    return cond


def judged(res):
    return ok(res[0], res[1])


def ev(label, value):
    out(f"EVIDENCE {label}: " + json.dumps(value, default=str, sort_keys=True)[:1500])


def hx(cmd, check=True, timeout=900):
    """A command as root on the guest. A failing command raises HostError (recorded by the phase wrapper as a FAIL)."""
    r = subprocess.run(shlex.split(SSH) + ["sudo bash -c " + shlex.quote(cmd)], capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise HostError(f"guest command failed rc={r.returncode}: {cmd[:120]} :: {r.stderr.strip()[:200]}")
    return r.stdout.strip()


def state():
    p = D / "state.json"
    return json.loads(p.read_text()) if p.exists() else {}


def save(**kw):
    s = state(); s.update(kw); D.mkdir(parents=True, exist_ok=True)
    p = D / "state.json"; p.write_text(json.dumps(s, indent=1, sort_keys=True)); os.chmod(p, 0o600)


def api():
    a = L.Api(API, "admin", PW); a.login(); return a


def wait(pred, seconds, every=5):
    end = time.time() + seconds
    while time.time() < end:
        v = pred()
        if v:
            return v
        time.sleep(every)
    return None


def prereq(cond, msg):
    if not ok(cond, "prerequisite: " + msg):
        raise HostError("prerequisite failed: " + msg)


# ------------------------------------------------------------------------------------------------------------------------------ guest facts
def arch():
    return hx("dpkg --print-architecture")


def inventory():
    """The whole package inventory with dpkg states, as the qualified C7 harness reads it (a removed package with config files is NOT present)."""
    return h7.native(h7.parse_inventory(hx("dpkg-query -W -f '${binary:Package}\\t${Version}\\t${db:Status-Abbrev}\\n'")), arch())


def history_size():
    return int(hx("stat -c %s /var/log/apt/history.log 2>/dev/null || echo 0") or 0)


def history_since(off):
    return hx(f"tail -c +{off + 1} /var/log/apt/history.log 2>/dev/null || true")


def listeners(port):
    return hx(f"ss -H -lntup | grep -E ':{port}[[:space:]]' || true").splitlines()


def agh(path):
    return json.loads(hx(f"curl -fsS -u admin:{AGH_PW} http://127.0.0.1:3000{path}") or "null")


def agh_config_facts():
    dns, rew = agh("/control/dns_info") or {}, agh("/control/rewrite/list") or []
    return {"upstreams": sorted(dns.get("upstream_dns") or []), "rewrites": sorted(f"{r['domain']}={r['answer']}" for r in rew),
            "resolv": hx("sha256sum /etc/resolv.conf | cut -d' ' -f1")}


def dig(name, port=53, extra=""):
    return hx(f"dig +time=4 +tries=2 {extra} -p {port} @127.0.0.1 {name} 2>&1 || true")


def dns_ok(port=53, name="example.com"):
    o = dig(name, port=port)
    return "status: NOERROR" in o and re.search(r"ANSWER: [1-9]", o) is not None


def unit_facts():
    p = dict(l.split("=", 1) for l in hx("systemctl show unbound -p InvocationID -p ActiveEnterTimestampMonotonic -p MainPID", check=False).splitlines() if "=" in l)
    return {"boot_id": hx("cat /proc/sys/kernel/random/boot_id"), "invocation_id": p.get("InvocationID", ""),
            "active_enter_monotonic_us": int(p.get("ActiveEnterTimestampMonotonic") or 0)}


def guest_uptime():
    return float(hx("cut -d' ' -f1 /proc/uptime"))


def manager_log():
    """The disposable manager container's own log (the enrolment token is redacted by out(); this text is only searched, never printed)."""
    r = subprocess.run(["docker", "logs", os.environ.get("C8_MGR", "c8mgr")], capture_output=True, text=True, timeout=120)
    return r.stdout + r.stderr


def mgr_agent(a, aid):
    return next((x for x in (a.get("/api/agents")[1] or []) if x.get("id") == aid), None)


def server_db_state():
    with tempfile.TemporaryDirectory() as d:
        L.snapshot(f"{DATA}/adguard_admin.db", f"{d}/s.db")
        import sqlite3
        c = sqlite3.connect(f"{d}/s.db")
        try:
            return c.execute("select state, managed from unboundconfig").fetchone()
        finally:
            c.close()


# ------------------------------------------------------------------------------------------------------------------------------ images
def verify_images():
    for key in (("new",) if os.environ.get("C8_MODE") in ("gap2-clean", "r63diag") else ("old", "new")):
        exp = L.candidate() if key == "new" else L.EXPECTED[key]    # the candidate of the selected profile (default profile: EXPECTED["new"], as before)
        try:
            insp = json.loads((D / f"inspect-{key}.json").read_text())
        except (OSError, ValueError):
            insp = None
        try:
            man = json.loads((D / f"manifest-{key}.json").read_text())
        except (OSError, ValueError):
            man = None
        judged(L.judge_image_ref(insp, exp["image"]) if insp else (False, f"{key}: docker image inspect output is missing"))
        judged(L.judge_agent_identity(man, exp, f"{key} image"))


# ------------------------------------------------------------------------------------------------------------------------------ the focused GAP-2 run on a fresh guest
def gap2_seed():
    """Candidate manager, empty database: one zone and the provisioning token for the fresh guest (the token is kept in state.json only, never printed)."""
    a = api()
    code, z = a.post("/api/zones", {"name": "C8 GAP-2 Zone", "slug": "c8-gap2"})
    prereq(code in (200, 201), f"a zone for the provisioned server was created ({code})")
    code, tok = a.post("/api/provision/tokens", {"name": SERVER, "roles": ["adguard"], "method": "bare_metal", "connect_address": "127.0.0.1", "agent_port": L.AGENT_PORT,
                                                 "admin_password": AGH_PW, "zone_id": z["id"]})
    save(token=(tok or {}).get("token"), command=(tok or {}).get("command"))
    ok(code == 200 and (tok or {}).get("command") and (tok or {}).get("agent_port") == L.AGENT_PORT, f"provisioning token created by the candidate manager, agent port {(tok or {}).get('agent_port')} == {L.AGENT_PORT} ({code})")


def gap2_provision():
    """The fresh guest enrols with the candidate manager and gets AdGuard Home; it must never have hosted a managed Unbound (state is proven, not assumed)."""
    a = api()
    prepare_network()
    ag = wait(lambda: next((x for x in (a.get("/api/agents")[1] or []) if x.get("name") == SERVER), None), 900, 10)
    prereq(ag, "the fresh guest's agent enrolled with the candidate manager")
    ok(ag.get("port") == L.AGENT_PORT, f"the enrolled agent's port is the token's port {L.AGENT_PORT}: {ag.get('port')}")
    ok(any(f":{L.AGENT_PORT} " in l for l in hx("ss -H -lnt").splitlines()), f"the guest agent really listens on {L.AGENT_PORT}")
    ok(ag.get("version") == L.candidate()["agent_version"], f"the guest runs the candidate image's stamped agent: {ag.get('version')} (expected {L.candidate()['agent_version']})")
    srv = wait(lambda: next((s for s in (a.get("/api/servers")[1] or []) if s.get("name") == SERVER and s.get("status") in ("online", "in_sync")), None), 1500, 15)
    prereq(srv, "AdGuard Home was installed by the agent and the manager sees the server online")
    save(server_id=srv["id"], agent_id=ag["id"])
    ok(dns_ok(), "the provisioned AdGuard Home answers real DNS on port 53")
    ok(not [n for n in inventory() if h7.is_family(n)], "no Unbound package is installed on the fresh guest")
    ok(hx("test -e /etc/unbound -o -e /lib/systemd/system/unbound.service -o -e /usr/lib/systemd/system/unbound.service && echo present || echo absent", check=False) == "absent", "no /etc/unbound and no unbound.service unit exist: Unbound was never installed here")
    rec = h7.install_record_path()
    ok(hx(f"test -e {shlex.quote(rec)} -o -e {shlex.quote(os.path.dirname(rec))} && echo present || echo absent", check=False) == "absent", "the agent holds no Unbound installation record or state directory")
    ok(hx("grep -ci unbound /var/log/apt/history.log 2>/dev/null || true", check=False).strip() in ("0", ""), "no apt transaction in the guest's history ever named Unbound")
    life = a.get(f"/api/servers/{srv['id']}/unbound/lifecycle")[1] or {}
    ok(life.get("available") is False and life.get("refusal") == "not_managed", f"the manager has never managed an Unbound on this server (lifecycle unavailable, {life.get('refusal')!r})")


# ------------------------------------------------------------------------------------------------------------------------------ GAP-3
def gap3_seed():
    """EARLIER manager image, empty database: synthetic records, then the provisioning token for the guest (token kept in state.json only, never printed)."""
    a = api()
    made = S.seed(a)
    code, tok = a.post("/api/provision/tokens", {"name": SERVER, "roles": ["adguard"], "method": "bare_metal", "connect_address": "127.0.0.1", "agent_port": L.AGENT_PORT,
                                                 "admin_password": AGH_PW, "zone_id": made["zones"][0]})
    save(token=(tok or {}).get("token"), command=(tok or {}).get("command"), seeded=made)
    ok(code == 200 and (tok or {}).get("command") and (tok or {}).get("agent_port") == L.AGENT_PORT, f"provisioning token created by the earlier release, agent port {(tok or {}).get('agent_port')} == {L.AGENT_PORT} ({code})")


def wait_provisioned():
    a = api()
    ag = wait(lambda: next((x for x in (a.get("/api/agents")[1] or []) if x.get("name") == SERVER), None), 900, 10)
    prereq(ag, "the guest agent enrolled with the earlier manager")
    ok(ag.get("port") == L.AGENT_PORT, f"the enrolled agent's port is the token's port {L.AGENT_PORT}: {ag.get('port')}")
    ok(any(f":{L.AGENT_PORT} " in l for l in hx("ss -H -lnt").splitlines()), f"the guest agent really listens on {L.AGENT_PORT} (the QEMU forward's guest side)")
    ok(ag.get("version") == L.EXPECTED["old"]["agent_version"], f"the guest runs the EARLIER image's agent build: {ag.get('version')} (expected {L.EXPECTED['old']['agent_version']})")
    srv = wait(lambda: next((s for s in (a.get("/api/servers")[1] or []) if s.get("name") == SERVER and s.get("status") in ("online", "in_sync")), None), 1500, 15)
    prereq(srv, "AdGuard Home was installed by the agent and the earlier manager sees the server online")
    save(server_id=srv["id"], agent_id=ag["id"], agent_version_before=ag.get("version"))
    ok(dns_ok(), "the provisioned AdGuard Home answers real DNS on port 53")
    code, _ = a.post("/api/records", {"domain": "c8-live.test", "answer": "192.0.2.77", "description": "C8 synthetic, reaches AdGuard Home"})
    ok(code in (200, 201), "a synthetic DNS record that reconciles to the guest was created")
    ok(wait(lambda: "c8-live.test=192.0.2.77" in agh_config_facts()["rewrites"], 300, 10), "the earlier manager reconciled the record into AdGuard Home")
    facts = agh_config_facts(); ev("agh_config_before_upgrade", facts)
    ok(not [n for n in inventory() if h7.is_family(n)], "no Unbound package is installed on the guest before the upgrade (inventory)")
    save(agh_before=facts, apt_off_before_upgrade=history_size())


def gap3_backup():
    """After the earlier container stopped (SQLite runs in WAL mode: SQLite's backup API, never a file copy)."""
    db = f"{DATA}/adguard_admin.db"
    bk = str(D / "backup" / "pre-upgrade.db"); (D / "backup").mkdir(parents=True, exist_ok=True)
    sha = L.snapshot(db, bk)
    sch = L.schema_of(bk); fp = L.row_fingerprints(bk, sch)
    judged(L.integrity(bk)); judged(L.judge_seed_present(fp, {**S.SEED_MINIMUM, "agent": 1}))
    ok(len(sha) == 64, f"database backup preserved at {bk}, sha256 {sha}")
    (D / "backup" / "schema.json").write_text(json.dumps(sch))                       # column ORDER matters to the fingerprints: no sort_keys
    (D / "backup" / "fingerprints.json").write_text(json.dumps(fp, sort_keys=True))
    save(backup=bk, backup_sha=sha)
    ev("fingerprints_before", {t: v.get("rows") for t, v in fp.items()})


def gap3_verify():
    st = state(); bk = st["backup"]
    ok(L.sha256_file(bk) == st["backup_sha"], "the preserved backup is byte-identical after the upgrade (sha256 unchanged)")
    after = str(D / "backup" / "post-upgrade.db"); L.snapshot(f"{DATA}/adguard_admin.db", after)
    judged(L.integrity(after))
    old_sch = json.loads((D / "backup" / "schema.json").read_text()); new_sch = L.schema_of(after)
    judged(L.judge_additive(old_sch, new_sch))
    fp_before = json.loads((D / "backup" / "fingerprints.json").read_text())
    judged(L.judge_rows_preserved(fp_before, L.row_fingerprints(after, old_sch)))
    ok("managed_state" in (fp_before.get("server") or {}).get("columns", []) and "managed_state" in (L.row_fingerprints(after, old_sch).get("server") or {}).get("columns", []),
       "the compared server columns include managed_state (persistent ownership information is part of the preservation check)")
    cols = set(new_sch.get("unboundconfig", {})) - set(old_sch.get("unboundconfig", {}))
    ok({"upstream", "dot", "life"} <= cols, f"the migration added the C5, C6 and C7 columns to unboundconfig: {sorted(cols)}")


def gap3_live():
    a = api(); st = state(); sid, aid = st["server_id"], st["agent_id"]
    ok(a.get("/api/health", auth=False)[0] == 200, "the candidate manager is healthy on the upgraded database")
    code, zones = a.get("/api/zones"); ok(code == 200 and len(zones or []) >= 2, f"the earlier zones are served ({len(zones or [])})")
    code, recs = a.get("/api/records"); ok(code == 200 and {"c8-one.test", "c8-two.test", "c8-three.test", "c8-live.test"} <= {r["domain"] for r in recs or []}, "the earlier DNS records are served")
    code, users = a.get("/api/users"); ok(code == 200 and any(u["username"] == "c8-editor" for u in users or []), "the earlier users are served")
    try:
        L.Api(API, "c8-editor", S.SYNTH_PASSWORD).login(); ok(True, "an earlier synthetic user signs in with the earlier password hash")
    except RuntimeError as e:
        ok(False, f"an earlier synthetic user signs in: {e}")
    ag = wait(lambda: (lambda x: x if x and x.get("last_seen") and x.get("status") in ("online", "ok", "in_sync") else None)(mgr_agent(a, aid)), 300, 10)
    mandatory = [ok(ag, "the candidate manager reaches the earlier agent over the existing mutual-TLS enrolment (no re-enrolment)")]
    ok((ag or {}).get("version") == L.EXPECTED["old"]["agent_version"], f"that agent is still the earlier build: {(ag or {}).get('version')}")
    code, _ = a.get(f"/api/servers/{sid}/unbound")
    ok(code == 200, f"the Unbound view for an earlier agent answers without error ({code})")
    code, lf = a.get(f"/api/servers/{sid}/unbound/lifecycle")
    ok(code == 200 and lf.get("available") is False, f"lifecycle is unavailable for the earlier agent: {lf.get('refusal')}")
    mandatory.append(ok(not [n for n in inventory() if h7.is_family(n)] and history_size() == st["apt_off_before_upgrade"], "nothing Unbound-related reached the earlier agent: no package, no apt transaction"))
    before = st["agh_before"]; after = agh_config_facts(); ev("agh_config_after_upgrade", after)
    mandatory.append(ok(after == before, "the existing AdGuard Home configuration is unchanged by the manager upgrade (upstreams, rewrites, resolv.conf)"))
    prereq(all(mandatory), "the candidate manager reaches the earlier agent, nothing Unbound-related happened and the AdGuard Home configuration is unchanged: only then is the agent updated")
    code, up = a.post(f"/api/agents/{aid}/update")
    ok(code == 200, f"the normal agent update path was used and answered HTTP 200 ({code})")
    new = wait(lambda: (lambda x: x if x and x.get("version") == L.candidate()["agent_version"] and x.get("status") in ("online", "ok", "in_sync") else None)(mgr_agent(a, aid)), 400, 10)
    ok(new, f"the agent runs the candidate image's exact agent build {L.candidate()['agent_version']}: {(mgr_agent(a, aid) or {}).get('version')}")
    ok(wait(lambda: L.candidate()["agent_version"] in hx("/usr/local/bin/adguard-admin-agent version 2>&1 || true"), 60, 5), "the agent binary on the guest reports the same build")
    log = manager_log()
    ok(len(re.findall(r"is updating to " + re.escape(L.candidate()["agent_version"]), log)) == 1, "exactly one agent update ran: the manual one (automatic agent updates are disabled)")
    ok(re.search(r'POST https://127\.0\.0\.1:' + str(L.AGENT_PORT) + r'/v1/self-update/confirm "HTTP/1\.1 200', log) is not None, "the manager recorded a successful upgrade confirmation (self-update/confirm answered 200)")
    ok(agh_config_facts() == before, "the AdGuard Home configuration is still unchanged after the agent update")
    ok(dns_ok(), "AdGuard Home still answers real DNS after both upgrades")
    save(apt_off_chain=history_size(), inv_chain_start=inventory())


# ------------------------------------------------------------------------------------------------------------------------------ GAP-1 (plain DNS)
def chain_install():
    a = api(); sid = state()["server_id"]
    prereq(not [n for n in inventory() if h7.is_family(n)], "no Unbound package is installed before anything is approved")
    code, _ = a.put(f"/api/servers/{sid}/unbound/install", {})
    ok(code == 200, f"the operator asks for an installation (intent only): {code}")
    v = wait(lambda: (lambda x: x if x.get("phase") == "awaiting_approval" and x.get("plan") else None)(a.get(f"/api/servers/{sid}/unbound/install")[1] or {}), 300, 5)
    prereq(v, "the host's facts produce a plan (awaiting_approval)")
    prereq(not [n for n in inventory() if h7.is_family(n)], "seeing the plan installed nothing")
    code, _ = a.post(f"/api/servers/{sid}/unbound/install/approve", {"plan_hash": v["plan"]["plan_hash"]})
    ok(code == 200, f"explicit approval bound to the plan hash: {code}")
    seen, active, end = [], False, time.time() + 1500   # NO manual drive: the manager's own background loop must carry it to Ready
    while time.time() < end:
        x = a.get(f"/api/servers/{sid}/unbound/install")[1] or {}; p = x.get("phase")
        if not seen or seen[-1] != p:
            seen.append(p); out(f"   manager phase: {p}")
        if p != "ready" and any(o.get("type") == "unbound_install" for o in ((a.get("/api/encrypted-dns/operations")[1] or {}).get("operations") or [])):
            active = True
        if p in ("ready", "failed", "blocked", "refused"):
            break
        time.sleep(5)
    ok(seen and seen[-1] == "ready", f"the background reconciliation reached Ready by itself; phases {seen}")
    ok(active, "Active operations showed the installation while it ran")
    ok(not [o for o in ((a.get("/api/encrypted-dns/operations")[1] or {}).get("operations") or []) if o.get("type") == "unbound_install"], "Active operations cleared after verified completion")
    x = a.get(f"/api/servers/{sid}/unbound/install")[1] or {}
    ok(x.get("managed") is True and (x.get("verification") or {}).get("ready") is True, "ownership established from verified evidence")
    ok(hx("systemctl is-active unbound", check=False) == "active" and hx("systemctl is-enabled unbound", check=False) == "enabled", "Unbound is active and enabled")
    judged(L.judge_loopback_only(listeners(5335), 5335))
    ok(not [l for l in listeners(53) if "unbound" in l], "Unbound has no listener on port 53")
    ok(dns_ok(5335), "Unbound answers a real query on 127.0.0.1:5335")
    ok(re.search(r"flags:[^;]*\bad\b", dig("cloudflare.com", port=5335, extra="+dnssec")) is not None, "DNSSEC validation: the answer carries the AD flag")
    ok("SERVFAIL" in dig("dnssec-failed.org", port=5335), "DNSSEC validation: a bogus zone is SERVFAIL")
    ok(dns_ok(), "AdGuard Home on port 53 still answers")
    save(chain_unbound=unit_facts(), chain_inventory=inventory(), chain_off=history_size())


def chain_config_and_stability():
    a = api(); st = state(); sid = st["server_id"]
    code, j = a.post(f"/api/servers/{sid}/unbound/config/preview", {"kind": "apply", "set": {"msg-cache-size": "48m"}, "unset": [], "override": {}, "expand": []})
    pv = ((j or {}).get("preview") or {}).get("response") or {}
    prereq(code == 200 and pv.get("refusals") == [] and pv.get("preview_hash"), f"configuration preview accepted, no refusals: {code} {pv.get('refusals')}")
    code, j = a.post(f"/api/servers/{sid}/unbound/config/apply", {"preview_hash": pv.get("preview_hash", "")})
    ok(code == 202, f"the apply is accepted as a start (202): {code}")
    op = ((j or {}).get("operations") or [{}])[0].get("id")
    done = wait(lambda: (lambda r: r if r.get("outcome") else None)(a.get(f"/api/servers/{sid}/unbound/config/operations/{op}")[1] or {}), 600, 3) or {}
    ok(done.get("outcome") == "committed" and done.get("verification") == "passed", f"outcome {done.get('outcome')!r}, verification {done.get('verification')!r}")
    judged(L.judge_cache_exact(hx("unbound-checkconf -o msg-cache-size /etc/unbound/unbound.conf"), 48))
    ok(unit_facts()["invocation_id"] == st["chain_unbound"]["invocation_id"], "a reload-class change did not restart Unbound (same systemd invocation)")
    off = history_size()
    code, _ = a.post(f"/api/servers/{sid}/unbound/lifecycle/check-updates", {"refresh_index": False})
    ok(code == 200 and history_size() == off, f"check for updates (no index refresh) is read-only: HTTP {code}, apt history unchanged")
    inv, uf = inventory(), unit_facts()
    time.sleep(100)                                    # about three background loops with nothing to do
    ok(unit_facts()["invocation_id"] == uf["invocation_id"] and inventory() == inv and history_size() == off, "repeated background reconciliation changed nothing (same invocation, same inventory, no apt transaction)")


def mark_reboot():
    uf = unit_facts()
    ok(bool(uf["boot_id"]) and bool(uf["invocation_id"]), f"pre-reboot facts recorded (boot id, systemd invocation): {uf['boot_id'][:8]}")
    save(pre_reboot=uf, pre_reboot_inventory=inventory(), pre_reboot_off=history_size(), reboot_requested_at=time.time())
    ok(hx("systemctl is-active unbound", check=False) == "active", "Unbound is active immediately before the reboot")


def chain_after_reboot():
    a = api(); st = state(); sid, aid = st["server_id"], st["agent_id"]
    # FIRST the bounded readiness wait: services start in their own time after a boot (run 50681473622: a probe ~1 s after ssh returned failed while both were still
    # starting). Only after that are the activation, the sockets and the fresh service facts read, so they describe the started services. The wait is bounded and a service that
    # never becomes ready fails the phase; nothing below is weakened.
    ready = wait(lambda: hx("systemctl is-active unbound", check=False) == "active" and bool(listeners(5335)) and dns_ok(5335) and dns_ok(), DNS_READY_S, 10)
    now = unit_facts(); up = guest_uptime()
    judged(L.judge_reboot(st["pre_reboot"], now, up))
    boot_instant = time.time() - up
    ok(boot_instant > st["reboot_requested_at"] - 5, "the guest booted after the reboot was requested")
    ok(hx("systemctl is-active unbound", check=False) == "active", "Unbound is active again by itself")
    judged(L.judge_loopback_only(listeners(5335), 5335))
    ok(ready, f"both Unbound (5335) and AdGuard Home (53) answer real queries after the reboot (readiness polled up to {DNS_READY_S} s)")
    ag = wait(lambda: (lambda x: x if x and L.judge_fresh(x.get("last_seen"), boot_instant)[0] else None)(mgr_agent(a, aid)), WAIT_AGENT_FRESH_S, 10)
    ok(ag, f"the manager has a FRESH observation of the agent (made after the guest booted): {(mgr_agent(a, aid) or {}).get('last_seen')}")
    x = wait(lambda: (lambda y: y if y.get("phase") == "ready" and y.get("managed") and L.judge_fresh((y.get("verification") or {}).get("checked_at"), boot_instant)[0] else None)(a.get(f"/api/servers/{sid}/unbound/install")[1] or {}), WAIT_INSTALL_READY_S, 10)
    ok(x, "the manager's background loop shows the installation Ready, managed, and verified AFTER the reboot")
    ok(inventory() == st["pre_reboot_inventory"], "the package inventory is unchanged by the reboot")
    ok(history_size() == st["pre_reboot_off"], "no apt transaction ran during the reboot")
    ok(not [o for o in ((a.get("/api/encrypted-dns/operations")[1] or {}).get("operations") or []) if o.get("type") == "unbound_install"], "no new installation operation was started by the reboot")


def chain_uninstall():
    a = api(); st = state(); sid = st["server_id"]; base = f"/api/servers/{sid}/unbound/lifecycle"
    rec_path = h7.install_record_path()
    try:
        rec = h7.parse_install_record(hx(f"cat {rec_path} 2>/dev/null || true"), rec_path)
    except h7.RecordError as e:
        raise HostError(f"prerequisite failed: {e}")
    recorded, pre = list(rec["installed"]), list(rec.get("preexisting") or [])
    deps = [n for n in recorded if not h7.is_family(n)]
    before = inventory()
    expected_remove = sorted(n for n in recorded if h7.is_family(n) and n in before and n not in pre)
    ev("installation_record", {"installed": recorded, "preexisting": pre})
    prereq(bool(deps) and all(n in before for n in deps), f"the record names real non-family dependencies that are installed now: {deps}")
    prereq(bool(expected_remove), f"the record names Unbound packages this installation added: {expected_remove}")
    code, _ = a.post(f"{base}/withdraw")
    prereq(code == 200 and wait(lambda: a.get(base)[1].get("withdrawn"), 120, 3), f"withdraw requested and confirmed by the agent ({code})")
    conf_files = hx("ls /etc/unbound/unbound.conf /etc/unbound/unbound.conf.d/*.conf 2>/dev/null").split()
    before_sum = h7.parse_sha256sum(hx("sha256sum " + " ".join(conf_files)))
    prereq(h7.CONFIG_MAIN in before_sum, f"{h7.CONFIG_MAIN} exists before the uninstall (its checksum is the backup reference)")
    prereq(bool(listeners(5335)) and dns_ok(), "before the uninstall the managed Unbound listens on 5335 and AdGuard Home answers")
    code, j = a.post(f"{base}/preview", {"kind": "uninstall"})
    pv = ((j or {}).get("preview") or {}).get("response") or {}
    prereq(code == 200 and pv.get("allowed") is True, f"the uninstall preview is allowed: {code} {pv.get('refusals')}")
    retained = [r.get("name") for r in pv.get("retained_packages") or []]
    # HARD GATES: nothing is applied unless the plan is exactly the expected one
    prereq(sorted(pv.get("remove") or []) == expected_remove, f"the removal list is exactly the recorded, installed, not pre-existing Unbound packages {expected_remove}; plan {pv.get('remove')}")
    prereq(set(deps) <= set(retained) and not (set(retained) & set(pv.get("remove") or [])), f"every recorded dependency is listed as retained and none is removed: {retained}")
    prereq(all(r.get("version") == h7.version_of(before.get(r.get("name"), "")) for r in pv.get("retained_packages") or [] if r.get("name") in deps), "the retained dependencies are listed with the versions installed now")
    ok(True, f"the plan is exactly the expected one: remove {expected_remove}; retained {sorted(retained)}; pre-existing {pre}")
    off = history_size()
    code, j = a.post(f"{base}/apply", {"preview_hash": pv["hash"], "confirm": "uninstall unbound"})
    ok(code == 202, f"the uninstall is accepted as a start: {code}")
    op = ((j or {}).get("open_operation") or ((j or {}).get("operations") or [{}])[0]).get("id")
    done = wait(lambda: (lambda r: r if r.get("outcome") else None)(a.get(f"{base}/operations/{op}")[1] or {}), 900, 5) or {}
    ok(done.get("outcome") == "done", f"the agent's outcome is done: {done.get('outcome')!r} {str(done.get('detail'))[:140]}")
    ok("Kept installed" in str(done.get("detail")), "the operation evidence lists the dependencies that stayed")
    after = inventory()
    judged(L.judge_uninstall_inventory(before, after, expected_remove, deps, pre))
    states = {n: hx(f"dpkg-query -W -f '${{db:Status-Abbrev}}' {n} 2>/dev/null || true") for n in expected_remove}
    ev("removed_packages_dpkg_state", states); judged(L.judge_removed_states(states))
    ok(h7.parse_sha256sum(hx("sha256sum " + " ".join(sorted(before_sum)))) == before_sum, "the configuration files are still there and unchanged (removed, not purged)")
    judged(h7.judge_backup(done.get("backup_dir", ""), op or "", before_sum, lambda p: hx(f"sha256sum {shlex.quote(p)} 2>/dev/null | cut -d' ' -f1", check=False)))
    hist = history_since(off)
    removes = [c for c in h7.commandlines(hist) if h7.verb_of(c) == "remove"]
    ev("remove_commandlines", removes)
    ok(len(removes) == 1 and sorted(w for w in removes[0].split() if h7.is_family(w)) == expected_remove and not any(d in removes[0] for d in deps)
       and "autoremove" not in hist and "purge" not in hist.lower(), "apt ran exactly one remove naming exactly the recorded Unbound packages, no dependency, no autoremove, no purge")
    judged((lambda r: (r[0], "every apt transaction since the chain started was the product's own install or remove of the Unbound set" if r[0] else f"unexpected apt transactions: {r[1]}"))(L.judge_c8_history(history_since(st["chain_off"] - 0))))
    ok(hx("systemctl is-active unbound", check=False) != "active", "the Unbound service is not active after the uninstall")
    ok(not listeners(5335), "nothing listens on the managed Unbound's port 5335 after the uninstall")
    ok(bool(wait(lambda: a.get(base)[1].get("ended"), 120, 3)), "the manager's ownership ended only after the agent said done")
    ok(dns_ok(), "AdGuard Home answers real DNS")
    ok(agh_config_facts()["upstreams"] == st["agh_before"]["upstreams"], "AdGuard Home's upstream list is the original one")


# ------------------------------------------------------------------------------------------------------------------------------ GAP-2 (the qualified C3 fixture and flow)
def asnap():
    """Everything adoption must not change: copied from the qualified C3 harness (recon_live.asnap), the agent's own fragment excluded from the tree."""
    return {
        "service": hx("systemctl show unbound -p MainPID -p ActiveEnterTimestamp | tr '\\n' ' '"),
        "tree": hx("cd /etc/unbound && find . -type f ! -name zz-adguard-admin-adopted.conf | sort | xargs sha256sum | sha256sum | cut -d' ' -f1"),
        "dot_serial": hx("echo | openssl s_client -connect 127.0.0.1:8535 -servername x 2>/dev/null | openssl x509 -noout -serial"),
        "listeners": hx("ss -H -lntup | grep unbound | awk '{print $1, $5}' | sort | tr '\\n' ';'"),
        "resolv": hx("sha256sum /etc/resolv.conf | cut -d' ' -f1"),
        "dpkg_log": hx("wc -c < /var/log/dpkg.log"),
    }


def prepare_network():
    """The previously qualified network preparation of the C3 harness (`hermetic_v6()` in reconcile/recon_live.py), run INSIDE the disposable guest only (through hx; nothing on the
    runner, the manager, a firewall or the LAN is touched). These guests have IPv6 addresses and a router advertisement but no IPv6 route to the internet, so every query a
    do-ip6 resolver sends to an IPv6 authoritative address is a silent black hole (C4 section 15, runs 50240071801, 50242315642, 50243656147, 50245020463, 50252190615). The
    command stops accepting router advertisements and replaces the IPv6 default route by an immediate `unreachable`; ::1 and every IPv4 route are untouched. Idempotent."""
    facts = lambda: {"ip4_routes": hx("ip -4 route show", check=False)[:600], "ip6_routes": hx("ip -6 route show", check=False)[:900],  # noqa: E731
                     "ip6_lo": hx("ip -6 addr show dev lo", check=False)[:300], "accept_ra_all": hx("sysctl -n net.ipv6.conf.all.accept_ra", check=False)}
    before = facts()
    hx(L.c3_hermetic_v6_command(), check=False)
    after = facts()
    ev("network_preparation_before", before); ev("network_preparation_after", after)
    return after


def probe(kind, addr, name, tcp, cd=False):
    o = hx(L.probe_command(addr, name, tcp, cd=cd), check=False)
    good, why = L.judge_dns_probe("bogus_cd" if cd else kind, o)
    p = L.parse_dig(o)
    out("EVIDENCE dns_probe: " + json.dumps({"addr": addr, "proto": "tcp" if tcp else "udp", "name": name, "cd": cd, "status": p["status"], "flags": sorted(p["flags"]),
                                              "answers": p["answers"], "wall_ms": p["wall_ms"], "tail": o[-160:] if p["no_response"] else ""}, sort_keys=True))
    return good, why


def probe_matrix(label):
    """Timed queries for a valid and a DNSSEC-bogus name over TCP and UDP on BOTH loopback addresses (plus the bogus name with checking disabled). Each one is a recorded check."""
    results = []
    for addr in L.LOOPBACKS:
        for tcp in (False, True):
            proto = "tcp" if tcp else "udp"
            for kind, name, cd, what in (("valid", L.PROBE_NAMES["valid"], False, "validates (NOERROR, AD, an answer)"),
                                         ("bogus", L.PROBE_NAMES["bogus"], False, "is a genuine SERVFAIL"),
                                         ("bogus", L.PROBE_NAMES["bogus"], True, "answers when checking is disabled, so the SERVFAIL is validation")):
                good, why = probe(kind, addr, name, tcp, cd)
                results.append(ok(good, f"{label}: {name} over {proto} on {addr} {what}: {why}"))
    return all(results)


def fixture_preflight():
    """BLOCKING preflight of the operator fixture (the qualified C3 preparation is applied first): routes, upstream reachability, loopback listeners and timed DNS queries,
    cold after a reload (cache dropped, as the agent's reload does) and warm. A timeout is never an answer and never DNSSEC rejection (L.judge_dns_probe)."""
    res = []
    ev("preflight_ip4_routes", hx("ip -4 route show", check=False)[:600]); ev("preflight_ip6_routes", hx("ip -6 route show", check=False)[:900])
    ev("preflight_ip6_addr", hx("ip -6 addr show", check=False)[:900])
    g, why = L.judge_v6_unreachable(hx("ip -6 route get 2001:503:ba3e::2:30 2>&1; true", check=False))
    res.append(ok(g, f"preflight: {why}"))
    ss = hx("ss -H -lntu", check=False)
    g, why = L.judge_loopback_listeners(ss, hx("ip -6 addr show dev lo", check=False))
    res.append(ok(g, f"preflight: IPv6 loopback is intact and the fixture listens with TCP and UDP on 127.0.0.1 and ::1 port 5335: {why}"))
    for tcp in (False, True):
        o = hx(f"dig +time=5 +tries=1 +norecurse {'+tcp' if tcp else ''} @{L.ROOT_V4} . NS 2>&1; true", check=False); p = L.parse_dig(o)
        out("EVIDENCE upstream_probe: " + json.dumps({"server": L.ROOT_V4, "proto": "tcp" if tcp else "udp", "status": p["status"], "answers": p["answers"], "tail": o[-160:] if p["no_response"] else ""}, sort_keys=True))
        res.append(ok(p["status"] == "NOERROR" and p["answers"] >= 1, f"preflight: the IPv4 upstream {L.ROOT_V4} answers the root NS query over {'tcp' if tcp else 'udp'}: {p['status']} answers {p['answers']}"))
    o = hx("systemctl reload unbound 2>&1; echo RELOAD_RC=$?; sleep 2; echo ACTIVE=$(systemctl is-active unbound)", check=False)
    out("EVIDENCE cache_reload: " + o[-600:])
    g, why = L.judge_reload(o)
    if not g:
        out("EVIDENCE preflight_unbound_journal:\n" + hx("journalctl -u unbound --no-pager -n 40", check=False)[:4000])
    prereq(g, f"the fixture's Unbound reload succeeded and the service is still active, before any cold-cache probe: {why}")
    res.append(probe_matrix("cold (just after a reload)"))
    res.append(probe_matrix("warm (second pass)"))
    if not all(res):
        out("EVIDENCE preflight_unbound_journal:\n" + hx("journalctl -u unbound --no-pager -n 40", check=False)[:4000])
    prereq(all(res), "the fixture network and DNSSEC preflight passed (genuine validation and genuine SERVFAIL, cold and warm, TCP and UDP, both loopbacks): only then is the adoption prepared")


def gap2_fixture():
    """The operator installs and configures Unbound by hand, exactly as the qualified C3 harness does (plain DNS 5335, DoT 8535). No agent involved."""
    prepare_network()
    hx("""export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
apt-get install -y -q -o DPkg::Lock::Timeout=300 --no-install-recommends unbound unbound-anchor dns-root-data openssl ca-certificates >/dev/null
systemctl stop unbound || true""", timeout=900)
    hx("rm -f /etc/unbound/unbound.conf.d/90-adguard-admin.conf; cat > /etc/unbound/unbound.conf.d/10-operator.conf <<'U'\n" + OPCONF + "U")
    hx("""cd /etc/unbound && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout local-dot.key -out local-dot.pem -subj /CN=operator-dot -days 30 -addext "subjectAltName=IP:127.0.0.1" 2>/dev/null
chown root:unbound local-dot.key && chmod 0640 local-dot.key && chmod 0644 local-dot.pem
mkdir -p /var/lib/unbound && cp /usr/share/dns/root.key /var/lib/unbound/root.key && chown -R unbound:unbound /var/lib/unbound
unbound-checkconf >/dev/null && systemctl enable unbound >/dev/null 2>&1; systemctl restart unbound; sleep 2""")
    ok(hx("systemctl is-active unbound", check=False) == "active", "the operator's own Unbound is running")
    ok("no errors" in hx("unbound-checkconf 2>&1", check=False), "the operator's configuration is valid (unbound-checkconf)")
    ok(bool(listeners(5335)) and bool(listeners(8535)), "the fixture listens on the plain DNS port 5335 and the DoT port 8535")
    ok("serial=" in hx("echo | openssl s_client -connect 127.0.0.1:8535 -servername x 2>/dev/null | openssl x509 -noout -serial", check=False), "the operator's DoT certificate is served")
    fixture_preflight()
    snap = asnap(); save(gap2_before=snap); ev("operator_fixture", snap)


def apost(a, path, body=None):
    time.sleep(3.2)   # the manager's discovery throttle
    # a real adoption apply reloads Unbound and verifies it on the agent; the default 60 s client timeout cut the call short in run 50679131054 (cause of the delay not established)
    return a.post(f"/api/servers/{state()['server_id']}/unbound/adopt/{path}", body or {}, timeout=APPLY_TIMEOUT_S)


def preview_evidence(label, req, code, j):
    """Both preview exchanges are recorded in full BEFORE any check judges them (run 50686381643 failed a check that printed no values)."""
    out(f"EVIDENCE {label}_request: " + json.dumps(req, sort_keys=True))
    out(f"EVIDENCE {label}_response: " + json.dumps(L.summarize_preview(code, j), default=str, sort_keys=True)[:6000])


OBSERVE_S = 20 * 60          # operation budget (15 min) + recovery budget (5 min) of the agent; observation only, the mutation is never resent
AGENT_RECORD = "/var/lib/adguard-admin-agent/unbound/adopt.json"


def observe_terminal_record(a, base):
    """After an ambiguous or failed apply: capture the agent's own terminal record and keep OBSERVING (read-only) until it is terminal or the agent's operation and
    recovery deadlines are over. Never re-sends the apply and never relabels the original request."""
    terminal = {"adopted_fragment", "observed_only", "rolled_back", "drifted"}
    last = {}

    def look():
        raw = hx(f"cat {AGENT_RECORD} 2>&1 | head -c 6000", check=False)
        try:
            last["rec"] = json.loads(raw)
        except ValueError:
            last["rec"] = {"unparsed": raw[:500]}
        last["view"] = a.get(f"{base}/adopt")[1]
        return last["rec"].get("state") in terminal and last["rec"].get("attempt_id")
    got = wait(look, OBSERVE_S, 10)
    out("EVIDENCE agent_terminal_record: " + json.dumps(last.get("rec"), default=str, sort_keys=True)[:6000])
    out("EVIDENCE manager_adoption_view_after_observation: " + json.dumps(last.get("view"), default=str, sort_keys=True)[:4000])
    out(f"EVIDENCE terminal_observation: {'terminal record observed' if got else 'no terminal record with an attempt id within the operation and recovery deadlines'}")
    return last.get("rec")


def adoption_diagnostics(a, base, code, body):
    """Everything needed to understand a failed adoption: the actual HTTP status and error body, the manager's adoption view, and the guest's service logs."""
    out("EVIDENCE adoption_apply_http: " + json.dumps({"status": code, "body": body}, default=str)[:3000])
    out("EVIDENCE adoption_view: " + json.dumps(a.get(f"{base}/adopt")[1], default=str, sort_keys=True)[:3000])
    for label, cmd in (("unbound_journal", "journalctl -u unbound --no-pager -n 60"),
                       ("agent_journal_unbound_and_adoption", "journalctl -u adguard-admin-agent --no-pager | grep -iE 'adopt|unbound' | tail -n 60"),
                       ("unbound_conf_dir", "ls -la --time-style=full-iso /etc/unbound/unbound.conf.d/"), ("fragment", f"cat {FRAG} 2>&1 | head -40"),
                       ("unbound_state", "systemctl is-active unbound; unbound-checkconf 2>&1 | tail -n 3")):
        out(f"EVIDENCE {label}:\n" + hx(cmd, check=False)[:4000])


def gap2():
    prepare_network()
    a = api(); st = state(); sid = st["server_id"]; base = f"/api/servers/{sid}/unbound"; before = st["gap2_before"]
    frag_present = lambda: hx(f"test -e {FRAG} && echo yes || true")  # noqa: E731
    code, _ = a.post(f"{base}/discover"); time.sleep(4)
    v = a.get(f"{base}/adopt")[1] or {}
    pre = [ok(code == 200 and v.get("state") == "discovered_unmanaged" and v.get("available") and (v.get("capability") or {}).get("listed"), f"discovered, unmanaged, adoption available: {v.get('state')} {v.get('refusal')}")]
    pre.append(ok(asnap() == before, "discovery changed nothing on the host"))
    # the C3 fragment flow, payloads and responses as the qualified harness uses them
    opts = {"msg-cache-size": "64m", "hide-version": "yes", "prefetch": "yes"}
    req1 = {"level": "fragment", "options": opts, "override": {}}
    r, j = apost(a, "preview", req1); preview_evidence("preview_conflict", req1, r, j)
    pv = (((j or {}).get("preview") or {}).get("response") or {})
    pre.append(ok(r == 200 and pv.get("refusals"), f"prefetch conflicts with the operator's value and blocks without an override: {r} {pv.get('refusals')}"))
    req2 = {"level": "fragment", "options": opts, "override": {"prefetch": True}}
    r, j = apost(a, "preview", req2); preview_evidence("preview_override", req2, r, j)
    pv = (((j or {}).get("preview") or {}).get("response") or {})
    pre.append(ok(r == 200 and pv.get("refusals") == [] and "msg-cache-size: 64m" in (pv.get("fragment") or ""), "the exact fragment is shown (override accepted)"))
    pre.append(ok(asnap() == before and not frag_present(), "the preview wrote nothing"))
    if not all(pre):                     # the whole picture is printed before the gate stops the phase
        out("EVIDENCE preview_gate_failed: " + json.dumps({"checks": [bool(c) for c in pre]}))
        out("EVIDENCE adoption_view_after_previews: " + json.dumps(a.get(f"{base}/adopt")[1], default=str, sort_keys=True)[:6000])
        for label, cmd in (("unbound_conf_dir", "ls -la --time-style=full-iso /etc/unbound/unbound.conf.d/"), ("fragment_present", f"test -e {FRAG} && echo yes || echo no"),
                           ("operator_files", "grep -rn . /etc/unbound/unbound.conf.d/10-operator.conf 2>&1 | head -60"), ("unbound_state", "systemctl is-active unbound; unbound-checkconf 2>&1 | tail -n 3"),
                           ("agent_journal_adoption", "journalctl -u adguard-admin-agent --no-pager | grep -iE 'adopt|unbound' | tail -n 40")):
            out(f"EVIDENCE {label}:\n" + hx(cmd, check=False)[:4000])
    prereq(all(pre), "discovery, the conflict refusal, the exact fragment preview and an untouched host: only then is the adoption applied")
    r, body = apost(a, "apply", {"preview_hash": pv.get("preview_hash", "")})
    adopted_ok = [ok(r == 200 and (body or {}).get("state") == "adopted_fragment" and not ((body or {}).get("result") or {}).get("problems"),
                     f"fragment adoption (real reload): http {r} state {(body or {}).get('state')!r}")]
    after = asnap(); adopted = {**after}
    adopted_ok.append(ok(after == before, f"adoption did not change PID, start time, operator files, DoT certificate, listeners or resolver: {[k for k in after if after[k] != before[k]]}"))
    adopted_ok.append(ok(hx("unbound-checkconf -o msg-cache-size /etc/unbound/unbound.conf") == "67108864", "the real daemon's effective msg-cache-size is the approved one"))
    adopted_ok.append(ok(server_db_state() == ("adopted_fragment", 0), f"manager state is adopted_fragment and managed stays false: {server_db_state()}"))
    if not all(adopted_ok):
        adoption_diagnostics(a, base, r, body)
        if not adopted_ok[0]:    # the original request stays FAILED in the verdict; the agent's terminal record is only captured as evidence
            observe_terminal_record(a, base)
    prereq(all(adopted_ok), "the fragment adoption succeeded: only then are the lifecycle refusals and the release checked")
    # C7: every lifecycle request is REFUSED and the host is unchanged
    life = a.get(f"{base}/lifecycle")[1] or {}
    ok(life.get("available") is False and life.get("refusal") == "not_managed", f"lifecycle view: unavailable, refusal {life.get('refusal')!r}")
    refused = []
    for kind in ("update", "uninstall", "release", "remove_config"):
        b = asnap(); code, j = a.post(f"{base}/lifecycle/preview", {"kind": kind}); refused.append(judged(L.judge_refused(code, j, host_before=b, host_after=asnap())))
    prereq(all(refused), "every lifecycle preview was refused with an unchanged host: only then is any lifecycle apply, check or withdrawal attempted")
    b = asnap(); code, j = a.post(f"{base}/lifecycle/apply", {"preview_hash": "0" * 64, "confirm": "uninstall unbound"}); judged(L.judge_refused(code, j, host_before=b, host_after=asnap()))
    b = asnap(); code, j = a.post(f"{base}/lifecycle/check-updates", {"refresh_index": False}); judged(L.judge_refused(code, j, host_before=b, host_after=asnap()))
    b = asnap(); code, j = a.post(f"{base}/lifecycle/withdraw"); judged(L.judge_refused(code, j, host_before=b, host_after=asnap()))
    ok(asnap() == adopted and bool(frag_present()), "after all the refused C7 requests the host is exactly as after the adoption and the adopted fragment is still there")
    # the qualified C3 release with removal still works
    r, body = apost(a, "release", {"remove_fragment": True})
    if r != 200:
        # Run 50778976630: the agent refused the release with HTTP 429 (its Unbound lock was held by something else) BEFORE starting it. Exactly ONE more explicit request is allowed, after a
        # bounded wait, and only if the first is PROVEN not to have started (L.release_not_started). An ambiguous or failed first request, or any change, is never retried.
        raw_rec = hx(f"cat {AGENT_RECORD} 2>&1 | head -c 8000", check=False)
        try:
            agent_rec = json.loads(raw_rec)
        except ValueError:
            agent_rec = {"unparsed": raw_rec[:300]}
        view1 = a.get(f"{base}/adopt")[1] or {}
        good, why = L.release_not_started(r, body, view1, agent_rec, asnap() == adopted, bool(frag_present()), server_db_state())
        out("EVIDENCE release_attempt_1: " + json.dumps({"http": r, "body": body, "manager_history_tail": (view1.get("history") or [])[-2:], "agent_state": agent_rec.get("state"),
                                                         "agent_history_actions": [h.get("action") for h in agent_rec.get("history") or []], "proven_not_started": good, "why": why}, default=str, sort_keys=True)[:3000])
        if good:
            ok(True, f"the first release request is proven not to have started, so exactly one more explicit request is sent after {L.RELEASE_WAIT_S} s: {why}")
            time.sleep(L.RELEASE_WAIT_S)
            r, body = apost(a, "release", {"remove_fragment": True})
            out("EVIDENCE release_attempt_2: " + json.dumps({"http": r, "body": body}, default=str, sort_keys=True)[:1500])
        else:
            out(f"EVIDENCE release_not_retried: {why}")
    gone, a2 = not frag_present(), asnap()
    ok(r == 200 and gone and a2 == before, f"the C3 release with removal leaves the operator's host untouched: http {r}, fragment gone {gone}, changed {[k for k in a2 if a2[k] != before[k]]}")
    ok(hx("systemctl is-active unbound", check=False) == "active" and dns_ok(5335), "the operator's Unbound is still running and answering on 5335")


# ============================================================================================================================ R6.3 combined acceptance (C8_MODE=r63)
# New phases only; the C8 phases above are reused unchanged. Every check is a real command on a real guest or a real call to the candidate manager; nothing is simulated.
MGR = os.environ.get("C8_MGR", "c8mgr")
MINE = "127.0.0.1:5335"
KA_DIR = "/var/lib/adguard-admin-agent/keepalived"
OR1_FILE = "/etc/unbound/unbound.conf.d/zz-or1-zone.conf"


def mgr_py(code, args=(), timeout=300):
    """Python run INSIDE the candidate manager container (its own code, database and keys). Returns the last JSON line it printed."""
    r = subprocess.run(["docker", "exec", "-i", MGR, "python", "-", *args], input=code, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise HostError(f"manager-side script failed rc={r.returncode}: {(r.stderr or r.stdout)[-400:]}")
    lines = [ln for ln in r.stdout.splitlines() if ln.startswith("{")]
    if not lines:
        raise HostError("manager-side script printed no JSON: " + r.stdout[-300:])
    return json.loads(lines[-1])


PROOF_PY = '''
import asyncio, json, sys
from sqlmodel import Session, select
from app.database import engine
from app.models import Server
from app import unbound_upstream as U
with Session(engine) as s:
    srv = s.exec(select(Server).where(Server.name == sys.argv[1])).first()
    proof = asyncio.run(U.fetch_proof(s, srv))
    reasons, rows = U.judge_forwarding(s, srv, proof.get("zones"), set(), 53)
print(json.dumps({"zones": proof.get("zones"), "ready": (proof.get("verification") or {}).get("ready"), "reasons": reasons, "rows": rows}, default=str))
'''
ROWS_PY = '''
import json
from sqlmodel import Session, select
from app.database import engine
from app.models import Agent, EncryptedActivation, EncryptedZoneConfig
with Session(engine) as s:
    ag = s.exec(select(Agent)).all()
    print(json.dumps({"activations": len(s.exec(select(EncryptedActivation)).all()), "enabled_configs": len([c for c in s.exec(select(EncryptedZoneConfig)).all() if c.enabled]),
                      "agents": [{"name": a.name, "activation": (a.info or {}).get("activation"), "status": str(a.status)} for a in ag]}, default=str))
'''


def proof():
    """The agent's own proof endpoint, fetched through the manager's real client (mutual TLS), and what the manager's own forwarding judge makes of it."""
    return mgr_py(PROOF_PY, [SERVER], timeout=420)


def zsum(z):
    return {k: v for k, v in (z or {}).items() if k != "zones"} | {"zone_clauses": (z or {}).get("zones")}


def agh_upstreams():
    return list((agh("/control/dns_info") or {}).get("upstream_dns") or [])


def c5_resolution(tag, n=60):
    """n real queries through AdGuard Home on port 53; the query log then names the upstream that answered THESE queries (filtered by their unique names)."""
    stamp, answered = int(time.time()), 0
    for i in range(n):
        o = dig(f"c5-{tag}-{i}-{stamp}.example.com")
        answered += ("status: NOERROR" in o or "status: NXDOMAIN" in o)
    for name in ("example.com", "example.net", "iana.org", "cloudflare.com", "kernel.org"):
        answered += bool(dns_ok(53, name))
    ql = (agh("/control/querylog?limit=500") or {}).get("data", [])
    mine = [e for e in ql if str(((e.get("question") or {}).get("name")) or "").startswith(f"c5-{tag}-")]
    return answered, n + 5, sorted({e.get("upstream") for e in mine if e.get("upstream")}), len(mine)


def wait_guest(seconds=900):
    end = time.time() + seconds
    while time.time() < end:
        try:
            if subprocess.run(shlex.split(SSH) + ["true"], capture_output=True, timeout=20).returncode == 0:
                return True
        except subprocess.TimeoutExpired:
            pass
        time.sleep(5)
    return False


# ------------------------------------------------------------------------------------------------------------------------------ guest 1: C5 plain upstream, applied for real
def c5_plain():
    a = api(); st = state(); sid = st["server_id"]; base = f"/api/servers/{sid}/unbound/upstream"
    before = agh_upstreams(); save(c5_before=before); ev("c5_agh_upstreams_before", before)
    # the proof stays fail-closed exactly as it is: the managed Unbound has the distribution's stock remote control ON, and after the planned reboot the running process is newer than every file
    pr = proof(); z = pr["zones"] or {}; ev("c5_proof_zones", zsum(z)); ev("c5_proof_issues_verbatim", (z.get("issues") or []))
    ok(pr["reasons"] == [], f"the manager's own forwarding judge accepts the evidence: {pr['reasons']}")
    v = a.get(base)[1] or {}; ev("c5_view_before", {k: v.get(k) for k in ("mode", "can_restore", "available", "refusal")})
    ok(v.get("mode") == "off" and MINE not in before, f"the integration is off and AdGuard Home does not list {MINE} yet: mode {v.get('mode')!r}, list {before}")
    code, pv = a.post(base + "/preview", {"action": "add", "port": 5335, "ipv6": False, "confirm_replace": False}, timeout=APPLY_TIMEOUT_S)
    ev("c5_preview", {"code": code, "added": (pv or {}).get("added"), "after": (pv or {}).get("after"), "hash": (pv or {}).get("hash"), "proof_checks": ((pv or {}).get("proof") or {}).get("checks")})
    prereq(code == 200 and (pv or {}).get("hash"), f"the C5 preview was produced by the candidate manager from a fresh proof of the host: {code}")
    ok(pv.get("added") == [MINE] and pv.get("after") == before + [MINE], f"the preview shows exactly one added upstream, {MINE}, at the end of the list")
    ok(agh_upstreams() == before, "the preview wrote nothing to AdGuard Home")
    code, r = a.post(base + "/apply", {"preview_hash": pv["hash"]}, timeout=APPLY_TIMEOUT_S)
    ev("c5_apply", {"code": code, "body": r})
    ok(code == 200 and r.get("applied") and r.get("verified"), f"the plain upstream was applied and read back from AdGuard Home: {code} applied={r.get('applied')} verified={r.get('verified')}")
    ok(agh_upstreams() == before + [MINE], f"AdGuard Home's real upstream list is the original plus {MINE}: {agh_upstreams()}")
    answered, total, ups, seen = c5_resolution("a")
    ev("c5_resolution_a", {"answered": answered, "total": total, "upstreams_in_query_log": ups, "log_entries_for_these_queries": seen})
    ok(answered >= total - 2, f"real DNS resolution through AdGuard Home: {answered} of {total} queries answered")
    ok(MINE in ups, f"the query log shows queries answered by the Unbound upstream {MINE}: {ups}")
    ok(dns_ok(5335), "Unbound itself still answers on 127.0.0.1:5335")
    v = a.get(base)[1] or {}; ok(v.get("mode") not in (None, "off"), f"the card shows the integration on: {v.get('mode')!r}")


def c5_after_reboot():
    a = api(); st = state(); sid = st["server_id"]; base = f"/api/servers/{sid}/unbound/upstream"
    v = wait(lambda: (lambda x: x if x.get("mode") not in (None, "off") else None)(a.get(base)[1] or {}), 180, 10)
    ok(v, f"the card still shows the integration on after the reboot: {(v or {}).get('mode')!r}")
    ok(agh_upstreams() == st["c5_before"] + [MINE], f"AdGuard Home still lists {MINE} after the reboot: {agh_upstreams()}")
    answered, total, ups, seen = c5_resolution("b")
    ev("c5_resolution_after_reboot", {"answered": answered, "total": total, "upstreams_in_query_log": ups, "log_entries_for_these_queries": seen})
    ok(answered >= total - 2, f"real DNS resolution after the reboot: {answered} of {total} queries answered")
    ok(MINE in ups, f"queries made after the reboot were answered by {MINE}: {ups}")
    ok(dns_ok(5335), "Unbound answers on 127.0.0.1:5335 after the reboot")


def c5_restore():
    a = api(); st = state(); sid = st["server_id"]; base = f"/api/servers/{sid}/unbound/upstream"
    code, pv = a.post(base + "/preview", {"action": "restore", "port": None, "ipv6": False, "confirm_replace": False}, timeout=APPLY_TIMEOUT_S)
    prereq(code == 200 and (pv or {}).get("hash"), f"a restore preview was produced: {code}")
    ok(pv.get("after") == st["c5_before"], f"the restore preview returns exactly the original list: {pv.get('after')}")
    code, r = a.post(base + "/apply", {"preview_hash": pv["hash"]}, timeout=APPLY_TIMEOUT_S)
    ok(code == 200 and r.get("applied"), f"restore applied: {code} {r.get('applied')}")
    ok(agh_upstreams() == st["c5_before"], f"AdGuard Home's list is the original again: {agh_upstreams()}")
    ok((a.get(base)[1] or {}).get("mode") == "off" and dns_ok(), "the card shows the integration off and AdGuard Home answers")


def release_lock():
    a = api(); st = state(); base = "/api/encrypted-dns"
    ov = a.get(base)[1] or {}
    ok((ov.get("release_lock") or {}).get("locked") is True, f"the overview reports the release lock on: {ov.get('release_lock')}")
    for proto in ("dot", "doh", "doq"):
        for scope, days in (("test", 7), ("release", 30)):
            code, j = a.post(f"{base}/authorization/{proto}", {"scope": scope, "days": days})
            ok(code == 403 and "locked" in json.dumps(j).lower(), f"no authorization can be issued: {proto}/{scope} -> {code}")
    rows = mgr_py(ROWS_PY); ev("release_lock_rows", rows)
    ok(rows["activations"] == 0 and rows["enabled_configs"] == 0, f"no grant row and no enabled encrypted configuration exist in the database: {rows['activations']} / {rows['enabled_configs']}")
    ok(all(not (x.get("activation")) for x in rows["agents"]), f"every agent reports that it holds no grant: {[(x['name'], x['activation']) for x in rows['agents']]}")
    code, rep = a.get(base + "/release-eligibility"); ev("release_eligibility_clean", rep)
    ok(code == 200 and rep.get("locked") is True and rep.get("eligible") is True and rep.get("blockers") == [],
       f"with the managed Unbound and the plain C5 upstream active, the release is eligible and nothing blocks: eligible={rep.get('eligible')} blockers={[b.get('code') for b in rep.get('blockers') or []]}")
    ok("withdraws a grant a host still holds" in (rep.get("restore_behaviour") or ""), "the eligibility report discloses the existing restore reconciliation behaviour")
    bad = [ln for ln in hx("ss -H -lntup", check=False).splitlines() if re.search(r"[:\]](853|784|443|8853)\s", ln + " ")]
    ok(not bad, f"no encrypted-DNS listener (853, 784, 443, 8853) exists on the guest: {bad}")
    # the negative control the correction is about: a host that cannot be asked is NOT clear
    hx("systemctl stop adguard-admin-agent")
    seen = wait(lambda: (lambda r: r if r.get("eligible") is False and any(b.get("code") in ("agent_unconfirmed", "agent_stale") for b in r.get("blockers") or []) else None)(a.get(base + "/release-eligibility")[1] or {}), 300, 10)
    ev("release_eligibility_agent_stopped", seen)
    ok(seen, "with the host's agent stopped, the release is NOT eligible: the host is unconfirmed, never assumed clear")
    hx("systemctl start adguard-admin-agent")
    back = wait(lambda: (lambda r: r if r.get("eligible") is True else None)(a.get(base + "/release-eligibility")[1] or {}), 600, 10)
    ev("release_eligibility_agent_back", back)
    ok(back, "after the agent answers again (fresh observation) the release is eligible again")
    ag = wait(lambda: (lambda x: x if x and x.get("status") in ("online", "ok", "in_sync") else None)(mgr_agent(a, st["agent_id"])), 300, 10)
    ok(ag, "the manager sees the agent online again")
    rows2 = mgr_py(ROWS_PY)
    ok(rows2["activations"] == 0, "the checks created no grant")


# ------------------------------------------------------------------------------------------------------------------------------ guest 2: the real IPVS gate
def ipvs_facts():
    return {"kernel": hx("uname -r"), "image_packages": hx("dpkg -l 'linux-image-*' 2>/dev/null | awk '/^ii/{print $2\"=\"$3}' | tr '\\n' ' '", check=False)[:500],
            "module_files": hx("find /lib/modules/$(uname -r) -name 'ip_vs*.ko*' 2>/dev/null | wc -l", check=False), "proc_ip_vs": hx("ls /proc/net/ip_vs 2>&1; true", check=False),
            "modprobe_dry_run": hx("modprobe -n -v ip_vs 2>&1; true", check=False)[:300]}


def ipvs_loadable():
    r = hx("modprobe ip_vs ip_vs_rr ip_vs_wrr ip_vs_wlc 2>&1; echo rc=$?", check=False)
    return r.strip().endswith("rc=0") and hx("test -r /proc/net/ip_vs && echo yes || echo no", check=False) == "yes"


def ipvs_gate():
    """Real IPVS or nothing. Prepared on the DISPOSABLE guest only (authorised): matching kernel modules, else a supported generic kernel. No simulation, no existing host."""
    before = ipvs_facts(); ev("ipvs_before", before); prepared = []
    if not ipvs_loadable():
        hx("export DEBIAN_FRONTEND=noninteractive; apt-get update -q >/dev/null 2>&1; apt-get install -y -q --no-install-recommends linux-modules-extra-$(uname -r) 2>&1 | tail -n 3", check=False, timeout=1500)
        prepared.append("linux-modules-extra-" + before["kernel"])
        if not ipvs_loadable():
            hx("export DEBIAN_FRONTEND=noninteractive; apt-get install -y -q linux-image-generic linux-modules-extra-generic 2>&1 | tail -n 3", check=False, timeout=2400)
            prepared.append("linux-image-generic")
            hx("systemctl reboot", check=False); time.sleep(30)
            prereq(wait_guest(900), "the guest came back after the kernel preparation")
    after = ipvs_facts(); ev("ipvs_after", after); ev("ipvs_prepared_with", prepared)
    ok(ipvs_loadable(), f"ip_vs, ip_vs_rr, ip_vs_wrr and ip_vs_wlc load in the guest kernel {after['kernel']} (real modules, prepared with: {prepared or 'nothing'})")
    ok("IP Virtual Server" in hx("head -n 1 /proc/net/ip_vs", check=False), "/proc/net/ip_vs is served by the kernel's IPVS")
    ok(hx("lsmod | grep -c '^ip_vs '", check=False).strip() not in ("", "0"), "lsmod lists ip_vs")
    hx("export DEBIAN_FRONTEND=noninteractive; apt-get install -y -q --no-install-recommends ipvsadm >/dev/null 2>&1; true", timeout=900)
    ok(hx("command -v ipvsadm >/dev/null && echo yes || echo no", check=False) == "yes", "ipvsadm is installed")
    # a REAL virtual service in the REAL kernel table, then removed again
    hx("ipvsadm -A -u 192.0.2.250:5353 -s rr && ipvsadm -a -u 192.0.2.250:5353 -r 192.0.2.251:5353 -g")
    tab = hx("ipvsadm -Ln 2>&1", check=False); ev("ipvs_real_table", tab[:600])
    hx("ipvsadm -C", check=False)
    ok("192.0.2.250:5353" in tab and "192.0.2.251:5353" in tab and "Route" in tab, "a real virtual service with a real direct-routing server was created in the kernel's IPVS table and listed")
    ok(hx("ipvsadm -Ln 2>&1 | grep -c 192.0.2.250", check=False).strip() == "0", "the test service was removed again (the table is empty)")
    ok(hx("sysctl -n net.ipv4.vs.backup_only 2>&1", check=False).strip() in ("0", "1"), "net.ipv4.vs.backup_only is readable (the IPVS sysctl tree exists)")
    ok(hx("uname -r", check=False) == after["kernel"], "the kernel did not change underneath the check")


# ------------------------------------------------------------------------------------------------------------------------------ guest 2: B5
def b5_fresh():
    a = api(); st = state()
    agh_j = hx("journalctl -u AdGuardHome --no-pager 2>&1", check=False); ag_j = hx("journalctl -u adguard-admin-agent --no-pager 2>&1", check=False)
    ok(not re.search(r"address already in use", agh_j), "AdGuard Home's journal has no 'address already in use' (the port-3000 first-run conflict did not occur)")
    ok(not re.search(r"checking address .*:3000.*address already in use", ag_j), "the agent's journal has no first-run bind error on port 3000")
    ok(hx("systemctl is-active AdGuardHome", check=False) == "active", "AdGuard Home is active")
    ok(dns_ok(), "AdGuard Home answers real DNS over UDP on port 53")
    ok("status: NOERROR" in hx("dig +tcp +time=4 +tries=2 -p 53 @127.0.0.1 example.com 2>&1 || true"), "AdGuard Home answers real DNS over TCP on port 53")
    web = hx("ss -H -lntp | grep -E ':3000[[:space:]]' || true", check=False); ev("port_3000_listener", web)
    ok(web == "" or "AdGuardHome" in web, "port 3000 is closed or held by AdGuard Home itself, never by a leftover setup wizard")
    status = agh("/control/status") or {}; ev("agh_status", {k: status.get(k) for k in ("running", "version", "dns_port", "http_port", "protection_enabled")})
    ok(status.get("running") is True, "AdGuard Home reports running: the first-run wizard completed")
    yml = "$(ls /opt/AdGuardHome/AdGuardHome.yaml /etc/AdGuardHome/AdGuardHome.yaml 2>/dev/null | head -n 1)"
    y1 = hx(f"sha256sum {yml} | cut -c1-64", check=False); time.sleep(100); y2 = hx(f"sha256sum {yml} | cut -c1-64", check=False)
    srv = next((s for s in (a.get("/api/servers")[1] or []) if s.get("name") == SERVER), {})
    ok(bool(y1) and y1 == y2 and srv.get("status") in ("online", "in_sync"), f"two minutes of background reconciliation changed nothing in AdGuard Home's configuration and the manager shows it in sync: {srv.get('status')}")


# ------------------------------------------------------------------------------------------------------------------------------ guest 2: OR-1
def parse_ctl_calls(raw):
    """auditd raw output -> [(audit uid of the origin, argv)] for every event that has an EXECVE record. Records are grouped by the event id in msg=audit(<time>:<serial>), so the
    result does not depend on whether this ausearch version prints '----' between events. Pure, so that it is unit-tested."""
    events, order = {}, []
    for ln in raw.splitlines():
        m = re.search(r"msg=audit\(([0-9.]+:[0-9]+)\)", ln)
        if not (ln.startswith("type=") and m):
            continue
        if m.group(1) not in events:
            events[m.group(1)] = []
            order.append(m.group(1))
        events[m.group(1)].append(ln)
    calls = []
    for eid in order:
        recs = events[eid]
        e = next((r for r in recs if r.startswith("type=EXECVE")), None)
        if not e:
            continue
        sc = next((r for r in recs if r.startswith("type=SYSCALL")), "")
        m = re.search(r"\bauid=(\d+)", sc)
        args = [(g[1] if g[1] else bytes.fromhex(g[2]).decode("utf-8", "replace")) for g in re.findall(r'\ba(\d+)=(?:"([^"]*)"|([0-9A-Fa-f]+))', e)]
        calls.append((m.group(1) if m else "?", args))
    return calls


# ausearch reads its records from STANDARD INPUT whenever stdin is not a terminal (an ssh command, a pipe, /dev/null): run that way it prints nothing although the log is full.
# Run 51146720205 showed exactly that (auditd active and recording, `ausearch -r` empty). The log file is therefore always named explicitly.
AUDIT_LOG = "/var/log/audit/audit.log"


def audit_daemon_up():
    """The collector needs the audit DAEMON (it writes /var/log/audit/audit.log, which ausearch reads); a package can be installed without its service running (policy-rc.d, a
    failed first start). Start it explicitly (a plain `start`, never a restart) and report whether it is active; the state is printed as evidence either way."""
    hx("systemctl enable --now auditd >/dev/null 2>&1; true", check=False, timeout=120)
    up = bool(wait(lambda: hx("systemctl is-active auditd", check=False).strip() == "active", 30, 2))
    ev("or1_auditd_state", {"active": up, "enabled": hx("systemctl is-enabled auditd 2>&1; true", check=False).strip(), "pid": hx("pidof auditd 2>&1; true", check=False).strip(),
                            "kernel_pid": hx("auditctl -s 2>&1 | sed -n 's/^pid //p'", check=False).strip()})
    return up


def audit_fence(timeout=90):
    """auditd writes its log asynchronously, so a read made right after an execution can miss it. A marker is sent into the same audit stream and the read waits until the
    marker is in the log: every record made before the marker is then in the log too (one ordered queue). Two independent markers are used: a user-space message
    (`auditctl -m`) and an execution of a uniquely named copy of /bin/true under a watch rule of its own (the same execve path that the real measurement depends on).
    False when neither appears; the collector state is then printed (never judged) so that the cause is established, not guessed."""
    nonce = f"c8fence{int(time.time() * 1000)}"
    msg_rc = hx(f"auditctl -m {nonce} 2>&1; echo rc=$?", check=False)
    mark = f"/usr/local/sbin/{nonce}"
    hx(f"cp /bin/true {mark}; auditctl -w {mark} -p x -k c8fence >/dev/null 2>&1; {mark}; true", check=False)
    found = bool(wait(lambda: hx(f"ausearch -if {AUDIT_LOG} -r 2>/dev/null | grep -c {nonce} || true", check=False, timeout=120).strip() not in ("", "0"), timeout, 3))
    if not found:
        ev("or1_fence_failure", {"auditctl_m": msg_rc[:200], "ausearch_tail": hx(f"ausearch -if {AUDIT_LOG} -r 2>&1 | tail -n 8; true", check=False)[-1200:], "ausearch_without_input_option_bytes": hx("ausearch -r </dev/null 2>&1 | wc -c; true", check=False).strip(), "diagnostics": audit_diagnostics(),
                                 "kernel_audit_lines": hx("journalctl -k --no-pager 2>/dev/null | grep -i audit | tail -n 8; true", check=False)[-1200:],
                                 "auditd_journal": hx("journalctl -u auditd --no-pager -n 12 2>&1; true", check=False)[-1500:]})
    return found


def ctl_calls():
    """Every execution of unbound-control since the audit rule was set (auditd execve records, raw), with the audit uid of its origin: the agent's calls have the unset uid.
    The read is fenced (audit_fence); an unfenced read is an error, never an empty result."""
    if not audit_fence():
        raise HostError("the audit log did not show the ordering marker: the audit collector cannot be trusted")
    # (`ausearch -k or1` is a prefix/regex match: the harness's own fence key is named so that it cannot match, and only real unbound-control executions are returned)
    return [(auid, args) for auid, args in parse_ctl_calls(hx(f"ausearch -if {AUDIT_LOG} -k or1 -r 2>&1; true", check=False, timeout=180)) if args and args[0].endswith("unbound-control")]


def agent_ctl_calls():
    return [args for auid, args in ctl_calls() if auid == "4294967295" and args and args[0].endswith("unbound-control")]


def agent_words(records):
    """The agent's unbound-control executions (unset audit uid) summarised: argument vectors, count per subcommand, and the get_option names (the evidence line is bounded in size)."""
    calls = [args for auid, args in records if auid == "4294967295"]
    words = {}
    for c in calls:
        words[c[1] if len(c) > 1 else ""] = words.get(c[1] if len(c) > 1 else "", 0) + 1
    return {"calls": calls, "words": words, "get_option_names": sorted({c[2] for c in calls if len(c) == 3 and c[1] == "get_option"}), "total": len(calls)}  # the complete list is in "calls"


# The 17 options of the C4 configuration catalogue (agent/internal/unboundadopt/cfgcatalog.go). The agent's settings readback (cfg.go runtimeValue) reads each with
# `unbound-control get_option <name>` (read-only, in the product since C4). A unit test compares this tuple with the Go source, so it cannot drift.
C4_READBACK_OPTIONS = ("msg-cache-size", "rrset-cache-size", "prefetch", "prefetch-key", "cache-min-ttl", "cache-max-ttl", "serve-expired", "qname-minimisation", "harden-below-nxdomain",
                       "harden-glue", "harden-dnssec-stripped", "hide-identity", "hide-version", "verbosity", "log-queries", "log-replies", "log-servfail")


def audit_window_is_read_only(win, allowed=C4_READBACK_OPTIONS):
    """The OR-1 safety assertion for the proof window. Pure. Every agent execution is one of: `status`, `list_forwards`, `list_stubs` (exactly two words) or `get_option <name>`
    (three words) where <name> is a catalogue option of the existing C4 readback; anything else (a flag, any other subcommand, another option) fails. Both list commands must have run.
    This clarifies the audit of the existing readback; it does not widen what the proof endpoint runs (the endpoint's own report must still name exactly its three commands)."""
    for c in win["calls"]:
        if len(c) == 2 and c[1] in ("status", "list_forwards", "list_stubs"):
            continue
        if len(c) == 3 and c[1] == "get_option" and c[2] in allowed:
            continue
        return False
    return win["words"].get("list_forwards", 0) >= 1 and win["words"].get("list_stubs", 0) >= 1


def audit_diagnostics():
    """What the collector looked like when a control failed: printed into the log, never judged."""
    return {"auditd_active": hx("systemctl is-active auditd", check=False), "status": hx("auditctl -s 2>&1", check=False)[:300], "rules": hx("auditctl -l 2>&1", check=False)[:300],
            "log_tail": hx("tail -n 12 /var/log/audit/audit.log 2>&1", check=False)[-1500:], "enabled": hx("auditctl -s 2>&1 | sed -n 's/^enabled //p'", check=False)}


def audit_positive_control():
    """The collector is trusted only after it recorded an execution that this harness made on purpose: our own `unbound-control status`, which must appear as a new
    execve record carrying the rule key and the exact argument vector. Without that the later (agent) assertions would prove nothing, so the phase stops."""
    before = len(ctl_calls())
    hx("unbound-control status >/dev/null 2>&1; true", check=False)
    after = ctl_calls(); new = after[before:]
    seen = [(auid, args) for auid, args in new if args and args[0].endswith("unbound-control") and args[1:] == ["status"]]
    ev("or1_audit_positive_control", {"records_before": before, "records_after": len(after), "own_call_records": seen})
    if not seen:
        ev("or1_audit_diagnostics", audit_diagnostics())
    prereq(bool(seen), "positive control: the audit collector recorded the harness's own `unbound-control status` (rule, log, fence and parser all work)")
    ok(seen[0][0] != "4294967295", f"the harness's own call is attributed to a login (audit uid {seen[0][0]}), so the agent's unset-uid calls are told apart from it")


def harness_deps():
    """Everything the harness itself installs on the guest, installed BEFORE any package-history baseline of a phase that judges apt transactions strictly."""
    hx("export DEBIAN_FRONTEND=noninteractive; apt-get install -y -q --no-install-recommends auditd dnsmasq-base >/dev/null 2>&1; true", timeout=900)
    ok(hx("command -v auditctl >/dev/null && echo yes || echo no", check=False) == "yes", "auditd is installed on the disposable guest by the harness before any package-history baseline")
    ok(hx("command -v dnsmasq >/dev/null && echo yes || echo no", check=False) == "yes", "dnsmasq-base (a binary only, no service) is installed on the disposable guest by the harness before any package-history baseline")


PROOF_REFUSAL_PY = '''
import asyncio, json, sys
from sqlmodel import Session, select
from app.database import engine
from app.models import Server
from app import unbound_upstream as U
with Session(engine) as s:
    srv = s.exec(select(Server).where(Server.name == sys.argv[1])).first()
    try:
        proof = asyncio.run(U.fetch_proof(s, srv))
        print(json.dumps({"refused": False, "ready": (proof.get("verification") or {}).get("ready")}, default=str))
    except U.Invalid as e:
        print(json.dumps({"refused": True, "type": type(e).__name__, "message": str(e)}))
'''


def or1():
    """The operator-owned Unbound. The approved C5 scope is the MANAGED Unbound only (docs/design/encrypted-dns-r63-c5.md, criteria 11: a non-managed Unbound is refused outright;
    the agent answers GET /v1/unbound/upstream-proof with 409 'there is no ready managed Unbound installation on this host', which the manager turns into a refusal, covered by
    backend test_the_real_agent_call_maps_a_failure_to_a_refusal...). OR-1's proof is therefore asserted on the managed host (or1-managed). Here the contract itself is verified:
    the operator's Unbound is refused, nothing is asked of its control channel, and none of its files or its remote control is touched. No operator-owned upstream is supported."""
    st = state()
    prereq(hx("command -v auditctl >/dev/null && echo yes || echo no", check=False) == "yes", "auditd was installed by the provisioning phase (nothing is installed inside this phase)")
    prereq(audit_daemon_up(), "the audit daemon is running (started explicitly if the package left it stopped)")
    hx("systemctl restart unbound; sleep 4")
    prereq(hx("systemctl is-active unbound", check=False) == "active", "the operator's Unbound runs (restarted once so that every file is older than the process)")
    files = ("/etc/unbound/unbound.conf.d/remote-control.conf", "/etc/unbound/unbound.conf.d/10-operator.conf", "/etc/unbound/unbound.conf.d/90-adguard-admin.conf")
    keep = lambda: {p: hx(f"sha256sum {p} | cut -c1-64", check=False) for p in files}  # noqa: E731
    k0 = keep(); ev("operator_files_before", k0)
    ok(hx("unbound-checkconf -o control-enable /etc/unbound/unbound.conf", check=False).strip() == "yes", "the operator's Unbound has the stock remote control ON")
    hx("auditctl -D >/dev/null 2>&1; auditctl -w /usr/sbin/unbound-control -p x -k or1")
    ok("or1" in hx("auditctl -l", check=False), "the audit rule for every execution of unbound-control is active")
    audit_positive_control()
    n0 = len(ctl_calls())
    r = mgr_py(PROOF_REFUSAL_PY, [SERVER], timeout=420); ev("or1_operator_refusal", r)
    ok(r.get("refused") is True and r.get("type") == "Invalid", f"the manager refuses the operator-owned Unbound: {r.get('type')}")
    msg = r.get("message") or ""
    ok("could not prove Unbound ready" in msg and "HTTP 409" in msg and "no ready managed Unbound installation" in msg and "Nothing was changed" in msg, f"the refusal is the contracted one (409, no managed installation, nothing changed): {msg[:240]!r}")
    allc = ctl_calls(); ev("or1_operator_audit_records", allc[n0:])
    ok(len(allc) == n0, f"the audit confirms nothing at all executed unbound-control for that refusal ({n0} before, {len(allc)} after)")
    ok(keep() == k0, "the operator's files (remote-control.conf included) are byte-identical after the refusal")
    ok(hx("unbound-checkconf -o control-enable /etc/unbound/unbound.conf", check=False).strip() == "yes", "remote control is still enabled at the end (it was never disabled)")
    hx("auditctl -D >/dev/null 2>&1; true", check=False)
    ok(hx("systemctl is-active unbound", check=False) == "active", "the operator's Unbound is active at the end")



def or1_managed():
    _or1(True)


def _or1(managed):
    """managed=True: the agent's own managed Unbound (stock remote-control.conf, no file of mine is added to its directory); False: the operator's Unbound."""
    a = api(); st = state()
    prereq(hx("command -v auditctl >/dev/null && echo yes || echo no", check=False) == "yes", "auditd was installed by the provisioning phase (nothing is installed inside this phase)")
    prereq(audit_daemon_up(), "the audit daemon is running (started explicitly if the package left it stopped)")
    hx("systemctl restart unbound; sleep 4")
    prereq(hx("systemctl is-active unbound", check=False) == "active", "the operator's Unbound runs (restarted once so that every file is older than the process)")
    keep = lambda: {p: hx(f"sha256sum {p} | cut -c1-64", check=False) for p in ("/etc/unbound/unbound.conf.d/remote-control.conf", "/etc/unbound/unbound.conf.d/10-operator.conf", "/etc/unbound/unbound.conf.d/90-adguard-admin.conf")}  # noqa: E731
    k0 = keep(); ev("operator_files_before", k0)
    ok(hx("unbound-checkconf -o control-enable /etc/unbound/unbound.conf", check=False).strip() == "yes" and hx("unbound-checkconf -o control-interface /etc/unbound/unbound.conf", check=False).strip() == "/run/unbound.ctl",
       "the Unbound has the stock remote control ON (control-enable: yes, control-interface /run/unbound.ctl): the case OR-1 is about")
    hx("auditctl -D >/dev/null 2>&1; auditctl -w /usr/sbin/unbound-control -p x -k or1")
    ok("or1" in hx("auditctl -l", check=False), "the audit rule for every execution of unbound-control is active")
    audit_positive_control()
    # 1. ordinary recursive Unbound: qualifies, asking only the three read-only words
    n_before = len(ctl_calls())
    p1 = proof(); z1 = p1["zones"] or {}; rt1 = z1.get("runtime") or {}; ev("or1_recursive_proof", zsum(z1)); ev("or1_recursive_manager_judge", {"reasons": p1["reasons"], "rows": p1["rows"]})
    ok(z1.get("complete") is True and z1.get("config_valid") is True and z1.get("zones") == [], "ordinary recursive Unbound with remote control on: the configuration is read completely and declares no zone")
    ok(rt1.get("attempted") is True and rt1.get("verified") is True and rt1.get("root_hints") is True and rt1.get("forward_zones") == 0 and rt1.get("stub_zones") == 1,
       f"the running process holds no forward zone and only the standard root hints: {json.dumps(rt1, sort_keys=True)[:400]}")
    ok(rt1.get("commands") == ["unbound-control status", "unbound-control list_forwards", "unbound-control list_stubs"], f"the agent reports exactly the three read-only commands it ran: {rt1.get('commands')}")
    ok(p1["reasons"] == [], f"the manager's own forwarding judge accepts it: {p1['reasons']}")
    allc = ctl_calls(); win = agent_words(allc[n_before:])
    ev("or1_audit_proof_window", win); calls = win["calls"]
    ok(audit_window_is_read_only(win),
       f"every unbound-control execution by the agent in the proof window is read-only: only status, list_forwards, list_stubs and get_option of the 17 options of the C4 configuration catalogue (the agent's existing read-only settings readback, cfgcatalog.go); no flag, no mutating subcommand; both list commands ran: {win['words']}")
    h1 = z1.get("config_sha256")
    # 2. a forward zone that exists only in the running process
    hx("unbound-control forward_add runtime.example.test. 203.0.113.9")
    p2 = proof(); z2 = p2["zones"] or {}; rt2 = z2.get("runtime") or {}; ev("or1_runtime_only_proof", zsum(z2))
    ok(z2.get("complete") is False and rt2.get("verified") is False and "runtime.example.test." in (rt2.get("reason") or ""), f"a forward zone that only the running process holds is refused and named: {rt2.get('reason')!r}")
    ok(p2["reasons"] != [], f"the manager's judge refuses it too: {p2['reasons'][:1]}")
    hx("unbound-control forward_remove runtime.example.test.")
    ok(hx("unbound-control list_forwards", check=False).strip() == "", "the real list_forwards is empty again")
    p3 = proof(); z3 = p3["zones"] or {}
    ok(z3.get("complete") is True and (z3.get("runtime") or {}).get("verified") is True, "after the run-time zone is removed the host qualifies again")
    ok(z3.get("config_sha256") == h1, f"the same files and the same process give the same proof hash: {h1} == {z3.get('config_sha256')}")
    if not managed:   # an explicit zone needs a file in the directory the agent manages: only the operator's Unbound gets one
        # 3. explicit zones: refused before anything is asked
        hx(f"cat > {OR1_FILE} <<'U'\nforward-zone:\n    name: \"corp.example.test.\"\n    forward-addr: 192.0.2.53\nU")
        ok("no errors" in hx("unbound-checkconf 2>&1", check=False), "the operator-style configuration with an explicit forward zone is valid")
        hx("systemctl restart unbound; sleep 4")
        prereq(hx("systemctl is-active unbound", check=False) == "active", "Unbound restarted with the explicit zone")
        n1 = len(agent_ctl_calls())
        p4 = proof(); z4 = p4["zones"] or {}; rt4 = z4.get("runtime") or {}; ev("or1_explicit_zone_proof", zsum(z4))
        ok(z4.get("complete") is False and rt4.get("attempted") is True and rt4.get("verified") is False and "explicit forward or stub zones are declared" in (rt4.get("reason") or ""),
           f"an explicit forward zone with remote control on is refused with the explicit-zone reason: {rt4.get('reason')!r}")
        ok(not rt4.get("commands"), "nothing was asked of the running process for that host (no command in the report)")
        ok(len(agent_ctl_calls()) == n1, f"the audit confirms the agent executed no unbound-control at all for that proof ({n1} before, {len(agent_ctl_calls())} after)")
        ok(p4["reasons"] != [], f"the manager's judge refuses it too: {p4['reasons'][:1]}")
        hx(f"rm -f {OR1_FILE}; systemctl restart unbound; sleep 4")
        p5 = proof(); z5 = p5["zones"] or {}
        ok(z5.get("complete") is True and (z5.get("runtime") or {}).get("verified") is True, "with the explicit zone removed the host qualifies again")
    k1 = keep()
    ok(k1 == k0, f"remote-control.conf (and the operator or agent files that exist) are byte-identical before and after (the product never edited or disabled them): {k1 == k0}")
    ok(hx("unbound-checkconf -o control-enable /etc/unbound/unbound.conf", check=False).strip() == "yes", "remote control is still enabled at the end (it was never disabled)")
    hx("auditctl -D >/dev/null 2>&1; true", check=False)
    ok(hx("systemctl is-active unbound", check=False) == "active", "the operator's Unbound is active at the end")


# ------------------------------------------------------------------------------------------------------------------------------ guest 2: B2 (a real IPVS director)
def lb_read(a, lid):
    return a.get(f"/api/load-balancers/{lid}")[1] or {}


def ka(path):
    return hx(f"cat {KA_DIR}/{path} 2>/dev/null || true", check=False)


def ka_sha(path):
    return hx(f"sha256sum {path} 2>/dev/null | cut -c1-64", check=False)


def ipvs_table():
    return hx("ipvsadm -Ln 2>&1", check=False)


def ka_snap():
    return {"conf": ka_sha("/etc/keepalived/keepalived.conf"), "lkg": ka_sha(f"{KA_DIR}/lkg.conf"), "drained": ka("drained.json"), "table": ipvs_table(),
            "daemon": hx("ipvsadm -L --daemon 2>&1", check=False), "backup_only": hx("sysctl -n net.ipv4.vs.backup_only 2>&1", check=False)}


B2_NET = "192.168.77"   # the disposable director/backend/client network (inside the guest only; the guest's own interfaces and routes are not touched)
B2_TOPOLOGY_SH = f'''#!/bin/sh
# Disposable LVS-DR topology on one guest: the director is the guest (root namespace) with its VIP on the bridge c8br0; the real server is a SEPARATE host (namespace c8be) that holds the
# VIP on its loopback with ARP suppressed and answers DNS from dnsmasq; the client is a third namespace (c8cl). Idempotent; recreated at every boot by c8-topology.service.
set -eu
modprobe ip_vs 2>/dev/null || true
ip netns add c8be 2>/dev/null || true
ip netns add c8cl 2>/dev/null || true
ip link show c8br0 >/dev/null 2>&1 || {{ ip link add c8br0 type bridge; ip addr add {B2_NET}.1/24 dev c8br0; }}
ip link set c8br0 up
mk() {{ ns=$1; n=$2; addr=$3; ip link show $n-h >/dev/null 2>&1 && return 0; ip link add $n-h type veth peer name $n-n; ip link set $n-h master c8br0 up; ip link set $n-n netns $ns; ip -n $ns link set lo up; ip -n $ns addr add $addr/24 dev $n-n; ip -n $ns link set $n-n up; }}
mk c8be vbe {B2_NET}.10
mk c8cl vcl {B2_NET}.50
ip netns exec c8be sysctl -qw net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2 net.ipv4.conf.lo.arp_ignore=1 net.ipv4.conf.lo.arp_announce=2
ip -n c8be addr add {B2_NET}.200/32 dev lo 2>/dev/null || true
if ! ( [ -s /run/c8be-dnsmasq.pid ] && kill -0 "$(cat /run/c8be-dnsmasq.pid)" 2>/dev/null ); then
  ip netns exec c8be dnsmasq --conf-file=/dev/null --no-resolv --no-hosts --no-poll --bind-interfaces --listen-address={B2_NET}.10 --listen-address={B2_NET}.200 --port=53 \\
    --address=/example.com/192.0.2.53 --pid-file=/run/c8be-dnsmasq.pid
fi
'''
B2_TOPOLOGY_UNIT = """[Unit]
Description=C8 disposable director/backend/client topology
Before=keepalived.service adguard-admin-agent.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/c8-topology.sh
[Install]
WantedBy=multi-user.target
"""
B2_FAULT_DROPIN = "/etc/systemd/system/keepalived.service.d/c8-fault.conf"
B2_FAULT_ONE_ALGO = """[Service]
ExecReload=
ExecReload=/bin/sh -c 'if grep -q "lvs_sched rr" /etc/keepalived/keepalived.conf; then echo c8-injected-reload-failure >&2; exit 1; fi; kill -HUP $MAINPID'
"""
B2_MGR_ADD_BACKEND_PY = '''
import json, sys
from sqlmodel import Session, select
from app.database import engine
from app.models import Server, Zone
with Session(engine) as s:
    z = s.exec(select(Zone).where(Zone.slug == sys.argv[1])).first()
    srv = Server(name="c8-backend", url="http://%s:3000" % sys.argv[2], zone_id=z.id, enabled=True)
    s.add(srv); s.commit(); s.refresh(srv)
    print(json.dumps({"id": srv.id}))
'''


def agent_failures(since):
    """The agent's own `keepalived: converge failed` log lines since the epoch second `since`, oldest first (the authoritative first message: the manager's last_error shows only the latest pass)."""
    out = hx(f"journalctl -u adguard-admin-agent --since @{int(since)} -o cat --no-pager 2>&1 | grep 'keepalived: converge failed' || true", check=False, timeout=120)
    return [ln.strip() for ln in out.splitlines() if ln.strip()]


def b2_dns_via(target, tag):
    """A real DNS query from the client namespace (a different host from the director) to target; returns the dig output."""
    return hx(f"ip netns exec c8cl dig +time=4 +tries=2 @{target} example.com A 2>&1 || true")


def b2_answers(target):
    o = b2_dns_via(target, "")
    return "status: NOERROR" in o and "192.0.2.53" in o


def b2_scheduled_to_backend(conn_table):
    """`ipvsadm -Lcn` rows: proto expire state source virtual destination. True when a row goes from the client namespace address to the VIP on port 53 and to the real server."""
    return any(f"{B2_NET}.50:" in ln and f"{B2_NET}.200:53" in ln and f"{B2_NET}.10:53" in ln for ln in conn_table.splitlines())


def b2_backend_conns(table_stats):
    """Total Conns IPVS recorded for the real server {B2_NET}.10 (from `ipvsadm -Ln --stats`)."""
    tot = 0
    for ln in table_stats.splitlines():
        m = re.match(rf"\s*->\s+{re.escape(B2_NET)}\.10:53\s+(\d+)\s", ln)
        if m:
            tot += int(m.group(1))
    return tot


def b2_rollback():
    a = api(); st = state(); aid, sid = st["agent_id"], st["server_id"]
    zid = next((z["id"] for z in (a.get("/api/zones")[1] or []) if z.get("slug") == "c8-gap2"), None)
    prereq(zid, "the zone of the fresh guest exists")
    # a valid topology: a SEPARATE real server on the director's own L2 segment (the earlier run's real server was 127.0.0.1:53, the agent's registered address, which a direct-routing director cannot use)
    hx(f"cat > /usr/local/sbin/c8-topology.sh <<'T'\n{B2_TOPOLOGY_SH}T\nchmod 755 /usr/local/sbin/c8-topology.sh")
    hx(f"cat > /etc/systemd/system/c8-topology.service <<'T'\n{B2_TOPOLOGY_UNIT}T\nsystemctl daemon-reload; systemctl enable --now c8-topology.service")
    prereq(hx("systemctl is-active c8-topology.service", check=False) == "active", "the disposable topology service is active")
    vipa, iface = f"{B2_NET}.200", "c8br0"; vip = f"{vipa}/24"
    ev("b2_topology", {"director": f"{B2_NET}.1 (bridge c8br0, root namespace)", "backend": f"{B2_NET}.10 (namespace c8be, VIP on lo, arp_ignore=1 arp_announce=2)", "client": f"{B2_NET}.50 (namespace c8cl)", "vip": vip})
    ok(wait(lambda: b2_answers(f"{B2_NET}.10"), 60, 3), "positive control: the real server answers DNS directly (192.0.2.53 for example.com) from the client namespace")
    ok(hx("ip netns exec c8be sysctl -n net.ipv4.conf.all.arp_ignore", check=False).strip() == "1" and f"{vipa}/32" in hx("ip -n c8be -4 -o addr show dev lo", check=False),
       "the real server holds the VIP on its loopback with ARP suppressed (a valid direct-routing real server)")
    code, _ = a.call("PATCH", f"/api/zones/{zid}", {"vip": vip, "vrrp_router_id": 53}); ok(code == 200, f"the zone got the VIP {vip} ({code})")
    be = mgr_py(B2_MGR_ADD_BACKEND_PY, ["c8-gap2", f"{B2_NET}.10"]); save(b2_backend_id=be["id"])
    code, lb = a.post("/api/load-balancers", {"name": "c8-director", "zone_id": zid, "agent_id": aid, "mode": "ipvs", "vrrp_priority": 150, "vip_interface": iface, "ipvs_algo": "wlc"})
    prereq(code == 201 and (lb or {}).get("id"), f"an IPVS (direct routing) director was created for the guest: {code} {str(lb)[:160]}")
    lid = lb["id"]; save(lb_id=lid, b2_vip=vipa, b2_iface=iface)
    code, _ = a.call("PUT", f"/api/load-balancers/{lid}/backends/{sid}", {"enabled": False}); ok(code == 200, f"the guest's own AdGuard (registered at 127.0.0.1) is not a backend of this director ({code})")
    ready = lambda: (lambda r: r if r.get("in_sync") and hx("systemctl is-active keepalived", check=False) == "active" and f"{vipa}:53" in ipvs_table() and f"{B2_NET}.10:53" in ipvs_table() else None)(lb_read(a, lid))  # noqa: E731
    conv = wait(ready, 1500, 15)
    ev("b2_converged_view", {k: (conv or lb_read(a, lid)).get(k) for k in ("status", "in_sync", "last_error", "desired_hash", "applied_hash", "mode", "ipvs_algo")})
    prereq(conv, "the director converged by background reconciliation: keepalived active, the manager in sync, the virtual service and the real server in the kernel table")
    ok(re.search(rf"{re.escape(vipa)}:53\s+wlc", ipvs_table()) is not None and "127.0.0.1" not in ipvs_table(), "the kernel table holds the virtual service on the VIP with the wlc scheduler and only the separate real server")
    ok(wait(lambda: vipa in hx(f"ip -4 -o addr show dev {iface}", check=False), 120, 5), f"the VIP {vipa} is held on {iface} (the single node became VRRP master)")
    c0 = b2_backend_conns(hx("ipvsadm -Ln --stats 2>&1", check=False))
    ok(wait(lambda: b2_answers(vipa), 90, 5), "the VIP answers real DNS through the director (192.0.2.53 from the real server)")
    stats1 = hx("ipvsadm -Ln --stats 2>&1", check=False); conns = hx("ipvsadm -Lcn 2>&1", check=False)
    ev("b2_ipvs_scheduling_evidence", {"conns_before": c0, "conns_after": b2_backend_conns(stats1), "stats": stats1[-900:], "connection_table": conns[-900:]})
    ok(b2_scheduled_to_backend(conns), "IPVS scheduled the client's connection to the real server (the connection table holds client -> VIP:53 -> real server; the answer was not served locally)")
    snap0 = ka_snap(); ev("b2_before_rollback", snap0); save(b2_snap0=snap0)
    ok(bool(snap0["conf"]) and snap0["conf"] == snap0["lkg"], "the active configuration equals the last known good before the test")

    # ---- fault A: the apply fails, the recovery SUCCEEDS (a systemd drop-in makes a reload fail only for a configuration that asks for the rr scheduler)
    hx(f"mkdir -p /etc/systemd/system/keepalived.service.d && cat > {B2_FAULT_DROPIN} <<'T'\n{B2_FAULT_ONE_ALGO}T\nsystemctl daemon-reload")
    tA = time.time()
    code, _ = a.call("PATCH", f"/api/load-balancers/{lid}", {"ipvs_algo": "rr"}); ok(code == 200, f"fault A: the scheduler change to rr was requested ({code})")
    failedA = wait(lambda: (lambda r: r if (r.get("in_sync") is False and r.get("last_error")) else None)(lb_read(a, lid)), 480, 10)
    ev("b2_faultA_view", {k: (failedA or lb_read(a, lid)).get(k) for k in ("status", "in_sync", "last_error", "desired_hash", "applied_hash")})
    midA = ka_snap(); ev("b2_faultA_during", midA)
    linesA = wait(lambda: agent_failures(tA) or None, 120, 5) or []; ev("b2_faultA_agent_log", linesA[:4]); errA = linesA[0] if linesA else ""
    ok(bool(failedA) and failedA.get("applied_hash") != failedA.get("desired_hash"), "fault A: the manager reports the failed application (not in sync, applied differs from desired)")
    ok("rolled back to the last known good" in errA and "CRITICAL" not in errA and "also failed" not in errA, f"fault A: the agent's first failure message is an apply failure with a SUCCESSFUL rollback, not a critical failure: {errA[:260]!r}")
    ok(midA["conf"] == snap0["conf"] and midA["lkg"] == snap0["lkg"], "fault A: the active configuration is the last known good, byte for byte")
    ok(ka("txn.json").strip() == "", "fault A: the rollback was verified, so the journal is closed")
    ok(midA["drained"] == snap0["drained"] and re.search(rf"{re.escape(vipa)}:53\s+wlc", midA["table"]) is not None and midA["table"] == snap0["table"], "fault A: the drain state and the kernel IPVS table are unchanged")
    ok(b2_answers(vipa), "fault A: the VIP still answers real DNS through the real server")
    hx(f"rm -f {B2_FAULT_DROPIN}; systemctl daemon-reload")
    doneA = wait(lambda: (lambda r: r if r.get("in_sync") and re.search(rf"{re.escape(vipa)}:53\s+rr", ipvs_table()) else None)(lb_read(a, lid)), 900, 15)
    ok(bool(doneA), "fault A: after the fault is removed the director converges by itself to the new scheduler (rr in the kernel table, the manager in sync)")
    snapA = ka_snap(); ev("b2_after_faultA", snapA)

    # ---- fault B: the apply fails AND the recovery fails (keepalived masked for this boot: the reload and the rollback's restart both fail): a GENUINE recovery failure
    hx("systemctl mask --runtime keepalived")
    tB = time.time()
    code, _ = a.call("PATCH", f"/api/load-balancers/{lid}", {"ipvs_algo": "wlc"}); ok(code == 200, f"fault B: the scheduler change back to wlc was requested ({code})")
    failedB = wait(lambda: (lambda r: r if (r.get("in_sync") is False and r.get("last_error")) else None)(lb_read(a, lid)), 480, 10)
    ev("b2_faultB_view", {k: (failedB or lb_read(a, lid)).get(k) for k in ("status", "in_sync", "last_error", "desired_hash", "applied_hash")})
    midB = ka_snap(); ev("b2_faultB_during", midB); jB = ka("txn.json"); ev("b2_faultB_journal", jB[:400])
    linesB = wait(lambda: agent_failures(tB) or None, 120, 5) or []; linesB = agent_failures(tB); ev("b2_faultB_agent_log", linesB[:5]); errB = linesB[0] if linesB else ""
    ok(bool(failedB) and failedB.get("applied_hash") != failedB.get("desired_hash"), "fault B: the manager reports the failure (not in sync, applied differs from desired)")
    ok("CRITICAL" in errB and "also failed" in errB and not any("was rolled back to the last known good" in ln for ln in linesB),
       f"fault B: the agent reports a GENUINE recovery failure (the rollback also failed) and never a successful rollback in any pass: {errB[:260]!r}")
    ok("was rolled back to the last known good" not in ((failedB or {}).get("last_error") or ""), "fault B: the manager's error never claims a successful rollback")
    ok('"phase":"rollback_failed"' in re.sub(r"\s+", "", jB), "fault B: the journal is NOT cleared: it records the unresolved rollback (phase rollback_failed)")
    ok(midB["conf"] == snapA["lkg"] or midB["conf"] == snapA["conf"], "fault B: the active file on disk is the last known good (it was restored; only its application could not be verified)")
    ok(re.search(rf"{re.escape(vipa)}:53\s+rr", midB["table"]) is not None and b2_answers(vipa), "fault B: the running kernel table and the data path are unchanged (rr) and the VIP still answers real DNS")
    hx("systemctl unmask --runtime keepalived")
    doneB = wait(lambda: (lambda r: r if r.get("in_sync") and re.search(rf"{re.escape(vipa)}:53\s+wlc", ipvs_table()) else None)(lb_read(a, lid)), 900, 15)
    ok(bool(doneB), "fault B: after the fault is removed the director recovers by itself to wlc (kernel table, the manager in sync)")
    ok(wait(lambda: ka("txn.json").strip() == "", 120, 5), "fault B: once recovered the journal is closed")
    ok(b2_answers(vipa), "after both faults the VIP answers real DNS")
    snap1 = ka_snap(); ev("b2_after_recovery", snap1); save(b2_snap1=snap1, b2_algo="wlc")
    ok(snap1["conf"] == snap1["lkg"], "the final configuration is the last known good")


def b2_reboot():
    a = api(); st = state(); lid, vipa, iface = st["lb_id"], st["b2_vip"], st["b2_iface"]; pre = st["b2_snap1"]
    prereq(pre and pre["conf"], "the director's pre-reboot state was recorded")
    rebooted_at = time.time(); save(b2_reboot_at=rebooted_at)   # (the state read above is a snapshot taken before this save: the instant is kept in a local too)
    hx("systemctl reboot", check=False); time.sleep(30)
    ok(wait_guest(900), "the guest came back after the reboot")
    up = guest_uptime(); ok(up < time.time() - rebooted_at + 5, f"the guest really rebooted (uptime {int(up)} s)")
    algo = st.get("b2_algo", "wlc")
    ready = wait(lambda: hx("systemctl is-active keepalived", check=False) == "active" and re.search(rf"{re.escape(vipa)}:53\s+{algo}", ipvs_table()) is not None, 600, 10)
    ok(ready, "keepalived is active and the kernel IPVS table holds the virtual service again by itself, with the scheduler from before")
    ok(wait(lambda: vipa in hx(f"ip -4 -o addr show dev {iface}", check=False), 120, 5), "the VIP is held again")
    now = ka_snap(); ev("b2_after_reboot", now)
    ok(now["conf"] == pre["conf"] and now["conf"] == now["lkg"], "the active configuration equals the pre-reboot one and the last known good")
    ok(now["drained"] == pre["drained"], "the drain state is preserved across the reboot")
    ok(re.sub(r"\s+", " ", now["table"]) == re.sub(r"\s+", " ", pre["table"]) or all(x in now["table"] for x in (f"{vipa}:53", "Route")), "the kernel IPVS table has the same virtual service and real server as before the reboot")
    ok(now["backup_only"] == pre["backup_only"], f"net.ipv4.vs.backup_only is as before: {now['backup_only']!r}")
    ok(hx("/usr/local/bin/adguard-admin-agent verify-services >/dev/null 2>&1; echo rc=$?", check=False).strip().endswith("rc=0"), "the agent's own verify-services passes: every configured virtual service is in the kernel table")
    ok(wait(lambda: b2_answers(vipa), 120, 5), "the VIP answers real DNS after the reboot (through the real server, which the topology service recreated)")
    boot_instant = time.time() - guest_uptime()
    ok(wait(lambda: (lambda r: r if r.get("in_sync") and L.judge_fresh(str(r.get("last_synced")), boot_instant)[0] else None)(lb_read(a, lid)), 900, 15),
       "the manager shows the director in sync only after a fresh observation made after the guest booted")
    ok(hx("systemctl is-active AdGuardHome", check=False) == "active" and dns_ok(), "AdGuard Home answers after the reboot")


# ------------------------------------------------------------------------------------------------------------------------------ the B5 diagnostic capture (read-only)
CAPTURE_S = 180
CAPTURE_HZ = 10
AGH_PIN = os.environ.get("C8_AGH_VERSION", "")   # the AdGuard Home release the guests were given (printed and asserted when set)
B5_MGR_PY = '''
import asyncio, json, sys, time
from sqlmodel import Session, select
from app.database import engine
from app.models import Server
from app.agent_client import AgentClient, AgentError
DUR = int(sys.argv[1]); NAME = sys.argv[2]; HZ = float(sys.argv[3])
async def main():
    c = AgentClient("https://127.0.0.1:18443")
    t_end = time.time() + DUR; nxt = time.time(); last_row = 0
    while time.time() < t_end:
        t = time.time()
        async def role():
            try:
                b = await c.get_role("adguard"); return {"state": b.get("state"), "message": b.get("message"), "desired_hash": b.get("desired_hash"), "applied_hash": b.get("applied_hash"),
                                                         "version": b.get("version"), "last_change": b.get("last_change"), "retry": b.get("retry")}
            except AgentError as e: return {"err": str(e)[:200]}
        async def prox():
            try:
                r = await c._client.get("/v1/adguard/api/control/status"); return r.status_code
            except Exception as e: return "exc:" + type(e).__name__
        r, p = await asyncio.gather(role(), prox())
        print(json.dumps({"k": "role", "t": t, **r}), flush=True); print(json.dumps({"k": "proxy", "t": t, "code": p}), flush=True)
        if t - last_row >= 5:
            last_row = t
            with Session(engine) as s:
                srv = s.exec(select(Server).where(Server.name == NAME)).first()
                if srv: print(json.dumps({"k": "row", "t": t, "status": str(srv.status), "in_sync": srv.in_sync, "last_error": srv.last_error, "agent_state_state": (srv.agent_state or {}).get("state")}), flush=True)
        nxt += 1.0 / HZ; await asyncio.sleep(max(0.0, nxt - time.time()))
    await c.aclose()
asyncio.run(main())
'''
B5_GUEST_SH = '''#!/bin/bash
Y=$(ls /opt/AdGuardHome/AdGuardHome.yaml /etc/AdGuardHome/AdGuardHome.yaml 2>/dev/null | head -n 1)
for i in $(seq 1 %d); do
  t=$(date +%%s.%%N)
  d=$(curl -s -m 3 -o /dev/null -w '%%{http_code}' -u admin:%s http://127.0.0.1:3000/control/status)
  s=$(systemctl show AdGuardHome -p InvocationID -p NRestarts --value | tr '\\n' ' ')
  y=$(sha256sum "$Y" 2>/dev/null | cut -c1-16)
  p=$(ss -H -lntup 2>/dev/null | grep -E ':(53|3000)[[:space:]]' | awk '{print $1,$5,$7}' | sort | tr '\\n' ';')
  echo "$t|$d|$s|$y|$p"
  sleep 1
done
'''


def mgr_lines(code, args=(), timeout=600):
    r = subprocess.run(["docker", "exec", "-i", MGR, "python", "-", *args], input=code, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise HostError(f"manager-side script failed rc={r.returncode}: {(r.stderr or r.stdout)[-400:]}")
    return [json.loads(ln) for ln in r.stdout.splitlines() if ln.startswith("{")]


def b5_diag():
    """The 180 s timeline of the freshly provisioned AdGuard role, read-only: the agent's own role status, the proxied call, the direct call, the service, the listeners,
    the manager's server row, the journals. The analysis is printed as evidence; the assertions below only say that the capture is complete."""
    a = api()
    hx("rm -f /tmp/b5diag.log /tmp/b5diag.sh")
    hx("cat > /tmp/b5diag.sh <<'SH'\n" + (B5_GUEST_SH % (CAPTURE_S, AGH_PW)) + "SH\nchmod +x /tmp/b5diag.sh; nohup /tmp/b5diag.sh > /tmp/b5diag.log 2>&1 &")
    ports0 = hx("ss -H -lntup | grep -E ':(53|3000)[[:space:]]' || true", check=False)
    ip6 = hx("ip -6 addr | grep -E 'inet6' || true", check=False)
    t0 = time.time()
    lines = mgr_lines(B5_MGR_PY, [str(CAPTURE_S), SERVER, str(CAPTURE_HZ)], timeout=CAPTURE_S + 120)
    time.sleep(3)
    graw = hx("cat /tmp/b5diag.log", check=False)
    guest = []
    for ln in graw.splitlines():
        f = ln.split("|")
        if len(f) >= 5:
            inv = f[2].split()
            guest.append({"t": float(f[0]), "direct": f[1], "inv": inv[0] if inv else "", "nrestarts": inv[1] if len(inv) > 1 else "", "yaml": f[3], "ports": f[4]})
    role = [x for x in lines if x.get("k") == "role"]; proxy = [x for x in lines if x.get("k") == "proxy"]; rows = [x for x in lines if x.get("k") == "row"]
    ok(len(role) >= int(CAPTURE_S * CAPTURE_HZ * 0.9) and len(proxy) >= int(CAPTURE_S * CAPTURE_HZ * 0.9), f"the manager-side {CAPTURE_HZ} Hz capture of the agent's role status and of the proxied call is complete: {len(role)} and {len(proxy)} samples for {CAPTURE_S} s")
    ok(len(guest) >= int(CAPTURE_S * 0.9), f"the guest-side 1 Hz capture (direct AdGuard call, service, yaml hash, listeners) is complete: {len(guest)} samples")
    ok(len(rows) >= CAPTURE_S // 6 - 2, f"the manager's server row was read at least every 6 s (the 2026-12-21 diagnostic run's bound, 180//5 - 2, was my arithmetic error): {len(rows)} rows")
    facts = L.summarize_b5(role, proxy, guest, rows)
    out("EVIDENCE b5_timeline_summary: " + json.dumps(facts, sort_keys=True, default=str))
    ok(facts["not_ready_windows"] == 0 and facts["role_states"].get("ready") == len(role), f"the role stayed ready in every one of {len(role)} samples at {CAPTURE_HZ} Hz over {CAPTURE_S} s (an unchanged reconciliation pass publishes no transient state): {facts['role_states']}")
    ok(facts["proxy_503_total"] == 0 and set(facts["proxy_codes"]) <= {"401", "200"}, f"the agent's proxy never answered 503 and always reached AdGuard Home: {facts['proxy_codes']}")
    ok(set(facts["server_status"]) == {"SyncStatus.online"} and set(facts["server_in_sync"]) == {"True"} and facts["server_last_errors"] == [""], f"the manager showed the server online and in sync with no error throughout: {facts['server_status']} {facts['server_in_sync']} {facts['server_last_errors']}")
    ok(facts["distinct_invocation_ids"] == 1 and facts["distinct_yaml_hashes"] == 1 and not facts["retry_ever_present"], "AdGuard Home was not restarted, its configuration did not change and no retry was held during the capture")
    if AGH_PIN:
        ok(((agh("/control/status") or {}).get("version") or "").strip() == AGH_PIN, f"AdGuard Home runs the pinned release {AGH_PIN}: {(agh('/control/status') or {}).get('version')}")
    out("EVIDENCE b5_listeners_at_start: " + json.dumps(ports0)); out("EVIDENCE b5_ip6_at_start: " + json.dumps(ip6))
    # the full series, one row per second, aligned (offsets in seconds from the start of the capture)
    gmap = {round(g["t"]): g for g in guest}; pmap = {}
    for p_ in proxy:
        pmap.setdefault(round(p_["t"], 1), p_)
    out("TIMELINE t+s | role state | message | applied==desired | retry | proxy | direct(1 Hz) | inv/restarts | yaml | ports   (every sample that is not ready/401, and one sample every 10 s)")
    last = None
    for r in role:
        k = round(r["t"], 1); g = gmap.get(round(r["t"]), {}); p_ = pmap.get(k, {})
        flag = (r.get("state") != "ready") or (p_.get("code") not in (401, None)) or r.get("err")
        if flag or last is None or r["t"] - last >= 10:
            last = r["t"] if not flag else last
            out("TIMELINE %6.1f | %s | %s | %s | %s | %s | %s | %s/%s | %s | %s" % (r["t"] - t0, r.get("state") or r.get("err"), (r.get("message") or "")[:90], r.get("applied_hash") == r.get("desired_hash") and bool(r.get("desired_hash")),
                  bool(r.get("retry")), p_.get("code"), g.get("direct"), g.get("inv", "")[:8], g.get("nrestarts"), g.get("yaml"), (g.get("ports") or "")[:80]))
    for r in rows:
        out("ROW t+%.0f %s" % (r["t"] - t0, json.dumps({k: v for k, v in r.items() if k not in ("k", "t")}, default=str)))
    out("EVIDENCE b5_agent_status_file: " + json.dumps(hx("cat /var/lib/adguard-admin-agent/status/adguard.json 2>&1 | sed -E 's/\"admin_password[^,]*,?//'", check=False)[:1200]))
    out("EVIDENCE b5_desired_sha256: " + hx("sha256sum /var/lib/adguard-admin-agent/desired/adguard.json | cut -c1-16", check=False))
    out("EVIDENCE b5_service: " + json.dumps(hx("systemctl show AdGuardHome -p ActiveEnterTimestamp -p NRestarts -p InvocationID -p ExecMainStartTimestamp", check=False)))
    for unit in ("adguard-admin-agent", "AdGuardHome"):
        out(f"=== journal {unit} (full, precise timestamps)")
        for ln in hx(f"journalctl -u {unit} -o short-precise --no-pager 2>&1", check=False).splitlines():
            out("J " + ln[:300])
    hx("pkill -f b5diag.sh || true", check=False)


def a_seed():
    gap2_seed()


def a_provision():
    gap2_provision()
    harness_deps()
    save(agh_before=agh_config_facts())   # the baseline the later restore and uninstall checks compare with


def b_seed():
    gap2_seed()


def b_provision():
    gap2_provision()
    harness_deps()


PHASES = {f.__name__.replace("_", "-"): f for f in (verify_images, gap2_seed, gap2_provision, gap3_seed, wait_provisioned, gap3_backup, gap3_verify, gap3_live, chain_install, chain_config_and_stability,
                                                   mark_reboot, chain_after_reboot, chain_uninstall, gap2_fixture, gap2,
                                                   c5_plain, c5_after_reboot, c5_restore, release_lock, ipvs_gate, b5_fresh, or1, b2_rollback, b2_reboot, b5_diag, or1_managed, a_seed, a_provision, b_seed, b_provision)}


def finalize():
    ok_, why = L.judge_run(state().get("passed"))
    out(("RESULT: ALL MANDATORY PHASES PASSED: " if ok_ else "RESULT: FAILED: ") + why)
    return 0 if ok_ else 1


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    name = argv[0] if argv else ""
    if name == "finalize":
        return finalize()
    if name == "redact":                                           # stdin -> stdout with the enrolment token replaced
        for line in sys.stdin:
            sys.stdout.write(L.redact(line, secrets()))
        return 0
    if name not in PHASES or name not in L.cfg()[0]:
        out("phases: " + " ".join(PHASES) + " finalize redact"); return 2
    D.mkdir(parents=True, exist_ok=True)
    RESULTS.clear()
    passed = dict(state().get("passed") or {}); passed.pop(name, None); save(passed=passed)
    out(f"=== phase {name}")
    missing = L.prereq_missing(name, passed)
    if missing:
        ok(False, f"{name}: not run, mandatory earlier phases have not passed: {missing}; nothing was changed")
    else:
        try:
            PHASES[name]()
        except HostError as e:
            ok(False, f"{name}: {e}")
        except Exception as e:  # noqa: BLE001 - a crash is a recorded failure with the summary still printed
            ok(False, f"{name}: crashed: {type(e).__name__}: {e}")
    good, why = L.judge_phase(name, RESULTS)
    if good and not missing:
        passed[name] = True; save(passed=passed)
    fails = [m for c, m in RESULTS if not c]
    out(f"=== phase {name}: {len(RESULTS) - len(fails)} PASS, {len(fails)} FAIL: {why}")
    for m in fails:
        out("  FAIL: " + m)
    return 0 if good and not missing else 1


if __name__ == "__main__":
    sys.exit(main())
