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
    for key in (("new",) if os.environ.get("C8_MODE") == "gap2-clean" else ("old", "new")):
        exp = L.candidate() if (key == "new" and os.environ.get("C8_MODE") == "gap2-clean") else L.EXPECTED[key]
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
    new = wait(lambda: (lambda x: x if x and x.get("version") == L.EXPECTED["new"]["agent_version"] and x.get("status") in ("online", "ok", "in_sync") else None)(mgr_agent(a, aid)), 400, 10)
    ok(new, f"the agent runs the candidate image's exact agent build {L.EXPECTED['new']['agent_version']}: {(mgr_agent(a, aid) or {}).get('version')}")
    ok(wait(lambda: L.EXPECTED["new"]["agent_version"] in hx("/usr/local/bin/adguard-admin-agent version 2>&1 || true"), 60, 5), "the agent binary on the guest reports the same build")
    log = manager_log()
    ok(len(re.findall(r"is updating to " + re.escape(L.EXPECTED["new"]["agent_version"]), log)) == 1, "exactly one agent update ran: the manual one (automatic agent updates are disabled)")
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


PHASES = {f.__name__.replace("_", "-"): f for f in (verify_images, gap2_seed, gap2_provision, gap3_seed, wait_provisioned, gap3_backup, gap3_verify, gap3_live, chain_install, chain_config_and_stability,
                                                   mark_reboot, chain_after_reboot, chain_uninstall, gap2_fixture, gap2)}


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
