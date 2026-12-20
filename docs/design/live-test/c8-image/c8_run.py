#!/usr/bin/env python3
"""R6.3 C8 combined acceptance run (GAP-3, then GAP-1, then GAP-2) against the PINNED manager images and ONE disposable Ubuntu 24.04 QEMU guest.
PREPARED, NOT RUN LIVE. One phase per invocation; state in $C8_DIR/state.json. Standard library only; run by c8-image.sh on the runner VM.

Environment: C8_DIR (work dir), C8_API (manager URL on the runner, default http://127.0.0.1:8000), C8_ADMIN_PW, C8_SSH (ssh command prefix to the guest, runs as the
unprivileged guest user), C8_DATA (host directory bound to the manager container's /data), C8_OLD_IMAGE and C8_NEW_IMAGE (recorded in the evidence).
Evidence rules: every PASS/FAIL line is a measured fact; a missing fact is a FAIL; a failed host command is a recorded FAIL of its check, never a crash without
a summary; nothing is retried silently. The phase exit code is 1 when anything failed."""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "c7-life"))
import c8_lib as L  # noqa: E402
import c8_seed as S  # noqa: E402
import c7_helpers as h7  # noqa: E402

D = Path(os.environ.get("C8_DIR", "/tmp/c8"))
API = os.environ.get("C8_API", "http://127.0.0.1:8000")
PW = os.environ.get("C8_ADMIN_PW", "")
SSH = os.environ.get("C8_SSH", "")
DATA = os.environ.get("C8_DATA", str(D / "data"))
AGH_PW = "C8-agh-Passw0rd-123"            # the throwaway login of the throwaway AdGuard Home on the disposable guest
SERVER = "c8-guest"
RESULTS: list[tuple[bool, str]] = []


class HostError(Exception):
    pass


def ok(cond, msg):
    cond = bool(cond)
    RESULTS.append((cond, msg))
    print(("PASS: " if cond else "FAIL: ") + msg, flush=True)
    return cond


def judged(res):
    return ok(res[0], res[1])


def ev(label, value):
    print(f"EVIDENCE {label}: " + json.dumps(value, default=str, sort_keys=True)[:1500], flush=True)


def hx(cmd, check=True, timeout=900):
    """A command as root on the guest. A failing command raises HostError (recorded by the phase wrapper as a FAIL of that step)."""
    r = subprocess.run(shlex.split(SSH) + ["sudo bash -c " + shlex.quote(cmd)], capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise HostError(f"guest command failed rc={r.returncode}: {cmd[:120]} :: {r.stderr.strip()[:200]}")
    return r.stdout.strip()


def state():
    p = D / "state.json"
    return json.loads(p.read_text()) if p.exists() else {}


def save(**kw):
    s = state(); s.update(kw); D.mkdir(parents=True, exist_ok=True); (D / "state.json").write_text(json.dumps(s, indent=1, sort_keys=True))


def api():
    a = L.Api(API, "admin", PW); a.login(); return a


def wait(pred, seconds, every=5, label=""):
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
def apt_history_sha():
    return hx("sha256sum /var/log/apt/history.log 2>/dev/null | cut -d' ' -f1 || true")


def unbound_pid():
    return hx("systemctl show unbound -p MainPID --value 2>/dev/null || echo 0")


def listeners(port):
    return hx(f"ss -H -lntup | grep -E '[:\\]]{port} ' || true").splitlines()


def family():
    out = hx("dpkg-query -W -f='${Package} ${Version} ${db:Status-Abbrev}\\n' unbound unbound-anchor dns-root-data libunbound8 libevent-2.1-7t64 libhiredis1.1.0 2>/dev/null || true")
    return {l.split()[0]: " ".join(l.split()[1:]) for l in out.splitlines() if l.strip()}


def agh(path):
    """AdGuard Home's own control API, from inside the guest (the throwaway login is local to this VM)."""
    return json.loads(hx(f"curl -fsS -u admin:{AGH_PW} http://127.0.0.1:3000{path}") or "null")


def agh_config_facts():
    dns = agh("/control/dns_info")
    rew = agh("/control/rewrite/list")
    return {"upstreams": sorted(dns.get("upstream_dns") or []), "rewrites": sorted(f"{r['domain']}={r['answer']}" for r in rew or []),
            "resolv": hx("sha256sum /etc/resolv.conf | cut -d' ' -f1")}


def dig(name, server="127.0.0.1", port=53, extra=""):
    return hx(f"dig +time=4 +tries=2 {extra} -p {port} @{server} {name} 2>&1 || true")


def dns_ok(port=53, name="example.com"):
    out = dig(name, port=port)
    return "status: NOERROR" in out and re.search(r"ANSWER: [1-9]", out) is not None


# ------------------------------------------------------------------------------------------------------------------------------ GAP-3 phases
def gap3_seed():
    """OLD manager image running with an empty database: create the synthetic records, then the guest is provisioned through the real token flow."""
    a = api()
    made = S.seed(a)
    code, tok = a.post("/api/provision/tokens", {"name": SERVER, "roles": ["adguard"], "method": "bare_metal", "connect_address": "127.0.0.1", "agent_port": 18443,
                                                 "admin_password": AGH_PW, "zone_id": made["zones"][0]})
    ok(code == 200 and tok.get("command"), f"provisioning token created by the earlier release ({code})")
    save(token=tok["token"], command=tok["command"], seeded=made)
    print("INSTALL_COMMAND " + tok["command"], flush=True)


def wait_provisioned():
    a = api()
    prereq(wait(lambda: any(x.get("name") == SERVER for x in (a.get("/api/agents")[1] or [])), 900, 10), "the guest agent enrolled with the earlier manager")
    srv = wait(lambda: next((s for s in (a.get("/api/servers")[1] or []) if s.get("name") == SERVER and s.get("status") in ("online", "in_sync")), None), 1500, 15)
    prereq(srv, "AdGuard Home was installed by the agent and the earlier manager sees the server online")
    sid = srv["id"]
    ag = next(x for x in a.get("/api/agents")[1] if x.get("name") == SERVER)
    save(server_id=sid, agent_id=ag["id"], agent_version_before=ag.get("version"))
    ok(dns_ok(), "the provisioned AdGuard Home answers real DNS on port 53")
    # a synthetic rewrite and upstream on the REAL AdGuard Home, written by the earlier manager's own reconcile
    code, _ = a.post("/api/records", {"domain": "c8-live.test", "answer": "192.0.2.77", "description": "C8 synthetic, reaches AdGuard Home"})
    ok(code in (200, 201), "a synthetic DNS record that reconciles to the guest was created")
    ok(wait(lambda: "c8-live.test=192.0.2.77" in agh_config_facts()["rewrites"], 300, 10), "the earlier manager reconciled the record into AdGuard Home")
    facts = agh_config_facts()
    save(agh_before=facts, unbound_absent_before=family() == {} or all(v.endswith(" un") or " rc" in v for v in family().values()))
    ev("agh_config_before_upgrade", facts)
    ok(not hx("dpkg -s unbound >/dev/null 2>&1 && echo yes || true"), "Unbound is not installed on the guest before the upgrade")
    save(apt_sha_before_upgrade=apt_history_sha())


def gap3_backup():
    """Run by c8-image.sh AFTER the earlier container was stopped (SQLite is in WAL mode: the backup uses SQLite's backup API, never a file copy)."""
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
    """After the CANDIDATE image has started on the same data directory and was stopped again (c8-image.sh), judge the file; then the live checks run in gap3_live."""
    st = state(); bk = st["backup"]
    ok(L.sha256_file(bk) == st["backup_sha"], "the preserved backup is byte-identical after the upgrade (sha256 unchanged)")
    after = str(D / "backup" / "post-upgrade.db"); L.snapshot(f"{DATA}/adguard_admin.db", after)
    judged(L.integrity(after))
    old_sch = json.loads((D / "backup" / "schema.json").read_text()); new_sch = L.schema_of(after)
    judged(L.judge_additive(old_sch, new_sch))
    judged(L.judge_rows_preserved(json.loads((D / "backup" / "fingerprints.json").read_text()), L.row_fingerprints(after, old_sch)))
    cols = {c for c in new_sch.get("unboundconfig", {})} - set(old_sch.get("unboundconfig", {}))
    ok({"upstream", "dot", "life"} <= cols, f"the migration added the C5, C6 and C7 columns to unboundconfig: {sorted(cols)}")


def gap3_live():
    """The candidate manager is running again with its normal background loop: the earlier agent, the earlier data and the host configuration."""
    a = api(); st = state(); sid, aid = st["server_id"], st["agent_id"]
    ok(a.get("/api/health", auth=False)[0] == 200, "the candidate manager is healthy on the upgraded database")
    code, zones = a.get("/api/zones"); ok(code == 200 and len(zones) >= 2, f"the earlier zones are served ({len(zones or [])})")
    code, recs = a.get("/api/records"); ok(code == 200 and {"c8-one.test", "c8-two.test", "c8-three.test", "c8-live.test"} <= {r["domain"] for r in recs}, "the earlier DNS records are served")
    ok(a.get("/api/users")[0] == 200 and any(u["username"] == "c8-editor" for u in a.get("/api/users")[1]), "the earlier users are served")
    login = L.Api(API, "c8-editor", S.SYNTH_PASSWORD)
    try:
        login.login(); ok(True, "an earlier synthetic user signs in with the earlier password hash")
    except RuntimeError as e:
        ok(False, f"an earlier synthetic user signs in: {e}")
    # the EARLIER agent (not yet updated) is reachable by the candidate manager and nothing Unbound-related is sent to it
    ag = wait(lambda: next((x for x in a.get("/api/agents")[1] if x["id"] == aid and x.get("status") in ("online", "ok", "in_sync")), None), 300, 10)
    ok(ag, "the candidate manager reaches the earlier agent over the existing mutual-TLS enrolment (no re-enrolment)")
    ev("agent_before_update", {"version": (ag or {}).get("version"), "status": (ag or {}).get("status")})
    code, v = a.get(f"/api/servers/{sid}/unbound")
    ok(code == 200, f"the Unbound view for an earlier agent answers without error ({code})")
    code, lf = a.get(f"/api/servers/{sid}/unbound/lifecycle")
    ok(code == 200 and lf.get("available") is False, f"lifecycle is unavailable for the earlier agent: {lf.get('refusal')}")
    ok(hx("dpkg -s unbound >/dev/null 2>&1 && echo yes || true") == "" and apt_history_sha() == st["apt_sha_before_upgrade"], "nothing Unbound-related reached the earlier agent: no package and no apt transaction")
    before = st["agh_before"]; after = agh_config_facts()
    ev("agh_config_after_upgrade", after)
    ok(after == before, "the existing AdGuard Home configuration is unchanged by the manager upgrade (upstreams, rewrites, resolv.conf)")
    # normal agent update path
    code, up = a.post(f"/api/agents/{aid}/update")
    ok(code == 200, f"the normal agent update path was used ({code} {str(up)[:100]})")
    new = wait(lambda: next((x for x in a.get("/api/agents")[1] if x["id"] == aid and x.get("version") != st["agent_version_before"] and x.get("status") in ("online", "ok", "in_sync")), None), 300, 10)
    ok(new, f"the agent runs the candidate's agent build: {(new or {}).get('version')} (was {st['agent_version_before']})")
    ok(wait(lambda: a.get(f"/api/servers/{sid}/unbound/lifecycle")[1].get("capability") and True, 60, 5), "the capability list now offers the Unbound features")
    ok(agh_config_facts() == before, "the AdGuard Home configuration is still unchanged after the agent update")
    ok(dns_ok(), "AdGuard Home still answers real DNS after both upgrades")
    save(apt_sha_after_agent_update=apt_history_sha())


# ------------------------------------------------------------------------------------------------------------------------------ GAP-1 phases
def chain_install():
    a = api(); sid = state()["server_id"]
    prereq(hx("dpkg -s unbound >/dev/null 2>&1 && echo yes || true") == "", "Unbound is not installed before anything is approved")
    code, _ = a.put(f"/api/servers/{sid}/unbound/install", {})
    ok(code == 200, f"the operator asks for an installation (intent only): {code}")
    v = wait(lambda: (lambda x: x if x.get("phase") == "awaiting_approval" and x.get("plan") else None)(a.get(f"/api/servers/{sid}/unbound/install")[1]), 300, 5)
    prereq(v, "the host's facts produce a plan (awaiting_approval)")
    ok(hx("dpkg -s unbound >/dev/null 2>&1 && echo yes || true") == "", "seeing the plan installed nothing")
    code, _ = a.post(f"/api/servers/{sid}/unbound/install/approve", {"plan_hash": v["plan"]["plan_hash"]})
    ok(code == 200, f"explicit approval bound to the plan hash: {code}")
    # NO manual drive: the manager's own background loop (SYNC_INTERVAL_SECONDS) must carry it to Ready
    seen, active = [], False
    end = time.time() + 1500
    while time.time() < end:
        x = a.get(f"/api/servers/{sid}/unbound/install")[1]; p = x.get("phase")
        if not seen or seen[-1] != p:
            seen.append(p); print(f"   manager phase: {p}", flush=True)
        if p != "ready" and any(o.get("type") == "unbound_install" for o in (a.get("/api/encrypted-dns/operations")[1] or {}).get("operations", [])):
            active = True
        if p in ("ready", "failed", "blocked", "refused"):
            break
        time.sleep(5)
    ok(seen and seen[-1] == "ready", f"the background reconciliation reached Ready by itself; phases {seen}")
    ok(active, "Active operations showed the installation while it ran")
    ok(not [o for o in (a.get("/api/encrypted-dns/operations")[1] or {}).get("operations", []) if o.get("type") == "unbound_install"], "Active operations cleared after verified completion")
    x = a.get(f"/api/servers/{sid}/unbound/install")[1]
    ok(x.get("managed") is True and (x.get("verification") or {}).get("ready") is True, "ownership established from verified evidence")
    ok(hx("systemctl is-active unbound") == "active" and hx("systemctl is-enabled unbound") == "enabled", "Unbound is active and enabled")
    judged(L.judge_loopback_only(listeners(5335), 5335))
    ok(not [l for l in listeners(53) if "unbound" in l], "Unbound has no listener on port 53")
    ok(dns_ok(5335), "Unbound answers a real query on 127.0.0.1:5335")
    ok(re.search(r"flags:[^;]*\bad\b", dig("cloudflare.com", port=5335, extra="+dnssec")) is not None, "DNSSEC validation: the answer carries the AD flag")
    ok("SERVFAIL" in dig("dnssec-failed.org", port=5335), "DNSSEC validation: a bogus zone is SERVFAIL")
    ok(dns_ok(), "AdGuard Home on port 53 still answers")
    save(chain_pid=unbound_pid(), chain_apt_sha=apt_history_sha(), chain_family=family())


def chain_config_and_stability():
    a = api(); sid = state()["server_id"]
    code, j = a.post(f"/api/servers/{sid}/unbound/config/preview", {"kind": "apply", "set": {"msg-cache-size": "48m"}, "unset": [], "override": {}, "expand": []})
    pv = ((j or {}).get("preview") or {}).get("response") or {}
    ok(code == 200 and pv.get("refusals") == [], f"configuration preview accepted, no refusals: {code} {pv.get('refusals')}")
    code, j = a.post(f"/api/servers/{sid}/unbound/config/apply", {"preview_hash": pv.get("preview_hash", "")})
    ok(code == 202, f"the apply is accepted as a start (202): {code}")
    op = ((j or {}).get("operations") or [{}])[0].get("id")
    done = wait(lambda: (lambda r: r if r.get("outcome") else None)(a.get(f"/api/servers/{sid}/unbound/config/operations/{op}")[1] or {}), 600, 3)
    ok(done and done.get("outcome") == "committed" and done.get("verification") == "passed", f"outcome {done and done.get('outcome')}, verification {done and done.get('verification')}")
    ok(hx("unbound-checkconf -o msg-cache-size /etc/unbound/unbound.conf") .strip() in ("50331648", "48m", "48M") or "48" in hx("unbound-checkconf -o msg-cache-size"), "the effective msg-cache-size on the host is the approved value")
    ok(unbound_pid() == state()["chain_pid"], "a reload-class change did not restart Unbound (same MainPID)")
    # read-only check for updates: no package change
    before = apt_history_sha()
    code, j = a.post(f"/api/servers/{sid}/unbound/lifecycle/check-updates", {"refresh_index": False})
    ok(code == 200, f"check for updates (no index refresh): {code}")
    judged(L.judge_no_new_apt_transaction(before, apt_history_sha()))
    # three background reconcile intervals with nothing to do
    pid, fam, sha = unbound_pid(), family(), apt_history_sha()
    time.sleep(100)
    ok(unbound_pid() == pid and family() == fam, "repeated background reconciliation changed nothing (same MainPID, same packages)")
    judged(L.judge_no_new_apt_transaction(sha, apt_history_sha()))
    save(pre_reboot_pid=unbound_pid(), pre_reboot_family=family(), pre_reboot_apt=apt_history_sha(), boot_id=hx("cat /proc/sys/kernel/random/boot_id"))


def chain_after_reboot():
    a = api(); st = state(); sid = st["server_id"]
    ok(hx("cat /proc/sys/kernel/random/boot_id") != st["boot_id"], "the guest really rebooted (new boot id)")
    ok(wait(lambda: hx("systemctl is-active unbound", check=False) == "active", 300, 5), "Unbound is active again by itself")
    ok(unbound_pid() != st["pre_reboot_pid"], "Unbound is a new process (it was restarted by the reboot, not kept)")
    judged(L.judge_loopback_only(listeners(5335), 5335))
    ok(dns_ok(5335) and dns_ok(), "both Unbound (5335) and AdGuard Home (53) answer after the reboot")
    x = wait(lambda: (lambda y: y if y.get("phase") == "ready" and y.get("managed") else None)(a.get(f"/api/servers/{sid}/unbound/install")[1]), 600, 10)
    ok(x, "the manager's background loop shows the installation Ready and managed after the reconnect")
    ok(family() == st["pre_reboot_family"], "the packages are unchanged")
    judged(L.judge_no_new_apt_transaction(st["pre_reboot_apt"], apt_history_sha()))
    ok(not [o for o in (a.get("/api/encrypted-dns/operations")[1] or {}).get("operations", []) if o.get("type") == "unbound_install"], "no new installation operation was started by the reboot")
    save(pid_after_reboot=unbound_pid())


def chain_uninstall():
    a = api(); sid = state()["server_id"]; base = f"/api/servers/{sid}/unbound/lifecycle"
    rec_path = h7.install_record_path()
    try:
        rec = h7.parse_install_record(hx(f"cat {rec_path} 2>/dev/null || true"), rec_path)
    except h7.RecordError as e:
        raise HostError(f"prerequisite failed: {e}")
    recorded = list(rec["installed"]); pre = list(rec.get("preexisting") or [])
    deps = [n for n in recorded if not h7.is_family(n)]
    expected_remove = sorted(n for n in recorded if h7.is_family(n) and n not in pre)
    prereq(bool(deps) and all(family().get(n, "").endswith("ii") or " ii" in family().get(n, "") or "ii" in family().get(n, "") for n in deps), f"the record names real non-family dependencies that are installed now: {deps}")
    ev("installation_record", {"installed": recorded, "preexisting": pre})
    code, _ = a.post(f"{base}/withdraw")
    ok(code == 200 and wait(lambda: a.get(base)[1].get("withdrawn"), 120, 3), f"withdraw requested and confirmed by the agent ({code})")
    conf_files = hx("ls /etc/unbound/unbound.conf /etc/unbound/unbound.conf.d/*.conf 2>/dev/null").split()
    before_sum = h7.parse_sha256sum(hx("sha256sum " + " ".join(conf_files)))
    inv_before = family()
    code, j = a.post(f"{base}/preview", {"kind": "uninstall"})
    pv = ((j or {}).get("preview") or {}).get("response") or {}
    prereq(code == 200 and pv.get("allowed"), f"the uninstall preview is allowed: {code} {pv.get('refusals')}")
    retained = [r["name"] for r in pv.get("retained_packages") or []]
    prereq(sorted(pv.get("remove") or []) == expected_remove, f"the removal list is exactly the recorded, installed Unbound packages {expected_remove}; plan {pv.get('remove')}")
    prereq(set(deps) <= set(retained) and not (set(retained) & set(pv.get("remove") or [])), f"every recorded dependency is listed as retained and none is removed: {retained}")
    prereq(all(n in inv_before for n in deps), "the retained dependencies are installed now (an absent dependency is not evidence of retention)")
    ok(True, f"the plan is exactly the expected one: remove {expected_remove}; retained {sorted(retained)}")
    hist_n = int(hx("wc -l < /var/log/apt/history.log 2>/dev/null || echo 0") or 0)
    code, j = a.post(f"{base}/apply", {"preview_hash": pv["hash"], "confirm": "uninstall unbound"})
    ok(code == 202, f"the uninstall is accepted as a start: {code}")
    op = ((j or {}).get("open_operation") or ((j or {}).get("operations") or [{}])[0]).get("id")
    done = wait(lambda: (lambda r: r if r.get("outcome") else None)(a.get(f"{base}/operations/{op}")[1] or {}), 900, 5) or {}
    ok(done.get("outcome") == "done", f"the agent's outcome is done: {done.get('outcome')!r} {str(done.get('detail'))[:140]}")
    inv_after = family()
    ok(all(inv_after.get(n) == inv_before.get(n) for n in deps), f"the retained dependencies are still installed at the same versions: {[(n, inv_after.get(n)) for n in deps]}")
    ok(all(" rc" in inv_after.get(n, "") or inv_after.get(n, "").endswith("rc") for n in expected_remove if n in inv_after) and all(n in inv_after for n in expected_remove), "the removed packages are removed, not purged (rc)")
    ok(all(h7.parse_sha256sum(hx("sha256sum " + " ".join(conf_files))).get(f) == s for f, s in before_sum.items()), "the configuration files are still there and unchanged")
    judged(h7.judge_backup(done.get("backup_dir", ""), op, before_sum, lambda p: hx(f"sha256sum {shlex.quote(p)} 2>/dev/null | cut -d' ' -f1", check=False)))
    ok(hx("systemctl is-active unbound", check=False) != "active", "the Unbound service is not active")
    ok(not listeners(5335), "nothing listens on 5335")
    ok(wait(lambda: a.get(base)[1].get("ended") or not (a.get(f"/api/servers/{sid}/unbound/install")[1] or {}).get("managed"), 120, 3), "the manager's ownership ended after the agent said done")
    ok(dns_ok(), "AdGuard Home still answers real DNS")
    ok(agh_config_facts()["upstreams"] == state()["agh_before"]["upstreams"], "AdGuard Home's upstream list is the original one")
    removes = int(hx(f"tail -n +{hist_n + 1} /var/log/apt/history.log | grep '^Commandline:' | grep -c ' remove ' || true") or 0)
    purges = int(hx(f"tail -n +{hist_n + 1} /var/log/apt/history.log | grep '^Commandline:' | grep -ciE ' (purge|autoremove)' || true") or 0)
    ok(removes >= 1 and purges == 0, f"since the uninstall started apt ran a remove ({removes}) and never a purge or autoremove ({purges})")
    save(uninstalled=True)


# ------------------------------------------------------------------------------------------------------------------------------ GAP-2 phases
OPCONF = """# The operator's own configuration (GAP-2 fixture). AdGuard Admin never edits this file.
server:
    interface: 127.0.0.1
    interface: ::1
    port: 5336
    do-ip6: yes
    prefer-ip4: yes
    num-threads: 1
    cache-min-ttl: 60
"""


def tree_snapshot():
    return {"tree": hx("cd /etc/unbound && find . -type f ! -name 'zz-adguard-admin-*' | sort | xargs sha256sum | sha256sum | cut -d' ' -f1"),
            "service": hx("systemctl show unbound -p MainPID -p ActiveEnterTimestamp | tr '\\n' ' '"),
            "listeners": " ".join(sorted(l.split()[4] for l in listeners(5336) if len(l.split()) > 4)),
            "family": family(), "apt": apt_history_sha(), "resolv": hx("sha256sum /etc/resolv.conf | cut -d' ' -f1")}


def gap2_fixture():
    """SEPARATELY PREPARED by the operator's own commands, never by the product: Unbound installed with apt and configured by hand on port 5336."""
    prereq(state().get("uninstalled"), "the GAP-1 uninstall finished first (the guest has no managed Unbound)")
    hx("export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a; apt-get install -y -q -o DPkg::Lock::Timeout=300 --no-install-recommends unbound unbound-anchor dns-root-data >/dev/null; systemctl stop unbound || true", timeout=900)
    hx("rm -f /etc/unbound/unbound.conf.d/90-adguard-admin.conf; cat > /etc/unbound/unbound.conf.d/10-operator.conf <<'U'\n" + OPCONF + "U")
    hx("unbound-checkconf >/dev/null && systemctl enable unbound >/dev/null 2>&1; systemctl restart unbound; sleep 3")
    prereq(hx("systemctl is-active unbound") == "active" and dns_ok(5336), "the operator's own Unbound is running and answering on 5336")
    snap = tree_snapshot(); save(gap2_before=snap); ev("operator_fixture", snap)


def gap2():
    a = api(); st = state(); sid = st["server_id"]; base = f"/api/servers/{sid}/unbound"; before = st["gap2_before"]
    code, _ = a.post(f"{base}/discover"); time.sleep(4)
    v = a.get(f"{base}/adopt")[1]
    ok(code == 200 and v.get("state") == "discovered_unmanaged", f"discovery: Discovered, unmanaged: {v.get('state')}")
    ok(tree_snapshot() == before, "discovery changed nothing on the host")
    # the legitimate C3 workflow: observe, then one managed fragment, both still available
    time.sleep(3.2); code, j = a.post(f"{base}/adopt/preview", {"level": "fragment", "options": {"msg-cache-size": "32m"}, "override": {}})
    pv = ((j or {}).get("preview") or {}).get("response") or {}
    ok(code == 200 and pv.get("refusals") == [], f"the C3 fragment preview is accepted: {code} {pv.get('refusals')}")
    time.sleep(3.2); code, j = a.post(f"{base}/adopt/apply", {"preview_hash": pv.get("preview_hash", "")})
    ok(code == 200 and (j or {}).get("state") in ("adopted_fragment", "adopted"), f"the C3 fragment adoption works: {code} {(j or {}).get('state')}")
    after_adopt = tree_snapshot()
    ok(after_adopt["tree"] == before["tree"], "the operator's files are byte-identical after the adoption")
    # C7: every lifecycle request is REFUSED and the host is unchanged
    life = a.get(f"{base}/lifecycle")[1]
    ok(life.get("available") is False and life.get("refusal") == "not_managed", f"lifecycle view: unavailable, refusal {life.get('refusal')!r}")
    for kind in ("update", "uninstall", "release", "remove_config"):
        b = tree_snapshot(); code, j = a.post(f"{base}/lifecycle/preview", {"kind": kind}); judged(L.judge_refused(code, j, host_before=b, host_after=tree_snapshot()))
    b = tree_snapshot(); code, j = a.post(f"{base}/lifecycle/apply", {"preview_hash": "0" * 64, "confirm": "uninstall unbound"}); judged(L.judge_refused(code, j, host_before=b, host_after=tree_snapshot()))
    b = tree_snapshot(); code, j = a.post(f"{base}/lifecycle/check-updates", {"refresh_index": False}); judged(L.judge_refused(code, j, host_before=b, host_after=tree_snapshot()))
    b = tree_snapshot(); code, j = a.post(f"{base}/lifecycle/withdraw"); judged(L.judge_refused(code, j, host_before=b, host_after=tree_snapshot()))
    ok(after_adopt == tree_snapshot(), "after all the refused C7 requests the host is exactly as after the adoption")
    # the legitimate C3 release still works
    time.sleep(3.2); code, j = a.post(f"{base}/adopt/release", {"remove_fragment": True})
    ok(code == 200 and (j or {}).get("state") == "discovered_unmanaged", f"the C3 adoption release works: {code} {(j or {}).get('state')}")
    end = tree_snapshot()
    ok(end["tree"] == before["tree"] and not hx("ls /etc/unbound/unbound.conf.d/zz-adguard-admin-* 2>/dev/null || true"), "the operator's files are byte-identical and the managed fragment is gone")
    ok(end["family"] == before["family"] and end["apt"] == before["apt"] and end["resolv"] == before["resolv"], "no package, apt transaction or resolv.conf change at any point")
    ok(hx("systemctl is-active unbound") == "active" and dns_ok(5336), "the operator's Unbound is still running and answering")


PHASES = {f.__name__.replace("_", "-"): f for f in (gap3_seed, wait_provisioned, gap3_backup, gap3_verify, gap3_live, chain_install, chain_config_and_stability,
                                                   chain_after_reboot, chain_uninstall, gap2_fixture, gap2)}


def main():
    name = sys.argv[1] if len(sys.argv) > 1 else ""
    if name not in PHASES:
        print("phases: " + " ".join(PHASES)); return 2
    D.mkdir(parents=True, exist_ok=True)
    print(f"=== phase {name}  old={os.environ.get('C8_OLD_IMAGE', '?')}  new={os.environ.get('C8_NEW_IMAGE', '?')}", flush=True)
    try:
        PHASES[name]()
    except HostError as e:
        ok(False, f"{name}: {e}")
    except Exception as e:  # noqa: BLE001 - a crash is a recorded failure with the summary still printed
        ok(False, f"{name}: crashed: {type(e).__name__}: {e}")
    fails = [m for c, m in RESULTS if not c]
    print(f"=== phase {name}: {len(RESULTS) - len(fails)} PASS, {len(fails)} FAIL", flush=True)
    for m in fails:
        print("  FAIL: " + m)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
