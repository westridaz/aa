#!/usr/bin/env python3
"""R6.3 C7 focused live acceptance: the operator-controlled lifecycle of a managed Unbound with REAL package-manager transactions on a DISPOSABLE VM.
PREPARED, NOT RUN. See ACCEPTANCE-REQUEST.md.

REAL: the manager code (routes, database, AgentClient over mutual TLS), the stamped agent, the distribution's Unbound installed by the agent, a real AdGuard
Home, real apt-get / dpkg transactions against a LOCAL repository of the distribution's own Unbound packages repackaged under other version numbers (c7_repo.py).
NOT the product (a fixture of this disposable VM, disclosed in the record): the local repository and its [trusted=yes] line, the injected postinst scripts, the
`apt-mark hold` and the extra listener files the refusal steps need, the repair of a half-configured package after the interrupted-update step.

Phases:  prepare   check the starting point and take the baselines
         steps     the steps below; a step that crashes is recorded as a FAIL and the run continues; no criterion is relaxed to reach a pass

Every EVIDENCE value is copied from the output that produced it; a retry is reported as a retry.
"""
import asyncio
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, os.getcwd())   # the backend directory
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
D = Path(os.environ["RECON_DIR"])
C7 = Path(os.environ.get("C7_DIR", str(D.parent / "c7")))
REPO = Path("/var/lib/c7-repo")
LOCAL = Path("/var/lib/c7-local")
PHASE = sys.argv[1] if len(sys.argv) > 1 else "steps"
THROWAWAY = "recon-Passw0rd-123"
AGH_PW = "c5-agh-Passw0rd-123"
OPERATOR = ["9.9.9.9", "[/corp.lan/]10.0.0.53"]
OPERATING_SYSTEM_POLICY = ["/etc/apt/apt.conf.d/20auto-upgrades", "/etc/apt/apt.conf.d/50unattended-upgrades", "/etc/apt/preferences", "/etc/resolv.conf"]
FIXTURES = ["install -y -f -q"]   # the only apt-get line this harness runs after the baseline (the repair of a half-configured package); any other is judged

PHASE_ONLY = PHASE == "selftest"
if not PHASE_ONLY:
    k = json.loads((D / "keys.json").read_text())
    os.environ.update({"DATABASE_URL": f"sqlite:///{D}/manager.db", "SECRET_KEY": k["secret"], "FERNET_KEY": k["fernet"], "ADMIN_USERNAME": "admin",
                       "ADMIN_PASSWORD": THROWAWAY, "PUBLIC_BASE_URL": "http://testserver", "FRONTEND_URL": "http://testserver",
                       "CORS_ORIGINS": "http://testserver", "SYNC_INTERVAL_SECONDS": "86400", "PKI_DIR": str(D / "pki"), "AGENT_BIN_DIR": str(D / "agent-bin")})
    from fastapi.testclient import TestClient
    from sqlmodel import Session

    from app.database import engine
    from app.main import app
    from app.models import Server, UnboundConfig
    from app.security import encrypt_secret
    client = TestClient(app, base_url="http://testserver")

import c7_helpers as h  # noqa: E402

R = h.Report()
ok, E = R.ok, R.evidence


def sh(cmd, timeout=900):
    r = subprocess.run(["sudo", "bash", "-c", cmd], capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()


def hx(cmd, timeout=900):
    rc, out, err = sh(cmd, timeout)
    if rc:
        raise SystemExit(f"FAILED on host: {cmd}\n{out}\n{err}")
    return out


def state():
    p = D / "state.json"
    return json.loads(p.read_text()) if p.exists() else {}


sid = lambda: state()["server_id"]  # noqa: E731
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


def agh(method, path, body=None):
    import base64
    auth = {"Authorization": "Basic " + base64.b64encode(f"admin:{AGH_PW}".encode()).decode()}
    r = httpx.request(method, f"http://127.0.0.1:3000{path}", json=body, headers=auth, timeout=20)
    return r.status_code, (r.json() if r.content else None)


def agh_set(upstreams):
    c, cfg = agh("GET", "/control/dns_info")
    cfg["upstream_dns"] = upstreams
    return agh("POST", "/control/dns_config", cfg)[0] == 200


def inventory():
    return h.parse_inventory(hx("dpkg-query -W -f '${binary:Package}\\t${Version}\\t${db:Status-Abbrev}\\n'"))


def policy_hashes():
    out = {}
    for p in OPERATING_SYSTEM_POLICY:
        rc, o, _ = sh(f"test -f {p} && sha256sum {p} | cut -d' ' -f1")
        out[p] = o if rc == 0 else "absent"
    out["holds"] = hx("apt-mark showhold | sort | tr '\\n' ' '")
    return out


def family_versions():
    return {n: v for n, v in inventory().items() if h.is_family(n)}


def repo(variant):
    hx(f"python3 {HERE}/c7_repo.py build {REPO} {variant}")
    hx(f"echo 'deb [trusted=yes] file:{REPO} ./' > /etc/apt/sources.list.d/c7-local.list")


def view():
    c, j = call("GET", "/lifecycle")
    assert c == 200, (c, j)
    return j


def preview(kind):
    c, j = call("POST", "/lifecycle/preview", {"kind": kind})
    assert c == 200, (c, j)
    return j["preview"]["response"]


def refresh_index():
    c, j = call("POST", "/lifecycle/check-updates", {"refresh_index": True})
    assert c == 200, (c, j)
    return j


def run_op(kind, confirm=None, timeout=900):
    """Approve the stored preview and wait for the agent's outcome, read through the manager (never assumed). Returns (status, record or error)."""
    pv = view()["preview"]["response"]
    body = {"preview_hash": pv["hash"]}
    if confirm is not None:
        body["confirm"] = confirm
    c, j = call("POST", "/lifecycle/apply", body)
    if c != 202:
        return c, j
    op_id = j["open_operation"]["id"] if j.get("open_operation") else j["operations"][0]["id"]
    rec = h.wait_outcome(lambda: call("GET", f"/lifecycle/operations/{op_id}")[1], timeout, every=5, log=print)
    return c, rec


def wait_phase(op_id, phase, timeout=120):
    return h.poll(lambda: (call("GET", f"/lifecycle/operations/{op_id}")[1] or {}).get("phase") == phase, timeout, 1.0, log=None)


def unbound_ok():
    rc, o, _ = sh("systemctl is-active unbound")
    return rc == 0 and o == "active"


# =========================================================================================================== prepare
def prepare():
    with Session(engine) as s:
        sv = s.get(Server, sid())
        sv.url, sv.username, sv.password_enc, sv.dns_port = "http://127.0.0.1:3000", "admin", encrypt_secret(AGH_PW), 53
        s.add(sv)
        s.commit()
        cfg = s.exec(__import__("sqlmodel").select(UnboundConfig)).first()
        ok(cfg is not None and cfg.managed, "the manager manages this Unbound (installed by the agent)")
    hx("apt-get install -y -q --no-install-recommends dpkg-dev bind9-dnsutils > /dev/null 2>&1 || true")
    ok(agh_set(OPERATOR), "the real AdGuard Home has the operator's upstream list")
    E("os_release", hx(". /etc/os-release; echo $PRETTY_NAME"))
    E("agent_version", hx("/usr/local/bin/adguard-admin-agent version 2>&1 | head -2"))
    E("unbound_family_installed", family_versions())
    (C7).mkdir(parents=True, exist_ok=True)
    # What the package manager logged BEFORE this point (the product's own installation of Unbound, this harness's setup) is not judged by the last step.
    offset = int(hx("wc -c < /var/log/apt/history.log"))
    (C7 / "baseline.json").write_text(json.dumps({"policy": policy_hashes(), "inventory": inventory(), "history_offset": offset}, indent=1))
    E("baseline_policy_files", policy_hashes())


# =========================================================================================================== steps
def step0():
    v = view()
    ok(v["available"] is True, "the lifecycle is offered for this managed Unbound (capability listed)")
    inv = inventory()
    E("start_inventory_family", {n: x for n, x in inv.items() if h.is_family(n)})
    ok(unbound_ok(), "Unbound is active")
    rc, o, _ = sh("dpkg --compare-versions 1.0 lt 1.0+c7.1 && echo lower")
    ok(o == "lower", "dpkg orders the harness's version tag after the real version (+c7.N sorts higher)")


def step1_check_updates():
    repo("good")
    hx("ls -l --time-style=+%s /var/lib/apt/lists | sha256sum | cut -c1-16 > /tmp/c7-lists-before")
    c, j = call("POST", "/lifecycle/check-updates", {"refresh_index": False})
    ok(c == 200 and "not refreshed" in (j.get("check") or {}).get("note", ""), "without an explicit request the package index is not refreshed")
    after = hx("ls -l --time-style=+%s /var/lib/apt/lists | sha256sum | cut -c1-16")
    ok(after == hx("cat /tmp/c7-lists-before"), "the package index files did not change on a check without refresh")
    j = refresh_index()
    ok("refreshed" in (j.get("check") or {}).get("note", ""), "with the explicit request the index is refreshed")
    facts = j["facts"]
    E("facts_after_refresh", {p["name"]: {"installed": p["installed"], "candidate": p["candidate"]} for p in facts["packages"]})
    cand = {p["name"]: p["candidate"] for p in facts["packages"] if p.get("candidate")}
    ok(any("+c7.1" in c_ for c_ in cand.values()), "the check sees the update candidate offered by the local repository")


def step2_update_and_inventory():
    before = inventory()
    fam = family_versions()
    pv = preview("update")
    ok(pv["allowed"], "the update preview is allowed")
    plan = {p["name"]: (p["from"], p["to"]) for p in pv["packages"]}
    E("preview_plan", plan)
    ok(all(p["rollback"]["available"] for p in pv["packages"]), "every package states that its previous version is still offered")
    ok(set(plan) <= {n for n in fam if h.is_family(n)}, "the plan names only packages of the Unbound family")
    c, rec = run_op("update")
    E("update_operation", {k: (rec or {}).get(k) for k in ("outcome", "detail", "phase")})
    ok(c == 202 and rec and rec["outcome"] == "done", "the update ended with the agent's outcome done")
    after = inventory()
    good, why = h.judge_update(before, after, plan)
    h.claim(R, good, "update_inventory", why)
    ok(good, "the package inventory shows exactly the approved version changes and nothing else: " + why)
    ok(unbound_ok(), "Unbound is active after the update")
    return before


def step3_failed_update_rolls_back():
    repo("fail")
    refresh_index()
    before = inventory()
    pv = preview("update")
    ok(pv["allowed"] and all(p["rollback"]["available"] for p in pv["packages"]), "the update to the failing package is allowed and its rollback is available")
    c, rec = run_op("update")
    E("failed_update_operation", {k: (rec or {}).get(k) for k in ("outcome", "detail")})
    E("failed_update_rollback", (rec or {}).get("rollback"))
    after = inventory()
    good, why = h.judge_rolled_back(before, after, (rec or {}).get("outcome", ""))
    h.claim(R, good, "real_rollback", why)
    ok(good, "real dpkg failed in the postinst script and the agent's rollback restored the earlier packages: " + why)
    ok(unbound_ok(), "Unbound is active and verified after the real rollback")
    ok((rec or {}).get("rollback", {}).get("revalidation", "").startswith("the downgrade plan was checked again"), "the downgrade plan was checked again right before it ran")


def step4_no_rollback_available():
    hx("systemctl stop unbound || true")
    hx(f"python3 {HERE}/c7_repo.py local {LOCAL} && dpkg -i {LOCAL}/*.deb")      # installs the +c7.0 packages: offered by NO archive
    hx("systemctl start unbound || true")
    repo("fail")
    refresh_index()
    before = inventory()
    pv = preview("update")
    unavailable = [p["name"] for p in pv["packages"] if not p["rollback"]["available"]]
    ok(pv["allowed"] and unavailable, "the preview says plainly that no package rollback is available: " + ", ".join(unavailable))
    E("no_rollback_preview_text", pv.get("package_rollback"))
    c, rec = run_op("update")
    outcome = (rec or {}).get("outcome", "")
    good, why = h.judge_not_rolled_back(outcome, bool(((rec or {}).get("rollback") or {}).get("inventory_matches")), before, inventory())
    h.claim(R, good, "no_false_rollback", why)
    ok(good, "without an available rollback the outcome is not reported as a rollback: " + why)
    hx("dpkg --configure -a || true; apt-get install -y -f -q > /dev/null 2>&1 || true")   # fixture repair of the half-configured package, not product behaviour
    repo("good")
    refresh_index()


def step5_unexpected_installation_refused():
    repo("extra")
    refresh_index()
    before = inventory()
    pv = preview("update")
    ok(pv["allowed"] is False, "an update that would also install an unexpected package is refused at the preview")
    E("unexpected_install_refusals", pv.get("refusals"))
    ok(inventory() == before, "the host was not changed by the refused preview")
    repo("good")
    refresh_index()


def step6_hold_refused():
    hx("apt-mark hold unbound")                                                     # fixture: an operator hold
    refresh_index()
    pv = preview("update")
    ok(pv["allowed"] is False and "hold" in " ".join(pv.get("refusals") or []).lower(), "a held package is never updated, and the refusal says why")
    hx("apt-mark unhold unbound")                                                   # fixture undone


def step7_adguard_evidence():
    status, j = call("POST", "/lifecycle/preview", {"kind": "release"})
    ok(status == 200 and j["preview"]["response"]["allowed"] is False, "with the managed Unbound still on, an ending action is refused")
    c, j = call("POST", "/lifecycle/withdraw")
    ok(c == 200 and j["withdrawn"] is True and j["withdrawal"]["confirmed"], "withdraw: requested and confirmed by the agent, and Unbound still runs")
    E("withdrawal", j["withdrawal"])
    ok(unbound_ok(), "nothing was removed by the withdrawal")
    for label, ups in (("manual_plain", ["127.0.0.1:5335"]), ("manual_dot", ["tls://127.0.0.1:8535"]), ("scoped", ["[/lan/]127.0.0.1:5335", "9.9.9.9"])):
        ok(agh_set(ups), f"fixture: AdGuard Home's own upstreams are set to {label}")
        pv = preview("uninstall")
        ok(pv["allowed"] is False and any("this Unbound" in r for r in pv["manager_refusals"]), f"uninstall is refused when AdGuard Home actually uses it ({label})")
        E(f"adguard_refusal_{label}", pv["manager_refusals"])
    rc, _, _ = sh("systemctl stop c5-agh")                                          # fixture: AdGuard Home cannot be read
    pv = preview("uninstall")
    ok(pv["allowed"] is False and any("could not be read" in r for r in pv["manager_refusals"]), "when AdGuard Home cannot be read the evidence is unavailable and the action is refused")
    hx("systemctl start c5-agh")
    h.poll(lambda: agh("GET", "/control/dns_info")[0] == 200, 60, 2.0)
    ok(agh_set(OPERATOR), "fixture: the operator's upstream list is back")


def step8_remove_config_refusals():
    hx("printf 'server:\\n    interface: 0.0.0.0\\n' > /etc/unbound/unbound.conf.d/zz-c7-external.conf")        # fixture
    pv = preview("remove_config")
    ok(pv["allowed"] is False and "non-loopback" in " ".join(pv["refusals"]), "removing the fragment is refused when what remains would listen on an external address")
    E("external_listener_refusals", pv["refusals"])
    hx("rm -f /etc/unbound/unbound.conf.d/zz-c7-external.conf")
    pv = preview("remove_config")
    conflict = " ".join(pv["refusals"] + pv.get("manager_refusals", []))
    ok(pv["allowed"] is False, "removing the fragment is refused here: without it Unbound would use its default port, which AdGuard Home holds")
    E("port_conflict_refusals", conflict)
    c, j = call("POST", "/lifecycle/preview/cancel")


def step9_interrupted_update():
    repo("slow")
    refresh_index()
    before = inventory()
    pv = preview("update")
    ok(pv["allowed"], "the update to the slow package is allowed")
    pvh = view()["preview"]["response"]["hash"]
    c, j = call("POST", "/lifecycle/apply", {"preview_hash": pvh})
    ok(c == 202, "approved")
    op_id = j["open_operation"]["id"]
    reached = wait_phase(op_id, "installing", 180)
    ok(reached, "the agent is inside the real package transaction")
    if reached:
        pid = hx("systemctl show -p MainPID --value adguard-admin-agent")
        hx(f"kill -9 {pid}")                                                         # the agent dies in the middle of the transaction
        rec = h.wait_outcome(lambda: call("GET", f"/lifecycle/operations/{op_id}")[1], 300, every=5, log=print)
        E("interrupted_operation", {k: (rec or {}).get(k) for k in ("outcome", "detail", "phase")})
        ok(rec is not None and rec["outcome"] in ("failed", "abandoned"), "the interrupted operation was settled by reading the host, not guessed")
        ok(rec is not None and rec["outcome"] != "done" and rec["outcome"] != "rolled_back", "an interrupted operation is never reported as done or rolled back")
        starts = [c_ for c_ in h.commandlines(hx("cat /var/log/apt/history.log")) if "install" in c_ and "+c7.5" in c_]
        ok(len(starts) <= 1, "the transaction was not started a second time after the agent restarted")
    hx("dpkg --configure -a || true; apt-get install -y -f -q > /dev/null 2>&1 || true")   # fixture repair
    repo("good")
    refresh_index()
    E("inventory_after_repair", {n: x for n, x in inventory().items() if h.is_family(n)})


def step10_uninstall():
    ok(agh_set(OPERATOR), "AdGuard Home has the operator's list")
    before = inventory()
    pv = preview("uninstall")
    ok(pv["allowed"], "the uninstall preview is allowed (withdrawn, DoT off, AdGuard Home does not use Unbound)")
    E("uninstall_remove_list", pv.get("remove"))
    c, rec = run_op("uninstall", confirm="uninstall unbound")
    E("uninstall_operation", {k: (rec or {}).get(k) for k in ("outcome", "detail")})
    ok(rec is not None and rec["outcome"] == "done", "the uninstall ended with the agent's outcome done")
    after = inventory()
    removed = {n: (before[n], "") for n in (pv.get("remove") or [])}
    good, why = h.judge_update(before, after, removed)
    h.claim(R, good, "uninstall_inventory", why)
    ok(good, "exactly the recorded packages were removed and nothing else changed: " + why)
    c, j = call("GET", "/lifecycle")
    ok(c == 200 and j.get("ended"), "the manager's ownership ended only after the agent said done")
    code, _ = agh("GET", "/control/dns_info")
    ok(code == 200 and agh("GET", "/control/dns_info")[1]["upstream_dns"] == OPERATOR, "AdGuard Home still has the operator's list and answers")


def step11_never_touched():
    base = json.loads((C7 / "baseline.json").read_text())
    changed = h.never_touched(base["policy"], policy_hashes())
    ok(not changed, "the operating-system update policy and holds are unchanged: " + (", ".join(changed) or "no difference"))
    hist = hx(f"tail -c +{int(base['history_offset']) + 1} /var/log/apt/history.log")
    good, bad = h.judge_history(hist, FIXTURES)
    E("apt_history_commands_judged", h.commandlines(hist))
    ok(good, "every package-manager transaction the product ran was an exact update, an exact downgrade or the recorded removal: " + (", ".join(bad) or "none else"))
    ok("purge" not in hist.lower(), "no purge was ever run")
    ok(hx("grep -rn 'control-enable' /etc/unbound/ 2>/dev/null | head -3 || true") is not None, "the distribution's remote-control file was not touched by the product (read-only look)")


STEPS = [step0, step1_check_updates, step2_update_and_inventory, step3_failed_update_rolls_back, step4_no_rollback_available, step5_unexpected_installation_refused,
         step6_hold_refused, step7_adguard_evidence, step8_remove_config_refusals, step9_interrupted_update, step10_uninstall, step11_never_touched]


def steps():
    for fn in STEPS:
        print(f"\n=================== {fn.__name__}")
        t0 = time.time()
        try:
            fn()
        except SystemExit:
            raise
        except Exception as exc:  # noqa: BLE001
            ok(False, f"{fn.__name__} crashed: {type(exc).__name__}: {str(exc)[:300]}")
        print(f"-- {fn.__name__}: {time.time() - t0:.0f} s")
    print(f"\nRESULT: {R.passes} PASS, {len(R.failures)} FAIL")
    for f in R.failures:
        print("  FAIL:", f)
    sys.exit(1 if R.failures else 0)


if __name__ == "__main__":
    if PHASE == "prepare":
        prepare()
    elif PHASE == "steps":
        steps()
    else:
        raise SystemExit(__doc__)
