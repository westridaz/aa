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
REPO = Path("/var/lib/c7-repo")            # the repository the VM offers (reassembled per step from the files below)
ORIG = Path("/var/lib/c7-originals")      # the original package files: downloaded once, read-only, SHA-256 in MANIFEST.json
BUILT = Path("/var/lib/c7-built")          # the repackaged variants: each built once from ORIG, never rebuilt
PHASE = sys.argv[1] if len(sys.argv) > 1 else "steps"
THROWAWAY = "recon-Passw0rd-123"
AGH_PW = "c5-agh-Passw0rd-123"
OPERATOR = ["9.9.9.9", "[/corp.lan/]10.0.0.53"]
OPERATING_SYSTEM_POLICY = ["/etc/apt/apt.conf.d/20auto-upgrades", "/etc/apt/apt.conf.d/50unattended-upgrades", "/etc/apt/preferences", "/etc/resolv.conf"]
FIXTURES = []   # this harness runs no apt-get transaction after the baseline (its fixtures use dpkg -i); every logged apt-get command is judged

PHASE_ONLY = PHASE == "selftest"
if not PHASE_ONLY:
    k = json.loads((D / "keys.json").read_text())
    os.environ.update({"DATABASE_URL": f"sqlite:///{D}/manager.db", "SECRET_KEY": k["secret"], "FERNET_KEY": k["fernet"], "ADMIN_USERNAME": "admin",
                       "ADMIN_PASSWORD": THROWAWAY, "PUBLIC_BASE_URL": "http://testserver", "FRONTEND_URL": "http://testserver",
                       "CORS_ORIGINS": "http://testserver", "SYNC_INTERVAL_SECONDS": "86400", "PKI_DIR": str(D / "pki"), "AGENT_BIN_DIR": str(D / "agent-bin")})
    from fastapi.testclient import TestClient
    from sqlmodel import Session, select

    from app.database import engine
    from app.main import app
    from app.models import Server, UnboundConfig
    from app.security import encrypt_secret
    client = TestClient(app, base_url="http://testserver")

import c7_helpers as h  # noqa: E402

R = h.Report()
ok, E = R.ok, R.evidence


class Skip(Exception):
    """A step that cannot continue: the failure has already been recorded, and nothing after it is claimed."""


FIX = {"ok": True}          # the host is in the known clean state (the family at its baseline versions, every package cleanly installed)


def prereq(cond, msg):
    """A failed prerequisite is a FAIL of the step, never a skipped check that leaves a later 'pass' standing."""
    if not cond:
        ok(False, f"prerequisite failed: {msg}; the rest of this step was not executed")
        raise Skip(msg)


def need_fixture():
    prereq(FIX["ok"], "the host is not in its known clean state (an earlier repair failed)")


def sh(cmd, timeout=900):
    r = subprocess.run(["sudo", "bash", "-c", cmd], capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()


class HostError(Exception):
    """A command on the host failed. It is caught by the step runner and recorded as a FAIL of that step (with the command and its output); it never ends the run."""


def hx(cmd, timeout=900):
    rc, out, err = sh(cmd, timeout)
    if rc:
        raise HostError(f"host command failed (exit {rc}): {cmd[:200]} :: {(out + ' ' + err).strip()[:300]}")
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


def dns(name, port=5335, host="127.0.0.1"):
    """One real DNS query. (rcode, number of answers), or (None, 0) when nothing answered."""
    import socket
    import struct
    m = struct.pack(">HHHHHH", int(time.time()) & 0xffff, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00" + struct.pack(">HH", 1, 1)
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


def arch():
    return hx("dpkg --print-architecture")


def inventory():
    """The whole package inventory with dpkg states (a half-configured package is present, as `version [iF]`), multi-arch names as apt prints them."""
    return h.native(h.parse_inventory(hx("dpkg-query -W -f '${binary:Package}\\t${Version}\\t${db:Status-Abbrev}\\n'")), arch())


def family_now():
    return h.family_of(inventory())


def baseline():
    return json.loads((C7 / "baseline.json").read_text())


def policy_hashes():
    out = {}
    for p in OPERATING_SYSTEM_POLICY:
        rc, o, _ = sh(f"test -f {p} && sha256sum {p} | cut -d' ' -f1")
        out[p] = o if rc == 0 else "absent"
    out["holds"] = hx("apt-mark showhold | sort | tr '\\n' ' '")
    return out


def updated_names():
    """The packages the harness repackages and the product updates: the ones that have originals. `dns-root-data` belongs to the family (it is checked to stay
    clean and unchanged) but has no variant and is never part of an update plan."""
    return sorted(baseline()["updated"])


def agh_url():
    with Session(engine) as s:
        return s.get(Server, sid()).url


def set_agh_url(url):
    """The fixture for 'AdGuard Home cannot be read': the manager is pointed at a closed port. AdGuard Home itself is never stopped (it is a transient systemd-run
    unit that cannot be started again), so the evidence is unreadable for the manager only and the fixture is undone by writing the address back."""
    with Session(engine) as s:
        sv = s.get(Server, sid())
        sv.url = url
        s.add(sv)
        s.commit()


def need_agh():
    try:
        reachable = agh("GET", "/control/dns_info")[0] == 200
    except Exception as exc:  # noqa: BLE001 - a refused connection is the finding, not a crash
        reachable = False
        E("agh_unreachable", f"{type(exc).__name__}: {exc}")
    prereq(reachable, "AdGuard Home must be running and readable (an earlier fixture left it unreadable)")


def unbound_active():
    rc, o, _ = sh("systemctl is-active unbound")
    return rc == 0 and o == "active"


def healthy(label, expect_family=None):
    """Not just an active unit: Unbound ANSWERS a real query, and the packages are in the state the step expects (clean, at the expected versions)."""
    active = unbound_active()
    rc, n = dns("a.root-servers.net", 5335)
    answered = h.dns_answer_ok(rc, n)
    fam = family_now()
    unclean = h.unclean(fam)
    exp = expect_family
    pk_ok, pk_why = (h.clean_family(fam, exp) if exp else (not unclean, "no family package is in a dpkg state other than cleanly installed" if not unclean else f"unclean: {unclean}"))
    E(f"{label}_health", {"unit_active": active, "dns_rcode": rc, "dns_answers": n, "family": fam})
    return ok(active and answered and pk_ok, f"{label}: the unit is active AND Unbound answers a real query (rcode {rc}, {n} answers) AND the packages are as expected ({pk_why})")


def set_repo(tags, originals=True):
    """Assemble the local repository from the immutable files: only the choice of files changes."""
    hx(f"python3 {HERE}/c7_repo.py repo {REPO} {ORIG} {BUILT} {tags}" + (" --originals" if originals else ""))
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
    """Approve the stored preview and wait for the agent's outcome, read through the manager (never assumed). Returns (status, record or None)."""
    pv = view()["preview"]["response"]
    body = {"preview_hash": pv["hash"]}
    if confirm is not None:
        body["confirm"] = confirm
    c, j = call("POST", "/lifecycle/apply", body)
    if c != 202:
        return c, None
    op_id = j["open_operation"]["id"] if j.get("open_operation") else j["operations"][0]["id"]
    rec = h.wait_outcome(lambda: call("GET", f"/lifecycle/operations/{op_id}")[1], timeout, every=5, log=print)
    return c, (dict(rec, op_id=op_id) if rec else None)


def outcome_of(rec):
    """The agent's outcome, or '' when there is none. Every step that needs one checks it first: a missing outcome is a failure, not a value to compare."""
    return (rec or {}).get("outcome") or ""


def wait_phase(op_id, phase, timeout=120):
    return h.poll(lambda: (call("GET", f"/lifecycle/operations/{op_id}")[1] or {}).get("phase") == phase, timeout, 1.0, log=None)


def repair_fixture():
    """Back to the known clean state, reliably: the ORIGINAL package files are installed over whatever is there (a half-configured package included), then the
    state is measured, not assumed. A failed repair stops every later step from claiming anything."""
    sh("pkill -9 -f '[a]pt-get' ; sleep 2")
    rc, out, err = sh(f"dpkg -i --force-confold {ORIG}/*.deb")
    sh("systemctl restart unbound; sleep 2")
    fam = family_now()
    good, why = h.clean_family(fam, baseline()["family"])
    audit = hx("dpkg --audit")
    FIX["ok"] = bool(good and audit == "" and unbound_active())
    E("repair", {"dpkg_rc": rc, "dpkg_tail": (out + err)[-300:], "family": fam, "dpkg_audit": audit})
    ok(FIX["ok"], "the fixture was repaired to its known clean state: " + why + ("" if audit == "" else f"; dpkg --audit still reports: {audit[:200]}"))
    return FIX["ok"]


# =========================================================================================================== prepare
def prepare():
    with Session(engine) as s:
        sv = s.get(Server, sid())
        sv.url, sv.username, sv.password_enc, sv.dns_port = "http://127.0.0.1:3000", "admin", encrypt_secret(AGH_PW), 53
        s.add(sv)
        s.commit()
        cfg = s.exec(select(UnboundConfig)).first()
        ok(cfg is not None and cfg.managed, "the manager manages this Unbound (installed by the agent)")
    hx("apt-get install -y -q --no-install-recommends dpkg-dev bind9-dnsutils > /dev/null 2>&1 || true")
    rc_, rec_text, _ = sh(f"cat {h.install_record_path()}")
    try:
        recd = h.parse_install_record(rec_text, h.install_record_path())
        ok(True, f"the agent's installation record is where the source says it is ({h.install_record_path()}): installed {recd['installed']}, preexisting {recd['preexisting']}")
    except h.RecordError as exc:
        ok(False, str(exc))
    ok(agh_set(OPERATOR), "the real AdGuard Home has the operator's upstream list")
    E("os_release", hx(". /etc/os-release; echo $PRETTY_NAME"))
    E("agent_version", hx("/usr/local/bin/adguard-admin-agent version 2>&1 | head -2"))
    fam = family_now()
    names = sorted(n for n in fam if n in ("unbound", "unbound-anchor", "libunbound8"))
    ok(names == ["libunbound8", "unbound", "unbound-anchor"] and not h.unclean(fam), f"the Unbound family is installed cleanly before anything is changed: {fam}")
    if not R.failures:
        # the originals are downloaded ONCE, now, while exactly the installed versions are what is installed; every variant is built from these files
        hx(f"python3 {HERE}/c7_repo.py originals {ORIG} {' '.join(names)}")
        for tag in ("0", "1", "2", "3", "5"):
            hx(f"python3 {HERE}/c7_repo.py build {ORIG} {BUILT} {tag}")
        E("originals_manifest", json.loads((ORIG / "MANIFEST.json").read_text()))
        ok(unbound_active() and h.dns_answer_ok(*dns("a.root-servers.net", 5335)), "before the run Unbound is active and answers a real query")
    (C7).mkdir(parents=True, exist_ok=True)
    # What the package manager logged BEFORE this point (the product's own installation of Unbound, this harness's setup) is not judged by the last step.
    offset = int(hx("wc -c < /var/log/apt/history.log"))
    (C7 / "baseline.json").write_text(json.dumps({"policy": policy_hashes(), "family": fam, "updated": names, "inventory": inventory(), "history_offset": offset}, indent=1))
    E("baseline_policy_files", policy_hashes())
    if R.failures:
        raise SystemExit("prepare failed: " + "; ".join(R.failures))


# =========================================================================================================== steps
def step0():
    v = view()
    ok(v["available"] is True, "the lifecycle is offered for this managed Unbound (capability listed)")
    healthy("start", baseline()["family"])
    rc, o, _ = sh("dpkg --compare-versions 1.0 lt 1.0+c7.1 && echo lower")
    ok(o == "lower", "dpkg orders the harness's version tag after the real version (+c7.N sorts higher)")


def step1_check_updates():
    need_fixture()
    set_repo("1")
    before = hx("find /var/lib/apt/lists -type f -printf '%p %s %T@\\n' | sort | sha256sum | cut -c1-16")
    c, j = call("POST", "/lifecycle/check-updates", {"refresh_index": False})
    ok(c == 200 and "not refreshed" in (j.get("check") or {}).get("note", ""), "without an explicit request the package index is not refreshed")
    ok(before == hx("find /var/lib/apt/lists -type f -printf '%p %s %T@\\n' | sort | sha256sum | cut -c1-16"), "the package index files did not change on a check without refresh")
    j = refresh_index()
    ok("refreshed" in (j.get("check") or {}).get("note", ""), "with the explicit request the index is refreshed")
    cand = {p["name"]: p["candidate"] for p in j["facts"]["packages"] if p.get("candidate")}
    E("candidates_after_refresh", cand)
    want = h.tagged(baseline()["family"]["unbound"], "1")
    ok(cand.get("unbound") == want, f"the check sees exactly the update candidate offered by the local repository ({want})")


def step2_update_and_inventory():
    need_fixture()
    before = inventory()
    pv = preview("update")
    prereq(pv["allowed"], "the update preview must be allowed: " + "; ".join(pv.get("refusals") or []))
    plan = {p["name"]: (p["from"], p["to"]) for p in pv["packages"]}
    E("preview_plan", plan)
    ok(all(p["rollback"]["available"] for p in pv["packages"]), "every package states that its previous version is still offered")
    ok(set(plan) == set(updated_names()), f"the plan names exactly the updated Unbound packages {updated_names()} and nothing else (dns-root-data is in the family but has no variant)")
    c, rec = run_op("update")
    E("update_operation", {k: (rec or {}).get(k) for k in ("outcome", "detail", "phase")})
    prereq(outcome_of(rec) != "", "the update must end with an outcome the agent reported")
    ok(c == 202 and outcome_of(rec) == "done", "the update ended with the agent's outcome done")
    good, why = h.judge_update(before, inventory(), plan)
    h.claim(R, good, "update_inventory", why)
    ok(good, "the package inventory shows exactly the approved version changes and nothing else: " + why)
    healthy("after_update", {n: v[1] for n, v in plan.items()})


def step3_failed_update_rolls_back():
    need_fixture()
    set_repo("1,2")
    refresh_index()
    before = inventory()
    plan_before = family_now()
    pv = preview("update")
    prereq(pv["allowed"], "the update to the failing package must be allowed: " + "; ".join(pv.get("refusals") or []))
    ok(all(p["rollback"]["available"] for p in pv["packages"]), "the rollback is available: the installed version is retained in the local repository")
    c, rec = run_op("update")
    E("failed_update_operation", {k: (rec or {}).get(k) for k in ("outcome", "detail")})
    E("failed_update_rollback", (rec or {}).get("rollback"))
    prereq(outcome_of(rec) != "", "the failing update must end with an outcome the agent reported")
    good, why = h.judge_rolled_back(before, inventory(), outcome_of(rec))
    h.claim(R, good, "real_rollback", why)
    ok(good, "real dpkg failed in the postinst script and the agent's rollback restored the earlier packages: " + why)
    ok(((rec or {}).get("rollback") or {}).get("revalidation", "").startswith("the downgrade plan was checked again"), "the downgrade plan was checked again right before it ran")
    healthy("after_rollback", plan_before)


def step4_no_rollback_available():
    need_fixture()
    hx(f"systemctl stop unbound || true; dpkg -i {BUILT}/0/*.deb")       # installs the +c7.0 packages: offered by NO archive and NOT in the repository
    set_repo("2", originals=False)
    refresh_index()
    base_v = baseline()["family"]["unbound"]
    local_v = h.tagged(base_v, "0")
    prereq(h.family_of(inventory()).get("unbound") == local_v, f"the local-only {local_v} must be what is installed")
    rc, _, err = sh(f"cd $(mktemp -d) && apt-get download unbound={local_v}")
    prereq(rc != 0, f"apt must not be able to fetch the installed {local_v} from anywhere (it could: the 'no previous package' case would not be real)")
    ok(local_v not in hx(f"ls {REPO}"), "the repository does not hold the installed version")
    before = inventory()
    pv = preview("update")
    prereq(pv["allowed"], "the update to the failing package must be allowed: " + "; ".join(pv.get("refusals") or []))
    unavailable = [p["name"] for p in pv["packages"] if not p["rollback"]["available"]]
    ok(len(unavailable) == len(pv["packages"]) and unavailable, "the preview says plainly that no package rollback is available for any package: " + ", ".join(unavailable))
    E("no_rollback_preview_text", pv.get("package_rollback"))
    c, rec = run_op("update")
    E("no_rollback_operation", {k: (rec or {}).get(k) for k in ("outcome", "detail")})
    prereq(outcome_of(rec) != "", "the update must end with an outcome the agent reported")
    after = inventory()
    good, why = h.judge_not_rolled_back(outcome_of(rec), bool(((rec or {}).get("rollback") or {}).get("inventory_matches")), before, after)
    h.claim(R, good, "no_false_rollback", why)
    ok(good, "without an available rollback the outcome is not reported as a rollback: " + why)
    ch = ((rec or {}).get("inventory") or {}).get("changes") or []
    if after.get("unbound", "").endswith("[iF]"):
        good2, why2 = h.judge_not_absent(ch, "unbound")
        ok(good2, "the half-configured package is reported as present with its dpkg state, never as removed: " + why2)
    repair_fixture()


def step5_unexpected_installation_refused():
    need_fixture()
    set_repo("3")
    refresh_index()
    v3 = h.tagged(baseline()["family"]["unbound"], "3")
    specs = " ".join(f"{n}={v3}" for n in updated_names())
    rc, out, _ = sh(f"apt-get -s install {specs}")
    prereq(rc == 0 and "c7-extra-package" in h.simulation_installs(out), "real apt must be able to install the extra package (an unsatisfiable dependency would prove nothing): " + out[-200:])
    before = inventory()
    pv = preview("update")
    ok(pv["allowed"] is False and "c7-extra-package" in " ".join(pv.get("refusals") or []), "an update that would also install a real, installable extra package is refused at the preview, and the refusal names it")
    E("unexpected_install_refusals", pv.get("refusals"))
    ok(inventory() == before, "the host was not changed by the refused preview")
    healthy("after_unexpected_refusal", baseline()["family"])


def step6_hold_refused():
    need_fixture()
    set_repo("1")
    hx("apt-mark hold unbound")                                                     # fixture: an operator hold
    try:
        refresh_index()
        prereq("unbound" in hx("apt-mark showhold"), "the hold must be in place")
        fam = family_now()
        ok(not h.unclean(fam) and fam.get("unbound") == baseline()["family"]["unbound"], "a held package is still present and clean (a hold is not an absence): " + str(fam))
        pv = preview("update")
        ok(pv["allowed"] is False and "hold" in " ".join(pv.get("refusals") or []).lower(), "a held package is never updated, and the refusal says why")
    finally:
        hx("apt-mark unhold unbound")                                               # fixture undone
    ok("unbound" not in hx("apt-mark showhold"), "the fixture hold was removed again")


def step7_adguard_evidence():
    need_fixture()
    status, j = call("POST", "/lifecycle/preview", {"kind": "release"})
    ok(status == 200 and j["preview"]["response"]["allowed"] is False, "with the managed Unbound still on, an ending action is refused")
    c, j = call("POST", "/lifecycle/withdraw")
    prereq(c == 200, "the withdrawal must be accepted: " + str(j)[:200])
    ok(j["withdrawn"] is True and bool((j.get("withdrawal") or {}).get("confirmed")), "withdraw: requested and confirmed by the agent")
    if j["withdrawn"] is True and (j.get("withdrawal") or {}).get("confirmed"):
        FIX["withdrawn"] = True
    E("withdrawal", j.get("withdrawal"))
    healthy("after_withdraw", baseline()["family"])
    good_url = agh_url()
    try:
        for label, ups in (("manual_plain", ["127.0.0.1:5335"]), ("manual_dot", ["tls://127.0.0.1:8535"]), ("scoped", ["[/lan/]127.0.0.1:5335", "9.9.9.9"])):
            prereq(agh_set(ups), f"fixture: AdGuard Home's own upstreams must be set to {label}")
            pv = preview("uninstall")
            ok(pv["allowed"] is False and any("this Unbound" in r for r in pv["manager_refusals"]), f"uninstall is refused when AdGuard Home actually uses it ({label})")
            E(f"adguard_refusal_{label}", pv["manager_refusals"])
        set_agh_url("http://127.0.0.1:3999")                                        # fixture: the manager cannot read AdGuard Home
        pv = preview("uninstall")
        ok(pv["allowed"] is False and any("could not be read" in r for r in pv["manager_refusals"]), "when AdGuard Home cannot be read the evidence is unavailable and the action is refused")
    finally:
        set_agh_url(good_url)
        h.poll(lambda: agh("GET", "/control/dns_info")[0] == 200, 60, 2.0)
        ok(agh_url() == good_url and agh("GET", "/control/dns_info")[0] == 200, "fixture undone: the manager's AdGuard Home address is restored and AdGuard Home answers")
        ok(agh_set(OPERATOR), "fixture: AdGuard Home runs again with the operator's upstream list")


def step8_remove_config_refusals():
    need_fixture()
    need_agh()
    hx("printf 'server:\\n    interface: 0.0.0.0\\n' > /etc/unbound/unbound.conf.d/zz-c7-external.conf")        # fixture
    try:
        pv = preview("remove_config")
        ok(pv["allowed"] is False and "non-loopback" in " ".join(pv["refusals"]), "removing the fragment is refused when what remains would listen on an external address")
        E("external_listener_refusals", pv["refusals"])
    finally:
        hx("rm -f /etc/unbound/unbound.conf.d/zz-c7-external.conf")
    pv = preview("remove_config")
    text = " ".join(pv["refusals"] + pv.get("manager_refusals", []))
    ok(pv["allowed"] is False and "53" in text, "removing the fragment is refused here, and the refusal names the port AdGuard Home holds")
    E("port_conflict_refusals", text)
    call("POST", "/lifecycle/preview/cancel")
    healthy("after_remove_config_refusals", baseline()["family"])


def step9_interrupted_update():
    need_fixture()
    set_repo("5")
    refresh_index()
    pv = preview("update")
    prereq(pv["allowed"], "the update to the slow package must be allowed: " + "; ".join(pv.get("refusals") or []))
    c, j = call("POST", "/lifecycle/apply", {"preview_hash": view()["preview"]["response"]["hash"]})
    prereq(c == 202, "the approval must be accepted: " + str(j)[:200])
    op_id = j["open_operation"]["id"]
    reached = wait_phase(op_id, "installing", 180)
    prereq(reached, "the agent must be inside the real package transaction")
    pid = hx("systemctl show -p MainPID --value adguard-admin-agent")
    prereq(pid not in ("", "0"), "the agent's process id must be known")
    hx(f"kill -9 {pid}")                                                            # the agent dies in the middle of the transaction
    rec = h.wait_outcome(lambda: call("GET", f"/lifecycle/operations/{op_id}")[1], 300, every=5, log=print)
    E("interrupted_operation", {k: (rec or {}).get(k) for k in ("outcome", "detail", "phase")})
    ok(outcome_of(rec) in ("failed", "abandoned"), "the interrupted operation was settled by reading the host (failed or abandoned), not guessed: " + repr(outcome_of(rec)))
    starts = [c_ for c_ in h.commandlines(hx("cat /var/log/apt/history.log")) if "install" in c_ and "+c7.5" in c_]
    ok(len(starts) <= 1, f"the transaction was not started a second time after the agent restarted ({len(starts)} logged)")
    repair_fixture()


def listener_5335():
    return sh("ss -H -lntup | grep -E ':5335 ' || true")[1]


def step10_uninstall():
    """Nothing here mutates the host before every prerequisite has been read and checked: the first mutation is the approved uninstall itself."""
    need_fixture()
    need_agh()
    prereq(agh_set(OPERATOR), "AdGuard Home must have the operator's list")
    before = inventory()
    prereq(FIX.get("withdrawn"), "the withdrawal must have been requested and confirmed in this run (step 7); the uninstall is not attempted without it")
    rpath = h.install_record_path()
    rc_, rtext, rerr = sh(f"cat {rpath}")
    try:
        record = h.parse_install_record(rtext if rc_ == 0 else "", rpath)
    except h.RecordError as exc:
        prereq(False, f"{exc} ({rerr[:120]})")
    recorded = list(record.get("installed") or [])
    deps = sorted(n for n in recorded if not h.is_family(n))
    E("installation_record", {"installed": recorded, "preexisting": record.get("preexisting")})
    prereq(bool(deps), "the installation record must name at least one dependency outside the Unbound family, otherwise this run would not exercise the corrected case")
    prereq(all(before.get(n) for n in deps), f"the recorded dependencies must be installed now: {deps}")
    conf_files = hx("ls /etc/unbound/unbound.conf /etc/unbound/unbound.conf.d/*.conf 2>/dev/null").split()
    conf_before = h.parse_sha256sum(hx("sha256sum " + " ".join(conf_files)))
    prereq(h.CONFIG_MAIN in conf_before, f"{h.CONFIG_MAIN} must exist before the uninstall (its checksum is the reference for the backup)")
    E("configuration_checksums_before", conf_before)
    prereq(listener_5335() != "", "before the uninstall the managed Unbound must listen on port 5335")
    pv = preview("uninstall")
    prereq(pv["allowed"], "the uninstall preview must be allowed (withdrawn, DoT off, AdGuard Home does not use Unbound): " + "; ".join((pv.get("refusals") or []) + (pv.get("manager_refusals") or [])))
    retained = pv.get("retained_packages") or []
    E("uninstall_remove_list", pv.get("remove"))
    E("uninstall_retained_list", retained)
    # GATES: the approved plan must be exactly the expected one; nothing is applied otherwise (each is a prerequisite, not just a recorded check)
    expected_remove = sorted(n for n in recorded if h.is_family(n) and n in before and n not in (record.get("preexisting") or []))
    prereq(sorted(pv.get("remove") or []) == expected_remove, f"the removal list must be exactly the recorded, currently installed Unbound packages {expected_remove}; the plan says {sorted(pv.get('remove') or [])}")
    rnames = sorted(r["name"] for r in retained)
    prereq(set(deps) <= set(rnames), f"the plan must list every recorded dependency as staying installed: {deps} not all in {rnames}")
    absent = sorted(r["name"] for r in retained if r["name"] not in before)
    present = [r for r in retained if r["name"] in before]
    prereq(all(h.version_of(before[r["name"]]) == r["version"] for r in present), "every retained package that is installed must be listed with the version installed now")
    prereq(not (set(deps) & set(absent)), "a recorded dependency that is not installed cannot be evidence of retention")
    E("retained_not_counted_as_evidence_because_absent_before", absent)
    prereq(not (set(rnames) & set(pv.get("remove") or [])), "no package may be both removed and retained")
    ok(True, f"the plan is exactly the expected one: remove {expected_remove}; retained {rnames} (dependencies {deps})")
    c, rec = run_op("uninstall", confirm="uninstall unbound")
    E("uninstall_operation", {k: (rec or {}).get(k) for k in ("outcome", "detail")})
    prereq(outcome_of(rec) != "", "the uninstall must end with an outcome the agent reported")
    ok(outcome_of(rec) == "done", "the uninstall ended with the agent's outcome done")
    ok("Kept installed" in ((rec or {}).get("detail") or "") and all(n in (rec or {}).get("detail", "") for n in deps), "the operation evidence lists the dependencies that stayed")
    after = inventory()
    removed = {n: (before[n], "") for n in (pv.get("remove") or [])}
    good, why = h.judge_update(before, after, removed)
    h.claim(R, good, "uninstall_inventory", why)
    ok(good, "exactly the recorded Unbound packages were removed and nothing else changed: " + why)
    ok(all(after.get(r["name"]) == before.get(r["name"]) and after.get(r["name"]) for r in present), "every retained package that was installed before is still installed at the same version: " + ", ".join(r["name"] for r in present))
    # dns-root-data is judged by the installation record's OWNERSHIP, not by an assumption: newly installed by the agent -> it must be gone; pre-existing (or not recorded) -> it must be exactly as before
    drd = "dns-root-data"
    if drd in recorded and drd not in (record.get("preexisting") or []):
        ok(drd in (pv.get("remove") or []) and not after.get(drd), f"{drd} was installed by the agent (installation record) and is removed with the Unbound family: before {before.get(drd)!r}, after {after.get(drd)!r}")
    else:
        ok(after.get(drd) == before.get(drd), f"{drd} was on the host before the installation (pre-existing or not recorded) and is unchanged: before {before.get(drd)!r}, after {after.get(drd)!r}")
    states = {n: hx(f"dpkg-query -W -f '${{db:Status-Abbrev}}' {n} 2>/dev/null || true").strip() for n in sorted(pv.get("remove") or [])}
    E("removed_packages_dpkg_state", states)
    ok(not any(v.startswith(("ii", "hi")) for v in states.values()), "the removed packages are no longer installed (removed, not purged; configuration files may remain as rc)")
    now_sums = h.parse_sha256sum(hx("sha256sum " + " ".join(sorted(conf_before))))
    ok(now_sums == conf_before, "the configuration files are still there, unchanged (removed, not purged)")

    def backup_sha(path):
        rc2, o2, _ = sh(f"sha256sum {path}")
        return o2.split()[0] if rc2 == 0 and o2.split() else ""
    good_b, why_b = h.judge_backup((rec or {}).get("backup_dir", ""), (rec or {}).get("op_id", ""), conf_before, backup_sha)
    E("configuration_backup", {"backup_dir": (rec or {}).get("backup_dir"), "operation": (rec or {}).get("op_id"), "judged": why_b})
    ok(good_b, "the configuration backup of THIS operation holds the original configuration: " + why_b)
    hist = hx(f"tail -c +{int(baseline()['history_offset']) + 1} /var/log/apt/history.log")
    removes = [c_ for c_ in h.commandlines(hist) if h.verb_of(c_) == "remove"]
    E("remove_commandlines", removes)
    ok(len(removes) == 1 and sorted(w for w in removes[0].split() if h.is_family(w)) == sorted(pv.get("remove") or []) and not any(d in removes[0] for d in deps)
       and "autoremove" not in hist and "purge" not in hist.lower(), "apt ran exactly one remove naming exactly the recorded Unbound packages, no dependency, no autoremove, no purge")
    rc, o, _ = sh("systemctl is-active unbound")
    ok(o != "active", f"the Unbound service is not active after the uninstall ({o!r})")
    ok(listener_5335() == "", "nothing listens on the managed Unbound's port 5335 after the uninstall: " + (listener_5335() or "no listener"))
    c, j = call("GET", "/lifecycle")
    ok(c == 200 and bool(j.get("ended")), "the manager's ownership ended only after the agent said done")
    code, dd = agh("GET", "/control/dns_info")
    ok(code == 200 and dd["upstream_dns"] == OPERATOR, "AdGuard Home still has the operator's list and answers")
    rc, n = dns("example.com", 53)
    ok(h.dns_answer_ok(rc, n), f"AdGuard Home answers a real query after the uninstall (rcode {rc}, {n} answers)")


def step11_never_touched():
    base = baseline()
    changed = h.never_touched(base["policy"], policy_hashes())
    ok(not changed, "the operating-system update policy and holds are unchanged: " + (", ".join(changed) or "no difference"))
    hist = hx(f"tail -c +{int(base['history_offset']) + 1} /var/log/apt/history.log")
    cmds = h.commandlines(hist)
    prereq(len(cmds) > 0, "the package manager's own log must show the product's transactions (an empty log would prove nothing)")
    good, bad = h.judge_history(hist, FIXTURES)
    E("apt_history_commands_judged", cmds)
    ok(good, "every package-manager transaction the product ran was an exact update, an exact downgrade or the recorded removal: " + (", ".join(bad) or "none else"))
    ok("purge" not in hist.lower(), "no purge was ever run")


STEPS = [step0, step1_check_updates, step2_update_and_inventory, step3_failed_update_rolls_back, step4_no_rollback_available, step5_unexpected_installation_refused,
         step6_hold_refused, step7_adguard_evidence, step8_remove_config_refusals, step9_interrupted_update, step10_uninstall, step11_never_touched]


UNINSTALL_STEPS = [step0, step7_adguard_evidence, step10_uninstall, step11_never_touched]   # the focused uninstall acceptance: the qualified setup, the AdGuard Home safety checks, the uninstall


def steps(chosen=None, minimum=40):
    for fn in (chosen or STEPS):
        print(f"\n=================== {fn.__name__}")
        t0 = time.time()
        try:
            fn()
        except Skip:
            pass                                                                    # already recorded as a FAIL
        except SystemExit:
            raise
        except HostError as exc:
            ok(False, f"{fn.__name__}: {exc}")                                       # a failed host command is a recorded FAIL of this step
        except Exception as exc:  # noqa: BLE001
            ok(False, f"{fn.__name__} crashed: {type(exc).__name__}: {str(exc)[:300]}")
        print(f"-- {fn.__name__}: {time.time() - t0:.0f} s")
    executed = R.passes + len(R.failures)
    print(f"\nRESULT: {R.passes} PASS, {len(R.failures)} FAIL ({executed} checks)")
    for f in R.failures:
        print("  FAIL:", f)
    sys.exit(1 if R.failures or R.passes < minimum else 0)


if __name__ == "__main__":
    if PHASE == "prepare":
        try:
            prepare()
        except HostError as exc:
            print(f"RESULT: prepare failed: {exc}")
            sys.exit(1)
    elif PHASE == "uninstall":
        steps(UNINSTALL_STEPS, 30)
    elif PHASE == "steps":
        steps()
    else:
        raise SystemExit(__doc__)
