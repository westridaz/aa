"""The WHOLE step list of c7_live.py run against a simulated host and manager (stdlib only, no root, no package manager). It does not test the product; it tests
that the harness passes a correct world and cannot pass a broken one: missing outcomes, a dead resolver, a failed repair, a rollback that is not really unavailable."""
import importlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
TMP = Path(tempfile.mkdtemp())
os.environ["RECON_DIR"] = str(TMP / "recon")
sys.argv = ["c7_live.py", "selftest"]
L = importlib.import_module("c7_live")

BASE = {"unbound": "1.0", "unbound-anchor": "1.0", "libunbound8": "1.0", "dns-root-data": "2024071801~ubuntu0.24.04.1"}   # as on the runner: dns-root-data is in the family but has no variant
REAL_RECORD = "/var/lib/adguard-admin-agent/unbound/install.json"   # per agent/internal/server/unboundlife.go and roles/unbound/install.go
CONF = {"/etc/unbound/unbound.conf": "a" * 64, "/etc/unbound/unbound.conf.d/90-adguard-admin.conf": "b" * 64}
UPDATED = ["libunbound8", "unbound", "unbound-anchor"]
DEPS = {"libevent-2.1-7t64": "2.1.12-stable-9ubuntu2.3", "libhiredis1.1.0": "1.2.0-6ubuntu3"}   # recorded with the installation, not Unbound packages


class World:
    def __init__(self, **flaws):
        self.f = flaws
        self.fam = dict(BASE, **DEPS)
        self.tag = None            # the tag the family was last moved to
        self.repo = ("", True)
        self.op = {}
        self.holds = set()
        self.withdrawn = False
        self.ended = False
        self.agh_dead = False
        self.url = "http://127.0.0.1:3000"
        self.agh_up = ["9.9.9.9", "[/corp.lan/]10.0.0.53"]
        self.pol = {p: "x" for p in L.OPERATING_SYSTEM_POLICY}
        self.hist = ""
        self.cur = None
        self.n = 0
        self.fragment = False
        self.backup_files = {}
        self.pv = {}
        self.kind = None

    # ------------------------------------------------------------------ host
    def sh(self, cmd, timeout=900):
        c = cmd
        if "dpkg -i" in c and "c7-originals" in c:                      # the repair
            if not self.f.get("repair_fails"):
                self.fam = dict(BASE, **DEPS)
            return 0, "", ""
        if "dpkg -i" in c and "c7-built" in c and "/0/" in c:
            self.fam = {n: (v + "+c7.0" if n in UPDATED else v) for n, v in dict(BASE, **DEPS).items()}
            return 0, "", ""
        if c.startswith("cd $(mktemp -d) && apt-get download"):
            return (0, "", "") if self.f.get("previous_downloadable") else (100, "", "E: Can't find a source to download version")
        if c.startswith("apt-get -s install"):
            bad = [sp for sp in c.split()[3:] if "=" in sp and sp.split("=")[0] not in UPDATED]
            if bad:        # real apt: a version that does not exist
                return 100, "", f"E: Version '{bad[0].split('=')[1]}' for '{bad[0].split('=')[0]}' was not found"
            return (0, "Inst unbound [1] (2 x [amd64])\n" + ("" if self.f.get("extra_not_installable") else "Inst c7-extra-package (1.0 x [all])\n"), "") if "+c7.3" in c else (0, "", "")
        if c.startswith("ls ") and "/etc/unbound" not in c:
            return 0, "Packages\n" + ("unbound_1.0+c7.0_amd64.deb" if self.f.get("local_in_repo") else ""), ""
        if "zz-c7-external" in c:
            self.fragment = "printf" in c
            return 0, "", ""
        if c == "systemctl stop c5-agh":      # a transient systemd-run --collect unit: once stopped it is gone and cannot be started again
            self.agh_dead = True
            return 0, "", ""
        if c == "systemctl start c5-agh":
            return 5, "", "Failed to start c5-agh.service: Unit c5-agh.service not found."
        if c.startswith("cat ") and "install.json" in c:
            path = c.split()[1]
            if path != REAL_RECORD or self.f.get("record_missing"):
                return 1, "", f"cat: {path}: No such file or directory"
            inst = (["libevent-2.1-7t64", "libhiredis1.1.0"] if not self.f.get("record_without_deps") else []) + ["libunbound8", "unbound", "unbound-anchor"]
            if self.f.get("dns_newly_installed"):       # as on the real runner: the agent itself installed dns-root-data
                return 0, json.dumps({"installed": inst + ["dns-root-data"], "preexisting": []}), ""
            return 0, json.dumps({"installed": inst, "preexisting": ["dns-root-data"]}), ""
        if c.startswith("ls /etc/unbound/unbound.conf"):
            return 0, "/etc/unbound/unbound.conf\n/etc/unbound/unbound.conf.d/90-adguard-admin.conf\n", ""
        if c.startswith("sha256sum "):
            if self.f.get("sha_fails"):
                return 1, "", "sha256sum: No such file"
            out = []
            for p in c.split()[1:]:
                if p.startswith("/etc/unbound/"):
                    out.append(f"{CONF[p]}  {p}")
                elif p in self.backup_files:
                    out.append(f"{self.backup_files[p]}  {p}")
                else:
                    return 1, "", f"sha256sum: {p}: No such file or directory"
            return 0, "\n".join(out), ""
        if c.startswith("ss -H"):
            return 0, ("tcp LISTEN 127.0.0.1:5335 users:((\"unbound\"))" if (self.fam.get("unbound") or self.f.get("listener_after")) else ""), ""
        if "dpkg-query -W -f '${db:Status-Abbrev}'" in c:
            n = c.split("Abbrev}' ")[1].split(" ")[0]
            return 0, ("ii " if self.fam.get(n) else "rc "), ""
        if "dpkg --audit" in c:
            return 0, "", ""
        if c.startswith("systemctl is-active"):
            up = bool(self.fam.get("unbound")) or self.f.get("service_after")
            return (0, "active", "") if (not self.f.get("unit_dead") and up) else (3, "inactive", "")
        if c.startswith("dpkg --compare-versions"):
            return 0, "lower", ""
        if "apt-mark showhold" in c:
            return 0, " ".join(sorted(self.holds)), ""
        if c.startswith("apt-mark hold"):
            self.holds.add("unbound")
            return 0, "", ""
        if c.startswith("apt-mark unhold"):
            self.holds.discard("unbound")
            return 0, "", ""
        if "systemctl show -p MainPID" in c:
            return 0, "4242", ""
        if "wc -c <" in c:
            return 0, "0", ""
        if "tail -c +" in c or "cat /var/log/apt/history.log" in c:
            return 0, self.hist, ""
        if "sha256sum" in c and "test -f" in c:
            p = c.split("test -f ")[1].split(" ")[0]
            return 0, self.pol.get(p, "absent"), ""
        if "find /var/lib/apt/lists" in c:
            return 0, "abc", ""
        if "dpkg --print-architecture" in c:
            return 0, "amd64", ""
        if "dpkg-query" in c:
            return 0, "", ""
        return 0, "", ""

    def hx(self, cmd, timeout=900):
        rc, out, err = self.sh(cmd, timeout)
        if rc:
            raise L.HostError(f"host command failed (exit {rc}): {cmd[:200]} :: {err}")
        return out

    def inventory(self):
        return dict(self.fam)

    def unbound_active(self):
        return not self.f.get("unit_dead")

    def dns(self, name, port=5335, host="127.0.0.1"):
        if self.f.get("dns_dead") and port == 5335:
            return None, 0
        if self.f.get("dns_servfail") and port == 5335:
            return 2, 0
        return 0, 2

    # ------------------------------------------------------------------ manager
    def preview_resp(self, kind):
        pk = [{"name": n, "from": v, "to": (v + f"+c7.{self.repo[0].split(chr(44))[0]}" if self.repo[0] else v), "rollback": {"available": self.rollback_avail()}} for n, v in sorted(self.fam.items()) if n in UPDATED]
        refusals, mref = [], []
        if kind == "update":
            if self.repo[0] == "3" and not self.f.get("extra_not_refused"):
                refusals.append("the plan would also install c7-extra-package (1.0); only the Unbound packages may change")
            if "unbound" in self.holds:
                refusals.append("unbound is on hold")
        if kind == "remove_config":
            if self.agh_dead or self.url != "http://127.0.0.1:3000":
                mref.append("AdGuard Home could not be read (AdGuardError), so it is not known whether it still uses this Unbound.")
            refusals.append("a non-loopback listener would remain" if self.fragment else "port 53 is held by AdGuard Home")
        if kind == "uninstall":
            if self.agh_up and any("5335" in u or "8535" in u for u in self.agh_up):
                mref.append("AdGuard Home uses this Unbound")
            if self.agh_dead or self.url != "http://127.0.0.1:3000":
                mref.append("AdGuard Home's upstreams could not be read")
            if not self.withdrawn:
                refusals.append("withdraw first")
        if kind == "release" and not self.withdrawn:
            refusals.append("still managed")
        return {"allowed": not refusals and not mref, "refusals": refusals, "manager_refusals": mref, "packages": pk, "hash": "h", "remove": ((list(UPDATED) + (["dns-root-data"] if self.f.get("plan_removes_extra") or self.f.get("dns_newly_installed") else [])) if kind == "uninstall" else None),
                "retained_packages": self.retained(kind),
                "_unused": ([] if self.f.get("no_retained_listed") else [{"name": n, "version": v, "why": "dependency"} for n, v in sorted(DEPS.items())]) if kind == "uninstall" else None,
                "package_rollback": "x"}

    def retained(self, kind):
        if kind != "uninstall":
            return None
        if self.f.get("no_retained_listed"):
            return []
        items = [{"name": n, "version": v, "why": "dependency"} for n, v in sorted(DEPS.items())]
        if self.f.get("plan_misses_a_dependency"):
            items = items[:1]
        if self.f.get("plan_wrong_retained_version"):
            items[0] = dict(items[0], version="0.0")
        if self.f.get("plan_overlap"):
            items.append({"name": "unbound", "version": "1.0", "why": "x"})
        return items

    def rollback_avail(self):
        return not (self.repo[0] == "2" and not self.repo[1])

    def call(self, method, path, body=None):
        if path == "/lifecycle" and method == "GET":
            return 200, {"available": True, "ended": self.ended, "preview": {"response": self.pv}}
        if path == "/lifecycle/preview":
            self.kind = body["kind"]
            self.pv = self.preview_resp(self.kind)
            return 200, {"preview": {"response": self.pv}}
        if path == "/lifecycle/check-updates":
            note = "refreshed" if body.get("refresh_index") else "not refreshed"
            return 200, {"check": {"note": note}, "facts": {"packages": [{"name": "unbound", "candidate": "1.0+c7.1"}]}}
        if path == "/lifecycle/withdraw":
            if self.f.get("withdraw_unconfirmed"):
                return 200, {"withdrawn": True, "withdrawal": {"confirmed": None}}
            self.withdrawn = True
            return 200, {"withdrawn": True, "withdrawal": {"confirmed": True}}
        if path == "/lifecycle/preview/cancel":
            return 200, {}
        if path == "/lifecycle/apply":
            self.n += 1
            self.cur = f"op{self.n}"
            self.run(self.kind)
            return 202, {"open_operation": {"id": self.cur}}
        if path.startswith("/lifecycle/operations/"):
            return 200, self.op.get(path.rsplit("/", 1)[1], {})
        raise AssertionError((method, path))

    def run(self, kind):
        rec = {"phase": "done", "outcome": None, "detail": ""}
        if kind == "update":
            t = self.repo[0]
            cmd = "Commandline: apt-get install --only-upgrade --no-remove -y unbound=1\n"
            if t == "1":
                self.fam = {n: (v + "+c7.1" if n in UPDATED else v) for n, v in dict(BASE, **DEPS).items()}
                rec["outcome"] = "done"
            elif t == "1,2" or t == "2":
                if self.rollback_avail():
                    rec.update(outcome="rolled_back", rollback={"revalidation": "the downgrade plan was checked again right before it ran"})
                else:
                    self.fam = {**self.fam, "unbound": self.fam["unbound"] + " [iF]"}
                    rec.update(outcome="failed", inventory={"changes": [{"name": "unbound", "from": "1.0+c7.0", "to": "1.0+c7.0 [iF]"}]})
            elif t == "5":
                rec.update(outcome="failed")
                self.fam = {**self.fam, "unbound": self.fam["unbound"] + " [iF]"}
            self.hist += cmd
            if self.f.get("no_outcome"):
                rec["outcome"] = None
        elif kind == "uninstall":
            if self.ended is False:
                gone = set(UPDATED) | ({"libevent-2.1-7t64"} if self.f.get("removes_dependency") else set()) | ({"dns-root-data"} if self.f.get("dns_newly_installed") or self.f.get("removes_dns_root") else set())
                self.hist += "Commandline: apt-get remove -y --no-install-recommends " + " ".join(sorted(gone)) + "\n"
                self.fam = {n: v for n, v in self.fam.items() if n not in gone}
                self.ended = True
                rec["outcome"] = None if self.f.get("no_outcome") else "done"
                bdir = f"/var/lib/adguard-admin-agent/unbound/backups/{self.cur}"
                if self.f.get("older_backup"):
                    older = "/var/lib/adguard-admin-agent/unbound/backups/op-earlier"
                    self.backup_files.update({f"{older}{p}": v for p, v in CONF.items()})   # a correct but OLDER backup exists; this operation's record names its own (empty) one
                elif not self.f.get("no_backup"):
                    self.backup_files.update({f"{bdir}{p}": (v if not self.f.get("backup_wrong_content") else "f" * 64) for p, v in CONF.items()})
                rec["backup_dir"] = "/var/lib/adguard-admin-agent/unbound/backups/op-earlier" if self.f.get("older_backup") else ("" if self.f.get("no_backup_dir") else bdir)
                rec["detail"] = "removed ...; Kept installed, as approved and unchanged in the inventory: " + ", ".join(f"{n} {v}" for n, v in sorted(DEPS.items())) + "." if not self.f.get("no_kept_evidence") else "removed ..."
        self.op[self.cur] = rec

    def agh_call(self, method, path, body=None):
        if self.agh_dead:
            raise OSError("Connection refused")
        if path == "/control/dns_info":
            return 200, {"upstream_dns": list(self.agh_up)}
        return 200, None

    def agh_set(self, ups):
        self.agh_up = list(ups)
        return True


_REAL_INSTALL_RECORD_PATH = None


def flaws_path(w):
    global _REAL_INSTALL_RECORD_PATH
    if _REAL_INSTALL_RECORD_PATH is None:
        _REAL_INSTALL_RECORD_PATH = L.h.install_record_path
    if w.f.get("old_path"):
        return lambda root=L.h.AGENT_STATE_ROOT: root + "/install.json"      # the first focused run's mistake
    return _REAL_INSTALL_RECORD_PATH


def run_steps(chosen=None, through_steps=False, **flaws):
    w = World(**flaws)
    L.R = L.h.Report()
    L.ok, L.E = L.R.ok, L.R.evidence
    L.FIX.clear()
    L.FIX["ok"] = True
    L.C7 = Path(tempfile.mkdtemp(dir=TMP))
    (L.C7 / "baseline.json").write_text(json.dumps({"policy": dict(w.pol, holds=""), "family": BASE, "updated": UPDATED, "inventory": BASE, "history_offset": 0}))
    L.sh, L.hx, L.call, L.agh, L.agh_set, L.dns = w.sh, w.hx, w.call, w.agh_call, w.agh_set, w.dns
    L.inventory, L.family_now = w.inventory, lambda: L.h.family_of(w.inventory())
    L.unbound_active, L.policy_hashes = w.unbound_active, lambda: dict(w.pol, holds="")
    L.sid = lambda: 1
    L.agh_url = lambda: w.url
    L.set_agh_url = lambda u: setattr(w, "url", u)

    def set_repo(tags, originals=True):
        w.repo = (tags, originals)
    L.set_repo = set_repo
    L.REPO = TMP / "repo"
    L.wait_phase = lambda op_id, phase, timeout=120: True
    orig_wait = L.h.wait_outcome
    L.h.wait_outcome = lambda read_op, timeout, clock=None, every=3.0, log=None: (lambda r: r if r and r.get("outcome") else None)(read_op())
    L.time.sleep = lambda s: None
    L.h.install_record_path = flaws_path(w)
    if through_steps:                                  # the real runner, with its summary line and exit status
        import contextlib
        import io
        buf = io.StringIO()
        code = None
        with contextlib.redirect_stdout(buf):
            try:
                L.steps(chosen, 30)
            except SystemExit as e:
                code = e.code
        L.h.wait_outcome = orig_wait
        return w, L.R, buf.getvalue(), code
    try:
        for fn in (chosen or L.STEPS):
            if w.f.get("agh_dead_before") and fn.__name__.startswith(w.f["agh_dead_before"]):
                w.agh_dead = True
            try:
                fn()
            except L.Skip:
                pass
            except L.HostError as exc:
                L.ok(False, f"{fn.__name__}: {exc}")
            except Exception as exc:  # noqa: BLE001  (what steps() does: a crash is a recorded FAIL)
                L.ok(False, f"{fn.__name__} crashed: {type(exc).__name__}: {exc}")
    finally:
        L.h.wait_outcome = orig_wait
    return w, L.R


class Steps(unittest.TestCase):
    def test_a_correct_world_passes_every_check(self):
        w, r = run_steps()
        self.assertEqual(r.failures, [], r.failures)
        self.assertGreaterEqual(r.passes, 45)

    def test_missing_operation_outcomes_cannot_pass(self):
        w, r = run_steps(no_outcome=True)
        self.assertTrue(any("must end with an outcome" in f for f in r.failures), r.failures)
        self.assertFalse(any("rollback restored" in f for f in r.failures if False))
        for needle in ("the update ended with the agent's outcome done",):
            self.assertTrue(any(needle in f or "outcome" in f for f in r.failures))

    def test_a_dead_resolver_is_not_healthy_even_if_the_unit_is_active(self):
        for flaw in ({"dns_dead": True}, {"dns_servfail": True}):
            w, r = run_steps(**flaw)
            self.assertTrue(any("answers a real query" in f for f in r.failures), (flaw, r.failures))

    def test_an_inactive_unit_fails(self):
        w, r = run_steps(unit_dead=True)
        self.assertTrue(r.failures)

    def test_a_failed_repair_fails_the_following_steps_instead_of_passing_them(self):
        w, r = run_steps(repair_fails=True)
        self.assertTrue(any("repaired" in f for f in r.failures), r.failures)
        self.assertTrue(any("not in its known clean state" in f for f in r.failures), r.failures)

    def test_a_rollback_that_is_actually_available_invalidates_the_no_rollback_case(self):
        w, r = run_steps(previous_downloadable=True)
        self.assertTrue(any("could not be fetched" in f or "apt must not be able to fetch" in f for f in r.failures), r.failures)

    def test_an_extra_package_that_is_not_installable_invalidates_the_dependency_case(self):
        w, r = run_steps(extra_not_installable=True)
        self.assertTrue(any("real apt must be able to install the extra package" in f for f in r.failures), r.failures)

    def test_an_extra_package_that_is_not_refused_fails(self):
        w, r = run_steps(extra_not_refused=True)
        self.assertTrue(any("extra" in f for f in r.failures), r.failures)

    def test_the_step_list_never_stops_adguard_home_and_leaves_it_reachable(self):
        src = (HERE / "c7_live.py").read_text()
        self.assertNotIn("systemctl stop c5-agh", src)
        w, r = run_steps()
        self.assertEqual(w.url, "http://127.0.0.1:3000")
        self.assertFalse(w.agh_dead)

    def test_a_dead_adguard_home_fails_the_steps_that_need_it_instead_of_running_them(self):
        w, r = run_steps(agh_dead_before="step8")
        self.assertTrue(any("AdGuard Home must be running and readable" in f for f in r.failures), r.failures)
        self.assertFalse(any("crashed" in f for f in r.failures), r.failures)      # recorded as a prerequisite failure, not as a crash

    def test_dns_root_data_is_checked_but_never_part_of_the_plan(self):
        w, r = run_steps()
        self.assertEqual(r.failures, [])
        self.assertIn("dns-root-data", w.fam)
        self.assertEqual(w.fam["dns-root-data"], BASE["dns-root-data"])      # checked: still there, clean, unchanged
        self.assertNotIn("dns-root-data", UPDATED)
        self.assertEqual(L.updated_names(), UPDATED)

    def test_the_focused_uninstall_run_passes_in_a_correct_world_and_keeps_the_dependencies(self):
        w, r = run_steps(chosen=L.UNINSTALL_STEPS)
        self.assertEqual(r.failures, [], r.failures)
        self.assertGreaterEqual(r.passes, 30)
        self.assertIn("libevent-2.1-7t64", w.fam)
        self.assertIn("libhiredis1.1.0", w.fam)
        self.assertNotIn("unbound", w.fam)

    def test_an_unexpected_plan_is_never_applied(self):
        for flaw, needle in (("plan_removes_extra", "removal list must be exactly"), ("plan_misses_a_dependency", "must list every recorded dependency"),
                             ("plan_wrong_retained_version", "listed with the version installed now"), ("plan_overlap", "both removed and retained")):
            w, r, out, code = self._focused(**{flaw: True})
            self.assertTrue(any(needle in f for f in r.failures), (flaw, r.failures))
            self.assertFalse(w.ended, flaw)
            self.assertIn("unbound", w.fam, flaw)
            self.assertEqual(code, 1, flaw)

    def test_dns_root_data_is_judged_by_installation_record_ownership(self):
        # newly installed by the agent (the real runner's record): eligible for removal, and its removal passes
        w, r, out, code = self._focused(dns_newly_installed=True)
        self.assertEqual(r.failures, [], r.failures)
        self.assertEqual(code, 0)
        self.assertNotIn("dns-root-data", w.fam)
        self.assertIn("installed by the agent (installation record) and is removed", out)
        # pre-existing: it must remain unchanged, and that passes
        w, r, out, code = self._focused()
        self.assertEqual(r.failures, [], r.failures)
        self.assertIn("dns-root-data", w.fam)
        self.assertIn("pre-existing or not recorded) and is unchanged", out)
        # pre-existing but removed anyway: a recorded failure
        w, r, out, code = self._focused(removes_dns_root=True)
        self.assertTrue(any("dns-root-data was on the host before the installation" in f for f in r.failures), r.failures)
        self.assertEqual(code, 1)

    def test_the_focused_uninstall_run_fails_for_each_wrong_outcome(self):
        cases = {"removes_dependency": "exactly the recorded Unbound packages were removed",
                 "no_retained_listed": "must list every recorded dependency",
                 "no_kept_evidence": "evidence lists the dependencies that stayed",
                 "record_without_deps": "would not exercise the corrected case",
                 "no_backup": "configuration backup",
                 "listener_after": "nothing listens on the managed Unbound's port 5335",
                 "service_after": "service is not active after the uninstall",
                 "no_outcome": "must end with an outcome"}
        for flaw, needle in cases.items():
            w, r = run_steps(chosen=L.UNINSTALL_STEPS, **{flaw: True})
            self.assertTrue(any(needle in f for f in r.failures), (flaw, r.failures))

    def _focused(self, **flaw):
        w, r, out, code = run_steps(chosen=L.UNINSTALL_STEPS, through_steps=True, **flaw)
        return w, r, out, code

    def test_the_old_wrong_state_path_is_a_recorded_failure_that_prevents_the_uninstall(self):
        w, r, out, code = self._focused(old_path=True)
        self.assertTrue(any("installation record" in f for f in r.failures), r.failures)
        self.assertFalse(w.ended)
        self.assertIn("unbound", w.fam)
        self.assertIn("RESULT:", out)
        self.assertEqual(code, 1)

    def test_a_missing_installation_record_fails_before_any_mutation_and_the_run_still_summarises(self):
        w, r, out, code = self._focused(record_missing=True)
        self.assertTrue(any("installation record" in f and "empty or missing" in f for f in r.failures), r.failures)
        self.assertFalse(w.ended)
        self.assertIn("unbound", w.fam)
        self.assertIn("step11_never_touched", out)           # the later step still ran
        self.assertIn("RESULT:", out)
        self.assertEqual(code, 1)

    def test_a_backup_that_is_not_this_operations_own_is_never_accepted(self):
        for flaw in ("no_backup", "no_backup_dir", "older_backup", "backup_wrong_content"):
            w, r, out, code = self._focused(**{flaw: True})
            self.assertTrue(any("backup of THIS operation" in f for f in r.failures), (flaw, r.failures))
            self.assertEqual(code, 1, flaw)

    def test_a_failed_host_command_is_a_recorded_failure_and_the_uninstall_is_not_started(self):
        w, r, out, code = self._focused(sha_fails=True)
        self.assertTrue(any("host command failed" in f for f in r.failures), r.failures)
        self.assertFalse(w.ended)
        self.assertIn("unbound", w.fam)
        self.assertIn("RESULT:", out)
        self.assertEqual(code, 1)

    def test_without_a_confirmed_withdrawal_the_uninstall_is_not_attempted(self):
        w, r, out, code = self._focused(withdraw_unconfirmed=True)
        self.assertTrue(any("withdrawal must have been requested and confirmed" in f for f in r.failures), r.failures)
        self.assertFalse(w.ended)

    def test_the_correct_focused_run_exits_zero_with_a_summary(self):
        w, r, out, code = self._focused()
        self.assertEqual(r.failures, [], r.failures)
        self.assertEqual(code, 0)
        self.assertIn("RESULT:", out)
        self.assertTrue(w.ended)

    def test_the_local_repository_holding_the_installed_version_is_caught(self):
        w, r = run_steps(local_in_repo=True)
        self.assertTrue(any("does not hold the installed version" in f for f in r.failures), r.failures)


if __name__ == "__main__":
    unittest.main()
