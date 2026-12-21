"""Flow tests of the corrected c8_run phases against a fake manager and a fake guest: GAP-2 with the qualified C3 payloads, and the C7-judged uninstall with its hard gates.
No network, no sleeping; every patch is undone after each test."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
os.environ.setdefault("C8_DIR", tempfile.mkdtemp())
import c8_lib as L  # noqa: E402
import c8_run as R  # noqa: E402

REFUSAL = "AdGuard Admin does not manage an Unbound on this server. Updates, release and uninstall are offered for an installation AdGuard Admin made."
SNAP = {"service": "MainPID=7 ActiveEnterTimestamp=t", "tree": "t", "dot_serial": "serial=1", "listeners": "l", "resolv": "r", "dpkg_log": "100"}


class Host:
    """Fake guest for GAP-2: the fragment exists only between adopt/apply and adopt/release."""
    def __init__(self, flaws=()):
        self.frag, self.flaws, self.snap, self.view_hist = False, set(flaws), dict(SNAP), []

    def hx(self, cmd, **k):
        if "unbound-checkconf -o msg-cache-size" in cmd:
            return "67108864" if self.frag else "4194304"
        if "test -e" in cmd:
            return "yes" if self.frag else ""
        if "is-active" in cmd:
            return "active"
        if cmd.startswith("cat /var/lib/adguard-admin-agent/unbound/adopt.json"):
            hist = [{"action": "adopt", "result": "ok"}] + ([{"action": "release", "result": "ok"}] if "agent_released" in self.flaws else [])
            return json.dumps({"state": "adopted_fragment", "attempt_id": "a" * 32, "history": hist})
        return ""

    def asnap(self):
        s = dict(self.snap)
        if "host_changes" in self.flaws:
            s["tree"] = "CHANGED"
        return s


class FakeApi:
    def __init__(self, host, flaws=()):
        self.h, self.flaws, self.calls = host, set(flaws), []

    def get(self, p, **k):
        self.calls.append(("GET", p))
        if p.endswith("/unbound/adopt"):
            return 200, {"state": "discovered_unmanaged", "available": True, "capability": {"listed": True}, "history": list(self.h.view_hist)}
        if p.endswith("/lifecycle"):
            return 200, {"available": False, "refusal": "not_managed"}
        return 200, {}

    def post(self, p, body=None, **k):
        self.calls.append(("POST", p, body))
        if "/lifecycle/" in p:
            if "lifecycle_accepts" in self.flaws and p.endswith("/preview") and (body or {}).get("kind") == "uninstall":
                return 200, {"preview": {}}
            return 409, {"detail": REFUSAL}
        if p.endswith("/adopt/preview"):
            ov = (body or {}).get("override")
            refusals = [] if ov == {"prefetch": True} else ["prefetch conflicts with the operator value"]
            return 200, {"preview": {"response": {"refusals": refusals, "preview_hash": "h", "fragment": "server:\n  msg-cache-size: 64m\n"}}}
        if p.endswith("/adopt/apply"):
            self.h.frag = True
            return 200, {"state": "adopted_fragment", "result": {"problems": []}, "record": {"backup": {"path": "/x"}}}
        if p.endswith("/adopt/release"):
            self.rel = getattr(self, "rel", 0) + 1
            lock = "The agent refused: another Unbound action is already running"
            refuse = (("release_429_once" in self.flaws and self.rel == 1) or any(f in self.flaws for f in (
                "release_429_always", "release_429_host_changed", "release_429_fragment_gone", "agent_released", "release_429_no_history")))
            if refuse:
                if "release_429_no_history" not in self.flaws:
                    self.h.view_hist.append({"action": "release", "result": "refused", "detail": "another Unbound action is already running"})
                if "release_429_host_changed" in self.flaws:
                    self.h.flaws.add("host_changes")
                if "release_429_fragment_gone" in self.flaws:
                    self.h.frag = False
                return 409, {"detail": lock}
            if "release_unknown" in self.flaws:
                self.h.view_hist.append({"action": "release", "result": "unknown", "detail": "the agent did not answer"})
                return 409, {"detail": "The agent did not answer and its outcome could not be confirmed. Nothing is assumed: check the status on this page."}
            if "release_other_409" in self.flaws:
                return 409, {"detail": "The agent refused: something else"}
            if "release_broken" in self.flaws:
                return 500, {}
            self.h.frag = False
            return 200, {"state": "discovered_unmanaged"}
        return 200, {}


class Gap2(unittest.TestCase):
    def run_gap2(self, flaws=(), db=("adopted_fragment", 0)):
        R.RESULTS.clear()
        h = Host(flaws); api = FakeApi(h, flaws)
        with mock.patch.object(R, "state", lambda: {"server_id": 1, "gap2_before": dict(SNAP)}), mock.patch.object(R, "api", lambda: api), \
                mock.patch.object(R, "hx", h.hx), mock.patch.object(R, "asnap", h.asnap), mock.patch.object(R, "dns_ok", lambda *a, **k: True), \
                mock.patch.object(R, "server_db_state", lambda: db), mock.patch.object(R.time, "sleep", lambda s: self.sleeps.append(s)):
            self.sleeps = []
            try:
                R.gap2()
            except R.HostError:
                pass                                   # a failed mandatory precondition stops the phase before the next change
        return [m for c, m in R.RESULTS if not c], len(R.RESULTS), api

    def test_correct_behaviour_passes_with_the_c3_payloads(self):
        fails, n, api = self.run_gap2()
        self.assertEqual(fails, [], fails); self.assertGreaterEqual(n, L.MIN_CHECKS["gap2"])
        bodies = [c[2] for c in api.calls if c[0] == "POST" and c[1].endswith("/adopt/preview")]
        self.assertEqual(bodies[0], {"level": "fragment", "options": {"msg-cache-size": "64m", "hide-version": "yes", "prefetch": "yes"}, "override": {}})
        self.assertEqual(bodies[1]["override"], {"prefetch": True})
        self.assertIn(("POST", "/api/servers/1/unbound/adopt/release", {"remove_fragment": True}), api.calls)

    def test_a_lifecycle_action_that_is_accepted_fails(self):
        self.assertTrue(any("expected HTTP 409" in f for f in self.run_gap2(flaws=("lifecycle_accepts",))[0]))

    def test_a_broken_c3_release_fails(self):
        self.assertTrue(any("C3 release" in f for f in self.run_gap2(flaws=("release_broken",))[0]))

    def test_a_host_change_fails(self):
        self.assertTrue(self.run_gap2(flaws=("host_changes",))[0])

    def test_wrong_manager_state_fails(self):
        self.assertTrue(any("adopted_fragment" in f for f in self.run_gap2(db=("adopted_fragment", 1))[0]))

    # ---- run 50778976630: the agent refused the release with 429 (its lock was held); one more explicit request only when the first is PROVEN not to have started
    def releases(self, api):
        return [c for c in api.calls if c[0] == "POST" and c[1].endswith("/adopt/release")]

    def test_a_refused_release_is_sent_once_more_after_the_wait_and_then_passes(self):
        fails, n, api = self.run_gap2(flaws=("release_429_once",))
        self.assertEqual(fails, [], fails); self.assertEqual(len(self.releases(api)), 2)
        self.assertIn(L.RELEASE_WAIT_S, self.sleeps); self.assertGreater(L.RELEASE_WAIT_S, 30)             # longer than one convergence interval

    def test_the_second_release_is_the_last_whatever_it_answers(self):
        fails, n, api = self.run_gap2(flaws=("release_429_always",))
        self.assertEqual(len(self.releases(api)), 2)                                                        # never a third
        self.assertTrue(any("C3 release" in f for f in fails), fails)                                        # and the unchanged criterion still fails

    def test_nothing_that_may_have_run_or_changed_is_ever_sent_again(self):
        for flaw in ("release_unknown", "release_broken", "release_other_409", "release_429_host_changed", "release_429_fragment_gone", "agent_released", "release_429_no_history"):
            with self.subTest(flaw=flaw):
                fails, n, api = self.run_gap2(flaws=(flaw,))
                self.assertEqual(len(self.releases(api)), 1, flaw)
                self.assertTrue(any("C3 release" in f for f in fails), (flaw, fails))
                self.assertNotIn(L.RELEASE_WAIT_S, self.sleeps, flaw)

    def test_the_proof_needs_every_condition(self):
        body = {"detail": "The agent refused: another Unbound action is already running"}
        view = {"history": [{"action": "release", "result": "refused", "detail": "another Unbound action is already running"}]}
        rec = {"state": "adopted_fragment", "history": [{"action": "adopt"}]}
        good = lambda **k: L.release_not_started(*[k.get(x, d) for x, d in (("code", 409), ("body", body), ("view", view), ("rec", rec), ("same", True), ("frag", True), ("db", ("adopted_fragment", 0)))])  # noqa: E731
        self.assertTrue(good()[0])
        for k, v in (("code", 500), ("code", None), ("body", {"detail": "timeout"}), ("view", {"history": []}), ("rec", {"state": "released"}), ("rec", {"state": "adopted_fragment", "history": [{"action": "release"}]}),
                     ("same", False), ("frag", False), ("db", ("discovered_unmanaged", 0))):
            self.assertFalse(good(**{k: v})[0], (k, v))



class Guest:
    """Fake guest for the uninstall: a mutable package inventory, the installation record, apt history and configuration checksums."""
    REC = {"installed": ["libevent-2.1-7t64", "libhiredis1.1.0", "unbound", "dns-root-data", "libunbound8", "unbound-anchor"], "preexisting": []}
    START = {"libevent-2.1-7t64": "2.1", "libhiredis1.1.0": "1.2", "unbound": "1.19", "dns-root-data": "2024", "libunbound8": "1.19", "unbound-anchor": "1.19", "curl": "8"}
    CONF = "a" * 64

    def __init__(self, remove_extra=(), keep=(), history_extra=""):
        self.inv, self.removed, self.hist = dict(self.START), [], ""
        self.remove_extra, self.keep, self.history_extra = list(remove_extra), list(keep), history_extra
        self.op = "op1"

    def applied(self, names):
        for n in list(names) + self.remove_extra:
            self.inv.pop(n, None)
        self.removed = list(names)
        self.hist = "Commandline: apt-get remove -y " + " ".join(sorted(names)) + "\n" + self.history_extra

    def hx(self, cmd, **k):
        if "print-architecture" in cmd:
            return "amd64"
        if "${binary:Package}" in cmd:
            return "\n".join(f"{n}\t{v}\tii " for n, v in self.inv.items())
        if cmd.startswith("cat ") and "install.json" in cmd:
            return json.dumps(self.REC)
        if cmd.startswith("ls "):
            return "/etc/unbound/unbound.conf"
        if cmd.startswith("sha256sum /etc/unbound") or ("sha256sum /var/lib" not in cmd and cmd.startswith("sha256sum") and "backups" not in cmd):
            return f"{self.CONF}  /etc/unbound/unbound.conf"
        if "backups" in cmd:
            return self.CONF
        if "Status-Abbrev" in cmd:
            return "rc " if any(n in cmd for n in self.removed) else "ii "
        if "stat -c" in cmd:
            return "10"
        if "tail -c" in cmd:
            return self.hist
        if "is-active" in cmd:
            return "inactive"
        return ""


class UninstallGate(unittest.TestCase):
    EXP_REMOVE = ["dns-root-data", "libunbound8", "unbound", "unbound-anchor"]
    EXP_KEEP = ["libevent-2.1-7t64", "libhiredis1.1.0"]

    def run_uninstall(self, remove, retained, guest=None, outcome="done"):
        R.RESULTS.clear(); g = guest or Guest(); applied = []
        op_backup = "/var/lib/adguard-admin-agent/unbound/backups/op1"

        class A:
            def get(s, p, **k):
                if "/operations/" in p:
                    return 200, {"outcome": outcome, "detail": "Kept installed: libevent-2.1-7t64 libhiredis1.1.0", "backup_dir": op_backup}
                return 200, {"withdrawn": True, "ended": True}

            def post(s, p, body=None, **k):
                if p.endswith("/withdraw"):
                    return 200, {}
                if p.endswith("/preview"):
                    return 200, {"preview": {"response": {"allowed": True, "remove": remove, "retained_packages": [{"name": n, "version": g.START.get(n, "")} for n in retained], "hash": "h", "refusals": []}}}
                if p.endswith("/apply"):
                    applied.append(p); g.applied(remove); return 202, {"open_operation": {"id": "op1"}}
                return 200, {}
        st = {"server_id": 1, "agh_before": {"upstreams": []}, "chain_off": 0}
        with mock.patch.object(R, "state", lambda: st), mock.patch.object(R, "api", lambda: A()), mock.patch.object(R, "hx", g.hx), \
                mock.patch.object(R, "wait", lambda pred, seconds, every=5: pred() or None), mock.patch.object(R, "dns_ok", lambda *a, **k: True), \
                mock.patch.object(R, "agh_config_facts", lambda: {"upstreams": [], "rewrites": [], "resolv": "r"}), mock.patch.object(R, "listeners", lambda p: [] if g.removed else [f"tcp LISTEN 0 256 127.0.0.1:{p} 0.0.0.0:*"]), \
                mock.patch.object(R.time, "sleep", lambda s: None):
            try:
                R.chain_uninstall()
            except R.HostError:
                pass
        return applied, [m for c, m in R.RESULTS if not c], g

    def test_the_expected_plan_is_applied_and_every_check_passes(self):
        applied, fails, _ = self.run_uninstall(self.EXP_REMOVE, self.EXP_KEEP)
        self.assertEqual(len(applied), 1); self.assertEqual(fails, [], fails)
        self.assertGreaterEqual(len(R.RESULTS), L.MIN_CHECKS["chain-uninstall"])

    def test_an_unexpected_removal_list_is_never_applied(self):
        applied, fails, _ = self.run_uninstall(["unbound", "libunbound8", "unbound-anchor"], self.EXP_KEEP)
        self.assertEqual(applied, []); self.assertTrue(any("removal list is exactly" in f for f in fails), fails)

    def test_a_missing_retained_dependency_is_never_applied(self):
        applied, fails, _ = self.run_uninstall(self.EXP_REMOVE, ["libevent-2.1-7t64"])
        self.assertEqual(applied, []); self.assertTrue(any("every recorded dependency" in f for f in fails), fails)

    def test_a_dependency_in_the_removal_list_is_never_applied(self):
        applied, fails, _ = self.run_uninstall(self.EXP_REMOVE + ["libevent-2.1-7t64"], self.EXP_KEEP)
        self.assertEqual(applied, []); self.assertTrue(fails)

    def test_a_wrong_retained_version_is_never_applied(self):
        R.RESULTS.clear()
        g = Guest(); g.START = dict(g.START, **{"libhiredis1.1.0": "9.9"})            # the preview lists the version table above, the host has another
        g2 = Guest(); g2.inv["libhiredis1.1.0"] = "0.0"
        applied, fails, _ = self.run_uninstall(self.EXP_REMOVE, self.EXP_KEEP, guest=g2)
        self.assertEqual(applied, []); self.assertTrue(any("retained dependencies are listed with the versions" in f for f in fails), fails)

    def test_an_extra_package_removed_by_the_host_fails(self):
        applied, fails, _ = self.run_uninstall(self.EXP_REMOVE, self.EXP_KEEP, guest=Guest(remove_extra=["curl"]))
        self.assertEqual(len(applied), 1); self.assertTrue(any("nothing else changed" in f or "dependencies or pre-existing" in f or "changed" in f for f in fails), fails)

    def test_a_removed_dependency_fails(self):
        _, fails, _ = self.run_uninstall(self.EXP_REMOVE, self.EXP_KEEP, guest=Guest(remove_extra=["libhiredis1.1.0"]))
        self.assertTrue(fails)

    def test_an_autoremove_in_history_fails(self):
        _, fails, _ = self.run_uninstall(self.EXP_REMOVE, self.EXP_KEEP, guest=Guest(history_extra="Commandline: apt-get autoremove -y\n"))
        self.assertTrue(any("exactly one remove" in f or "apt transaction" in f for f in fails), fails)

    def test_no_outcome_is_not_done(self):
        _, fails, _ = self.run_uninstall(self.EXP_REMOVE, self.EXP_KEEP, outcome="")
        self.assertTrue(fails)

    def test_the_c7_removed_state_rc_is_accepted(self):
        _, fails, g = self.run_uninstall(self.EXP_REMOVE, self.EXP_KEEP)
        self.assertEqual(fails, [])
        self.assertEqual(g.hx("dpkg-query -W -f '${db:Status-Abbrev}' unbound"), "rc ")


if __name__ == "__main__":
    unittest.main()
