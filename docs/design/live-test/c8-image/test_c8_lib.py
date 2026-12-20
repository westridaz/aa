"""Unit tests of the C8 judges and of the GAP-2 and uninstall-gate logic of c8_run.py against a fake manager and a fake guest (no network, no sleeping)."""
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
os.environ.setdefault("C8_DIR", tempfile.mkdtemp())
import c8_lib as L  # noqa: E402
import c8_run as R  # noqa: E402


class Judges(unittest.TestCase):
    def test_additive_schema(self):
        old = {"t": {"id": {"type": "INTEGER", "notnull": True, "default": None, "pk": True}, "a": {"type": "TEXT", "notnull": False, "default": None, "pk": False}}}
        new = {"t": dict(old["t"], b={"type": "JSON", "notnull": False, "default": None, "pk": False}), "u": {}}
        self.assertTrue(L.judge_additive(old, new)[0])
        self.assertFalse(L.judge_additive(old, {"t": {"id": old["t"]["id"]}})[0])                       # a column removed
        self.assertFalse(L.judge_additive(old, {})[0])                                                  # a table removed
        self.assertFalse(L.judge_additive(old, {"t": dict(old["t"], a=dict(old["t"]["a"], type="INTEGER"))})[0])
        self.assertFalse(L.judge_additive(old, {"t": dict(old["t"], b={"type": "TEXT", "notnull": True, "default": None, "pk": False})})[0])

    def test_rows_and_seed(self):
        with tempfile.TemporaryDirectory() as d:
            db = f"{d}/x.db"
            c = sqlite3.connect(db); c.execute("create table zone(id integer primary key, name text, last_seen text)"); c.executemany("insert into zone values(?,?,?)", [(1, "a", "x"), (2, "b", "y")]); c.commit(); c.close()
            sch = L.schema_of(db); fp = L.row_fingerprints(db, sch)
            self.assertEqual(fp["zone"]["rows"], 2)
            self.assertTrue(L.judge_seed_present(fp, {"zone": 2})[0]); self.assertFalse(L.judge_seed_present(fp, {"zone": 3})[0])
            self.assertTrue(L.judge_seed_present(fp, {"zone": 2})[0] and L.integrity(db)[0])
            c = sqlite3.connect(db); c.execute("update zone set last_seen='z'"); c.commit(); c.close()    # a volatile column is not part of the claim
            self.assertTrue(L.judge_rows_preserved(fp, L.row_fingerprints(db, sch))[0])
            c = sqlite3.connect(db); c.execute("update zone set name='changed' where id=1"); c.commit(); c.close()
            self.assertFalse(L.judge_rows_preserved(fp, L.row_fingerprints(db, sch))[0])
            c = sqlite3.connect(db); c.execute("delete from zone where id=2"); c.commit(); c.close()
            self.assertFalse(L.judge_seed_present(L.row_fingerprints(db, sch), {"zone": 2})[0])

    def test_snapshot_reads_the_wal(self):
        with tempfile.TemporaryDirectory() as d:
            db = f"{d}/w.db"
            c = sqlite3.connect(db); c.execute("pragma journal_mode=wal"); c.execute("create table t(a)"); c.execute("insert into t values(1)"); c.commit()   # still in the -wal file
            sha = L.snapshot(db, f"{d}/copy.db"); c.close()
            self.assertEqual(len(sha), 64)
            self.assertEqual(sqlite3.connect(f"{d}/copy.db").execute("select count(*) from t").fetchone()[0], 1)

    def test_refusal_and_loopback_judges(self):
        b = {"x": 1}
        self.assertTrue(L.judge_refused(409, {"detail": "AdGuard Admin does not manage an Unbound on this server."}, host_before=b, host_after=b)[0])
        self.assertFalse(L.judge_refused(200, {}, host_before=b, host_after=b)[0])
        self.assertFalse(L.judge_refused(409, {"detail": "something else"}, host_before=b, host_after=b)[0])
        self.assertFalse(L.judge_refused(409, {"detail": "does not manage"}, host_before=b, host_after={"x": 2})[0])
        self.assertTrue(L.judge_loopback_only(["tcp LISTEN 0 4096 127.0.0.1:5335 0.0.0.0:*", "tcp LISTEN 0 4096 [::1]:5335 [::]:*"], 5335)[0])
        self.assertFalse(L.judge_loopback_only(["tcp LISTEN 0 4096 0.0.0.0:5335 0.0.0.0:*"], 5335)[0])
        self.assertFalse(L.judge_loopback_only([], 5335)[0])


class FakeApi:
    """A manager that answers the way a NON-managed (adopted) host does, with switches for the flaws the run must catch."""
    def __init__(self, flaws=()):
        self.flaws, self.calls = set(flaws), []

    def get(self, p, **k):
        self.calls.append(("GET", p))
        if p.endswith("/unbound/adopt"):
            return 200, {"state": "discovered_unmanaged"}
        if p.endswith("/lifecycle"):
            return 200, {"available": False, "refusal": "not_managed"}
        return 200, {}

    def post(self, p, body=None, **k):
        self.calls.append(("POST", p, body))
        if "/lifecycle/" in p:
            if "lifecycle_accepts" in self.flaws and p.endswith("/preview") and body.get("kind") == "uninstall":
                return 200, {"preview": {}}
            return 409, {"detail": "AdGuard Admin does not manage an Unbound on this server. Updates, release and uninstall are offered for an installation AdGuard Admin made."}
        if p.endswith("/adopt/preview"):
            return 200, {"preview": {"response": {"refusals": [], "preview_hash": "h"}}}
        if p.endswith("/adopt/apply"):
            return 200, {"state": "adopted_fragment"}
        if p.endswith("/adopt/release"):
            return (500, {}) if "release_broken" in self.flaws else (200, {"state": "discovered_unmanaged"})
        return 200, {}


class Gap2(unittest.TestCase):
    def run_gap2(self, flaws=(), host_flaws=()):
        R.RESULTS.clear()
        snap = {"tree": "t", "service": "s", "listeners": "l", "family": {"unbound": "1 ii"}, "apt": "a", "resolv": "r"}
        calls = {"n": 0}

        def tree():
            calls["n"] += 1
            return dict(snap, tree="CHANGED") if ("host_changes" in host_flaws and calls["n"] > 9) else dict(snap)
        R.state = lambda: {"server_id": 1, "gap2_before": dict(snap)}
        R.api = lambda: FakeApi(flaws)
        R.tree_snapshot = tree
        R.hx = lambda cmd, **k: "active" if "is-active" in cmd else ""
        R.dns_ok = lambda port=53, name="example.com": True
        R.time.sleep = lambda s: None
        R.gap2()
        return [m for c, m in R.RESULTS if not c], len(R.RESULTS)

    def test_correct_behaviour_passes_everything(self):
        fails, n = self.run_gap2()
        self.assertEqual(fails, [], fails); self.assertGreaterEqual(n, 15)

    def test_a_lifecycle_action_that_is_accepted_fails(self):
        fails, _ = self.run_gap2(flaws=("lifecycle_accepts",))
        self.assertTrue(any("expected HTTP 409" in f for f in fails), fails)

    def test_a_broken_c3_release_fails(self):
        fails, _ = self.run_gap2(flaws=("release_broken",))
        self.assertTrue(any("adoption release works" in f for f in fails), fails)

    def test_a_host_change_during_refusals_fails(self):
        fails, _ = self.run_gap2(host_flaws=("host_changes",))
        self.assertTrue(fails)


class UninstallGate(unittest.TestCase):
    """chain_uninstall must never apply an unexpected plan."""
    REC = '{"installed": ["libevent-2.1-7t64", "libhiredis1.1.0", "unbound", "dns-root-data", "libunbound8", "unbound-anchor"], "preexisting": []}'
    FAM = {"libevent-2.1-7t64": "2.1 ii", "libhiredis1.1.0": "1.2 ii", "unbound": "1.19 ii", "dns-root-data": "2024 ii", "libunbound8": "1.19 ii", "unbound-anchor": "1.19 ii"}

    def run_uninstall(self, remove, retained):
        R.RESULTS.clear()
        applied = []

        class A:
            def get(s, p, **k):
                return 200, {"withdrawn": True}

            def post(s, p, body=None, **k):
                if p.endswith("/withdraw"):
                    return 200, {}
                if p.endswith("/preview"):
                    return 200, {"preview": {"response": {"allowed": True, "remove": remove, "retained_packages": [{"name": n} for n in retained], "hash": "h", "refusals": []}}}
                applied.append(p); return 409, {}
        R.state = lambda: {"server_id": 1, "agh_before": {"upstreams": []}}
        R.api = lambda: A()
        R.family = lambda: dict(self.FAM)
        R.hx = lambda cmd, **k: self.REC if "install.json" in cmd else ("/etc/unbound/unbound.conf" if cmd.startswith("ls ") else "")
        R.time.sleep = lambda s: None
        R.wait = lambda pred, seconds, every=5, label="": pred() or None      # one look, no waiting
        R.agh_config_facts = lambda: {"upstreams": [], "rewrites": [], "resolv": "r"}
        R.dns_ok = lambda port=53, name="example.com": True
        try:
            R.chain_uninstall()
        except R.HostError:
            pass
        return applied, [m for c, m in R.RESULTS if not c]

    def test_an_unexpected_removal_list_is_never_applied(self):
        applied, fails = self.run_uninstall(["unbound", "libunbound8", "unbound-anchor"], ["libevent-2.1-7t64", "libhiredis1.1.0"])   # dns-root-data missing from the plan
        self.assertEqual(applied, []); self.assertTrue(any("removal list is exactly" in f for f in fails), fails)

    def test_a_missing_retained_dependency_is_never_applied(self):
        applied, fails = self.run_uninstall(["dns-root-data", "libunbound8", "unbound", "unbound-anchor"], ["libevent-2.1-7t64"])
        self.assertEqual(applied, []); self.assertTrue(any("recorded dependency" in f for f in fails), fails)

    def test_a_dependency_in_the_removal_list_is_never_applied(self):
        applied, fails = self.run_uninstall(["dns-root-data", "libunbound8", "unbound", "unbound-anchor", "libevent-2.1-7t64"], ["libevent-2.1-7t64", "libhiredis1.1.0"])
        self.assertEqual(applied, []); self.assertTrue(fails)

    def test_the_expected_plan_reaches_apply(self):
        applied, _ = self.run_uninstall(["dns-root-data", "libunbound8", "unbound", "unbound-anchor"], ["libevent-2.1-7t64", "libhiredis1.1.0"])
        self.assertEqual(len(applied), 1)


if __name__ == "__main__":
    unittest.main()
