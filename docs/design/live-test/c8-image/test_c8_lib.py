"""Unit tests of the C8 judges (the phase flows are tested in test_c8_flows.py)."""
import json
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


class PreviewSummary(unittest.TestCase):
    GOOD = {"state": "discovered_unmanaged", "preview": {"request": {"level": "fragment"}, "response": {
        "level": "fragment", "refusals": [], "fragment": "# m\nserver:\n    msg-cache-size: 64m\n", "preview_hash": "a" * 64, "fragment_sha256": "b" * 64,
        "options": [{"name": "msg-cache-size", "requested": "64m", "current": "", "status": "new", "reason": ""}], "notes": [], "included_by": ["x"]}}}

    def test_successful_refused_and_malformed_responses(self):
        d = L.summarize_preview(200, self.GOOD)
        self.assertTrue(d["refusals_equal_empty_list"] and d["fragment_contains_msg_cache_size_64m"]); self.assertEqual(d["preview_hash"], "a" * 64)
        refused = {"preview": {"response": {**self.GOOD["preview"]["response"], "refusals": ["prefetch: conflicts"], "fragment": ""}}}
        d = L.summarize_preview(200, refused); self.assertEqual(d["refusals"], ["prefetch: conflicts"]); self.assertFalse(d["refusals_equal_empty_list"]); self.assertFalse(d["fragment_contains_msg_cache_size_64m"])
        for bad in (None, [], "x", {}, {"preview": None}, {"preview": []}, {"preview": {"response": None}}, {"preview": {"response": []}},
                    {"preview": {"response": {"refusals": None, "fragment": None, "options": None}}}, {"preview": {"response": {"refusals": "no", "fragment": 3, "options": [1, 2]}}},
                    {"detail": "agent said no"}, {"raw": "<html>"}):
            d = L.summarize_preview(409, bad); json.dumps(d, default=str); self.assertEqual(d["http_status"], 409)
        self.assertEqual(L.summarize_preview(200, {"preview": {"response": {"refusals": None}}})["refusals"], "None")
        self.assertEqual(L.summarize_preview(409, {"detail": "agent said no"})["error_body"], {"detail": "agent said no"})
        # nothing the checks judge can be hidden: a null fragment and a wrong-typed refusals list are reported as such
        d = L.summarize_preview(200, {"preview": {"response": {"refusals": None, "fragment": None}}}); self.assertEqual((d["refusals_type"], d["fragment_type"]), ("NoneType", "NoneType"))


class RowsPreserved(unittest.TestCase):
    def mk(self, managed_state, name="n"):
        import sqlite3
        import tempfile
        p = tempfile.mktemp(suffix=".db"); c = sqlite3.connect(p)
        c.execute("create table server (id integer primary key, name text, url text, managed_state text)")
        c.execute("insert into server values (1, ?, 'http://x', ?)", (name, managed_state)); c.commit(); c.close()
        return p, {"server": ["id", "name", "url", "managed_state"]}

    def test_managed_state_is_ownership_information_and_is_compared(self):
        a, sch = self.mk('{"k": 1}'); b, _ = self.mk('{"k": 2}')
        fa = L.row_fingerprints(a, sch)
        self.assertIn("managed_state", fa["server"]["columns"])
        ok, why = L.judge_rows_preserved(fa, L.row_fingerprints(b, sch))
        self.assertFalse(ok); self.assertIn("changed columns ['managed_state']", why)
        self.assertNotIn('"k"', why)                                                       # the diagnostics name columns, never values
        self.assertTrue(L.judge_rows_preserved(fa, L.row_fingerprints(a, sch))[0])

    def test_a_real_change_fails_and_names_the_column(self):
        a, sch = self.mk("x", "n"); b, _ = self.mk("x", "other")
        ok, why = L.judge_rows_preserved(L.row_fingerprints(a, sch), L.row_fingerprints(b, sch))
        self.assertFalse(ok); self.assertIn("changed columns ['name']", why)


if __name__ == "__main__":
    unittest.main()
