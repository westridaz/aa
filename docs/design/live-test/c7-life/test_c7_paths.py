"""Every filesystem reference of the focused acceptance and of its evidence collector, checked against the agent's SOURCE and against the directory structure the
real agent code writes (exported by export_state_test.go.txt from a scratch copy of the agent). Stdlib only.
  C7_EXPORT_STATE=<dir>   the export; when C7_REQUIRE_REAL_STATE=1 a missing export is a failure, not a skip."""
import hashlib
import json
import os
import re
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import c7_helpers as h  # noqa: E402

REPO = HERE.parents[3]
AGENT = REPO / "agent"
EXPORT = os.environ.get("C7_EXPORT_STATE", "")
OLD_WRONG = "/var/lib/adguard-admin-agent/install.json"       # the first focused run's mistake


def sha(p):
    try:
        return hashlib.sha256(Path(p).read_bytes()).hexdigest()
    except OSError:
        return ""


class AgainstTheSource(unittest.TestCase):
    def setUp(self):
        if not AGENT.exists():
            self.skipTest("the agent source is not next to the harness")

    def test_the_constants_match_the_go_source(self):
        life = (AGENT / "internal/server/unboundlife.go").read_text()
        self.assertIn(f'filepath.Join(s.Dirs.State, "{h.UNBOUND_STATE_SUBDIR}")', life)
        self.assertIn(f'DefaultStateDir  = "{h.AGENT_STATE_ROOT}"', (AGENT / "internal/config/config.go").read_text())
        self.assertIn(f'filepath.Join(stateDir, "{h.INSTALL_RECORD}")', (AGENT / "internal/roles/unbound/install.go").read_text())
        ops = (AGENT / "internal/unboundlife/ops.go").read_text()
        self.assertIn(f'filepath.Join(e.StateDir, "{h.OPS_SUBDIR}")', ops)
        run = (AGENT / "internal/unboundlife/run.go").read_text()
        self.assertIn(f'filepath.Join(e.StateDir, "{h.BACKUPS_SUBDIR}", o.ID)', run)
        self.assertIn(f'filepath.Join(e.StateDir, "{h.ARCHIVE_SUBDIR}", name)', run)
        self.assertIn('unbound.MainConf', (AGENT / "internal/unboundlife/life.go").read_text())
        self.assertRegex((AGENT / "internal/roles/unbound/install.go").read_text() + "".join(p.read_text() for p in (AGENT / "internal/roles/unbound").glob("*.go")),
                         r'MainConf\s*=\s*"' + re.escape(h.CONFIG_MAIN) + '"')

    def test_the_record_path_is_the_one_under_the_unbound_subdirectory(self):
        self.assertEqual(h.install_record_path(), "/var/lib/adguard-admin-agent/unbound/install.json")
        self.assertNotEqual(h.install_record_path(), OLD_WRONG)


class HarnessFilesReferenceOnlyRealPaths(unittest.TestCase):
    def test_no_harness_file_names_the_state_root_without_the_unbound_subdirectory(self):
        pat = re.compile(r"/var/lib/adguard-admin-agent(/[A-Za-z0-9_.*-]*)?")
        for name in ("c7_live.py", "c7-native.sh", "c7_helpers.py"):
            text = (HERE / name).read_text()
            for m in pat.finditer(text):
                rest = m.group(1) or ""
                line = text[:m.start()].count("\n") + 1
                if name == "c7_helpers.py" and "AGENT_STATE_ROOT" in text.splitlines()[line - 1]:
                    continue                                    # the definition of the root itself
                self.assertEqual(rest.split("/")[1] if rest else "", "unbound" if rest else "", f"{name}:{line}: {m.group(0)}")

    def test_the_evidence_collector_reads_the_real_operation_records(self):
        native = (HERE / "c7-native.sh").read_text()
        self.assertIn("/var/lib/adguard-admin-agent/unbound/lifeops/*.json", native)
        self.assertNotIn("/var/lib/adguard-admin-agent/lifeops", native)

    def test_the_live_script_has_no_search_for_a_backup(self):
        live = (HERE / "c7_live.py").read_text()
        self.assertNotIn("find {AGENT_STATE}", live)
        self.assertNotIn("-newer", live)
        self.assertIn("judge_backup(", live)


class BackupJudgement(unittest.TestCase):
    BEFORE = {"/etc/unbound/unbound.conf": "a" * 64, "/etc/unbound/unbound.conf.d/90-x.conf": "b" * 64}

    def files(self, d, op, content=None):
        return {f"{h.unbound_state()}/backups/{op}{p}": (content or v) for p, v in self.BEFORE.items()}

    def test_this_operations_backup_is_accepted_only_if_it_is_complete_and_equal(self):
        f = self.files(None, "op-1")
        self.assertTrue(h.judge_backup(f"{h.unbound_state()}/backups/op-1", "op-1", self.BEFORE, lambda p: f.get(p, ""))[0])
        short = dict(f)
        short.pop(f"{h.unbound_state()}/backups/op-1/etc/unbound/unbound.conf.d/90-x.conf")
        self.assertFalse(h.judge_backup(f"{h.unbound_state()}/backups/op-1", "op-1", self.BEFORE, lambda p: short.get(p, ""))[0])
        wrong = self.files(None, "op-1", "c" * 64)
        self.assertFalse(h.judge_backup(f"{h.unbound_state()}/backups/op-1", "op-1", self.BEFORE, lambda p: wrong.get(p, ""))[0])

    def test_an_older_backup_or_a_wrong_directory_is_never_accepted(self):
        older = self.files(None, "op-0")
        self.assertFalse(h.judge_backup(f"{h.unbound_state()}/backups/op-0", "op-1", self.BEFORE, lambda p: older.get(p, ""))[0])
        self.assertFalse(h.judge_backup(f"{h.unbound_state()}/backups/op-1", "op-1", self.BEFORE, lambda p: older.get(p, ""))[0])
        self.assertFalse(h.judge_backup("", "op-1", self.BEFORE, lambda p: "")[0])
        self.assertFalse(h.judge_backup("/tmp/backups/op-1", "op-1", self.BEFORE, lambda p: "a" * 64)[0])
        self.assertFalse(h.judge_backup(f"{h.unbound_state()}/backups/op-1", "op-1", {"/etc/unbound/other.conf": "a" * 64}, lambda p: "a" * 64)[0])


class InstallRecordParsing(unittest.TestCase):
    def test_missing_empty_garbled_and_wrong_shapes_are_errors(self):
        for text in ("", "   ", "not json", "[]", "{}", '{"installed": []}', '{"installed": [1]}', '{"installed": ["a"], "preexisting": "x"}'):
            with self.assertRaises(h.RecordError, msg=text):
                h.parse_install_record(text, "p")

    def test_a_good_record(self):
        self.assertEqual(h.parse_install_record('{"installed": ["unbound", "libevent-2.1-7t64"], "preexisting": ["libc6"]}', "p"),
                         {"installed": ["unbound", "libevent-2.1-7t64"], "preexisting": ["libc6"]})


class AgainstTheRealDirectoryStructure(unittest.TestCase):
    def setUp(self):
        if not EXPORT or not Path(EXPORT, "after/op.json").exists():
            if os.environ.get("C7_REQUIRE_REAL_STATE"):
                self.fail("C7_REQUIRE_REAL_STATE is set but there is no exported state directory")
            self.skipTest("no exported state directory (run c7-preflight.sh)")
        self.before, self.after = Path(EXPORT, "before"), Path(EXPORT, "after")
        self.op = json.loads(Path(EXPORT, "after/op.json").read_text())

    def test_the_record_is_read_at_the_harness_path_inside_the_real_layout(self):
        path = self.before / "unbound" / h.INSTALL_RECORD
        self.assertTrue(path.exists())
        rec = h.parse_install_record(path.read_text(), str(path))
        self.assertIn("libevent-2.1-7t64", rec["installed"])
        self.assertEqual(path.relative_to(self.before).as_posix(), "unbound/install.json")
        self.assertEqual(h.install_record_path("/var/lib/adguard-admin-agent").removeprefix("/var/lib/adguard-admin-agent/"), "unbound/install.json")
        self.assertFalse((self.before / h.INSTALL_RECORD).exists())          # the old wrong path does not exist in the real layout

    def test_the_operation_record_and_its_backup_are_where_the_harness_says(self):
        opid = self.op["id"]
        self.assertTrue((self.after / "unbound" / h.OPS_SUBDIR / f"{opid}.json").exists())
        rec = json.loads((self.after / "unbound" / h.OPS_SUBDIR / f"{opid}.json").read_text())
        self.assertEqual(rec["backup_dir"], self.op["backup_dir"])
        self.assertEqual(Path(rec["backup_dir"]).name, opid)
        self.assertEqual(Path(rec["backup_dir"]).parent.name, h.BACKUPS_SUBDIR)
        self.assertTrue(list((self.after / "unbound" / h.ARCHIVE_SUBDIR).glob("install-*-uninstalled.json")))
        self.assertFalse((self.after / "unbound" / h.INSTALL_RECORD).exists())     # archived after the uninstall

    def test_the_current_operations_backup_matches_the_original_checksums(self):
        etc = self.before / "etc-unbound"
        files = {"/etc/unbound/" + str(p.relative_to(etc)): sha(p) for p in sorted(etc.rglob("*.conf"))}
        self.assertIn(h.CONFIG_MAIN, files)
        base = self.after / "unbound"
        translate = lambda p: str(base / Path(p).relative_to(h.unbound_state()))        # noqa: E731  (live path -> exported copy)
        ok_, why = h.judge_backup(self.op["backup_dir"].replace(self.op["state_dir"], h.unbound_state()), self.op["id"], files, lambda p: sha(translate(p)))
        self.assertTrue(ok_, why)
        # an older backup directory with the same files, and a record naming it, is rejected
        ok2, _ = h.judge_backup(f"{h.unbound_state()}/backups/older", self.op["id"], files, lambda p: sha(translate(p)))
        self.assertFalse(ok2)


if __name__ == "__main__":
    unittest.main()
