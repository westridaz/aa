"""The real GAP-3 PHASES of c8_run.py (gap3-seed, gap3-backup, gap3-verify) driven through their command line against the REAL backend code of the earlier
release and of this one (uvicorn processes, the same /data directory layout as the containers). Only what needs a guest is replaced: an agent row is inserted
by hand where the enrolment would have created it, and the three guest-dependent phases (wait-provisioned, gap3-live) are not run here."""
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_c8_gap3_real as T  # noqa: E402  (Backend, OLD, NEW, free_port)

PW = T.PW


def insert_agent(db):
    """What the enrolment would have created: one agent row (every NOT NULL column without a default is filled)."""
    c = sqlite3.connect(db)
    info = list(c.execute("pragma table_info(agent)"))
    want = {"name": "c8-guest", "url": "https://127.0.0.1:18443", "address": "127.0.0.1", "port": 18443, "cert_pem": "x", "status": "unknown"}
    row = {r[1]: want.get(r[1], "2026-01-01T00:00:00" if "_at" in r[1] else 0) for r in info if r[1] in want or (r[3] and r[4] is None and not r[5])}
    c.execute(f"insert into agent({','.join(row)}) values({','.join('?' * len(row))})", list(row.values())); c.commit(); c.close()


@unittest.skipUnless(T.OLD.is_dir() and T.NEW.is_dir(), "needs the earlier release's source tree (C8_OLD_SRC)")
class Phases(unittest.TestCase):
    def phase(self, name, port):
        env = dict(os.environ, C8_DIR=self.w, C8_DATA=self.data, C8_API=f"http://127.0.0.1:{port}", C8_ADMIN_PW=PW, C8_SSH="false", PYTHONUNBUFFERED="1")
        r = subprocess.run([sys.executable, str(HERE / "c8_run.py"), name], env=env, capture_output=True, text=True, timeout=300)
        return r.returncode, r.stdout

    def migrate(self, fer, sec):
        """The candidate's OWN initialisation/migration (app.database.init_db), run alone against the database: no manager, no sync, no reconciliation (what c8-image.sh migrate_db does)."""
        import subprocess
        env = dict(os.environ, DATABASE_URL=f"sqlite:///{self.data}/manager.db", SECRET_KEY=sec, FERNET_KEY=fer, ADMIN_USERNAME="admin", ADMIN_PASSWORD=T.PW,
                   PKI_DIR=f"{self.data}/pki", AGENT_BIN_DIR=f"{self.data}/agent-bin", PUBLIC_BASE_URL="http://127.0.0.1", PYTHONPATH=str(T.NEW))
        r = subprocess.run([sys.executable, "-c", "from app.database import init_db; init_db(); print('init_db: migration complete')"], cwd=T.NEW, env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr[-400:]); self.assertIn("migration complete", r.stdout)

    def prepass(self, *phases):
        """Phases that need a guest (verify-images needs docker images, wait-provisioned needs the QEMU guest) are marked passed by the TEST only, so the three phases under
        test are allowed to run. The prerequisite gate itself is tested in test_c8_correction."""
        import json
        with open(f"{self.w}/state.json", "w") as f:
            json.dump({"passed": {p: True for p in phases}}, f)

    def test_seed_backup_upgrade_verify(self):
        from cryptography.fernet import Fernet
        self.w = tempfile.mkdtemp(); self.data = f"{self.w}/data"; os.makedirs(self.data)
        fer, sec = Fernet.generate_key().decode(), os.urandom(32).hex()
        # the container's database file is adguard_admin.db in /data; the harness' Backend class names it manager.db, so point it at the same name
        old = T.Backend(T.OLD, self.data, fer, sec)
        self.prepass("verify-images", "wait-provisioned")
        try:
            rc, out = self.phase("gap3-seed", old.port); self.assertEqual(rc, 0, out)
            import json
            tok = json.load(open(f"{self.w}/state.json"))["token"]
            self.assertTrue(tok); self.assertNotIn(tok, out); self.assertNotIn("INSTALL_COMMAND", out)
        finally:
            old.stop()
        db = f"{self.data}/manager.db"
        insert_agent(db)
        os.environ["C8_FAKE_DB"] = db
        # c8_run reads C8_DATA/adguard_admin.db; the test's backend writes manager.db: link them (same file)
        os.symlink(db, f"{self.data}/adguard_admin.db")
        rc, out = self.phase("gap3-backup", 0); self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"database backup preserved at .*pre-upgrade.db, sha256 [0-9a-f]{64}")
        self.migrate(fer, sec)
        rc, out = self.phase("gap3-verify", 0)
        self.assertEqual(rc, 0, out)
        self.assertIn("managed_state", out)
        for needle in ("byte-identical after the upgrade", "migration added the C5, C6 and C7 columns", "identical (stable columns)"):
            self.assertIn(needle, out)

    def test_a_damaged_upgrade_is_a_recorded_failure(self):
        from cryptography.fernet import Fernet
        self.w = tempfile.mkdtemp(); self.data = f"{self.w}/data"; os.makedirs(self.data)
        fer, sec = Fernet.generate_key().decode(), os.urandom(32).hex()
        old = T.Backend(T.OLD, self.data, fer, sec)
        self.prepass("verify-images", "wait-provisioned")
        try:
            self.assertEqual(self.phase("gap3-seed", old.port)[0], 0)
        finally:
            old.stop()
        db = f"{self.data}/manager.db"; os.symlink(db, f"{self.data}/adguard_admin.db")
        insert_agent(db)
        self.assertEqual(self.phase("gap3-backup", 0)[0], 0)
        c = sqlite3.connect(db); c.execute("update zone set name='tampered' where id=1"); c.commit(); c.close()   # damage between backup and verification
        self.migrate(fer, sec)
        rc, out = self.phase("gap3-verify", 0)
        self.assertEqual(rc, 1, out); self.assertIn("FAIL: ", out); self.assertIn("changed:", out)

    def test_a_changed_managed_state_is_a_recorded_failure_that_names_the_column_not_the_value(self):
        from cryptography.fernet import Fernet
        self.w = tempfile.mkdtemp(); self.data = f"{self.w}/data"; os.makedirs(self.data)
        fer, sec = Fernet.generate_key().decode(), os.urandom(32).hex()
        old = T.Backend(T.OLD, self.data, fer, sec)
        self.prepass("verify-images", "wait-provisioned")
        try:
            self.assertEqual(self.phase("gap3-seed", old.port)[0], 0)
        finally:
            old.stop()
        db = f"{self.data}/manager.db"; os.symlink(db, f"{self.data}/adguard_admin.db")
        insert_agent(db)
        c = sqlite3.connect(db); c.execute("update server set managed_state='{\"owner\": \"SECRET-A\"}' where id=(select min(id) from server)"); c.commit(); c.close()
        self.assertEqual(self.phase("gap3-backup", 0)[0], 0)
        c = sqlite3.connect(db); c.execute("update server set managed_state='{\"owner\": \"SECRET-B\"}' where id=(select min(id) from server)"); c.commit(); c.close()
        self.migrate(fer, sec)
        rc, out = self.phase("gap3-verify", 0)
        self.assertEqual(rc, 1, out); self.assertIn("changed columns ['managed_state']", out)
        self.assertNotIn("SECRET-A", out); self.assertNotIn("SECRET-B", out)


if __name__ == "__main__":
    unittest.main()
