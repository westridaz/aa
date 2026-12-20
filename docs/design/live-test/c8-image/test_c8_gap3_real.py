"""GAP-3 judges against the REAL backend code of two source versions (no image, no docker; the sandbox has none).
Needs two source trees: C8_OLD_SRC (the pinned earlier release, default /tmp/c8_old) and C8_NEW_SRC (this repository). Skipped when the old tree is absent.
Flow: start the OLD backend (uvicorn, own database), seed synthetic data over HTTP, stop it, copy the file (the 'backup'), start the NEW backend on the
file, wait for it to be healthy, stop it, then judge: backup untouched, integrity, additive schema, preserved rows, login still works, seed still readable."""
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import c8_lib as L  # noqa: E402
import c8_seed as S  # noqa: E402

OLD = Path(os.environ.get("C8_OLD_SRC", "/tmp/c8_old")) / "backend"
NEW = Path(os.environ.get("C8_NEW_SRC", str(HERE.parents[3]))) / "backend"
PW = "Throwaway-Passw0rd-123"


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


class Backend:
    def __init__(self, src, d, fernet, secret):
        self.port, self.src = free_port(), src
        env = dict(os.environ, DATABASE_URL=f"sqlite:///{d}/manager.db", SECRET_KEY=secret, FERNET_KEY=fernet, ADMIN_USERNAME="admin", ADMIN_PASSWORD=PW,
                   PKI_DIR=f"{d}/pki", AGENT_BIN_DIR=f"{d}/agent-bin", SYNC_INTERVAL_SECONDS="86400", PUBLIC_BASE_URL="http://127.0.0.1", PYTHONPATH=str(src))
        self.p = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(self.port)], cwd=src, env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.api = L.Api(f"http://127.0.0.1:{self.port}", "admin", PW)
        for _ in range(100):
            try:
                if self.api.get("/api/health", auth=False)[0] == 200:
                    return
            except Exception:  # noqa: BLE001
                pass
            time.sleep(0.3)
        self.stop(); raise RuntimeError("backend did not start")

    def stop(self):
        self.p.terminate()
        try:
            self.p.wait(10)
        except subprocess.TimeoutExpired:
            self.p.kill()


@unittest.skipUnless(OLD.is_dir() and NEW.is_dir(), "needs the earlier release's source tree (C8_OLD_SRC)")
class Gap3(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from cryptography.fernet import Fernet
        cls.d = tempfile.mkdtemp(); fer, sec = Fernet.generate_key().decode(), os.urandom(32).hex()
        cls.fer, cls.sec = fer, sec
        old = Backend(OLD, cls.d, fer, sec)
        try:
            old.api.login(); S.seed(old.api)
        finally:
            old.stop()
        cls.backup = f"{cls.d}/pre-upgrade.db"; cls.backup_sha = L.snapshot(f"{cls.d}/manager.db", cls.backup)
        cls.old_schema = L.schema_of(cls.backup)
        cls.before = L.row_fingerprints(cls.backup, cls.old_schema)
        new = Backend(NEW, cls.d, fer, sec)
        try:
            new.api.login()
            cls.read = {p: new.api.get(p)[1] for p in ("/api/zones", "/api/records", "/api/users", "/api/servers")}
        finally:
            new.stop()
        cls.after_db = f"{cls.d}/post-upgrade.db"; L.snapshot(f"{cls.d}/manager.db", cls.after_db)
        cls.new_schema = L.schema_of(cls.after_db)
        cls.after = L.row_fingerprints(cls.after_db, cls.old_schema)

    def test_the_synthetic_seed_is_really_there_before_the_upgrade(self):
        ok, why = L.judge_seed_present(self.before, S.SEED_MINIMUM); self.assertTrue(ok, why)

    def test_the_backup_file_is_untouched_by_the_upgrade(self):
        self.assertEqual(L.sha256_file(self.backup), self.backup_sha)
        self.assertNotEqual(L.sha256_file(self.after_db), self.backup_sha)       # the live file did change (migration), the backup did not

    def test_integrity_after_the_upgrade(self):
        ok, why = L.integrity(self.after_db); self.assertTrue(ok, why)

    def test_the_migration_is_additive(self):
        ok, why = L.judge_additive(self.old_schema, self.new_schema); self.assertTrue(ok, why)
        added = {c for t, cols in self.new_schema.items() for c in cols if t == "unboundconfig" and c not in self.old_schema["unboundconfig"]}
        self.assertTrue({"upstream", "dot", "life"} <= added, added)              # the C5, C6 and C7 columns arrive

    def test_every_earlier_record_is_preserved(self):
        ok, why = L.judge_rows_preserved(self.before, self.after); self.assertTrue(ok, why)

    def test_the_candidate_serves_the_earlier_data(self):
        self.assertEqual(len(self.read["/api/zones"]), 2)
        self.assertEqual(len(self.read["/api/records"]), 3)
        self.assertEqual(len(self.read["/api/users"]), 2)

    def test_the_judges_catch_damage(self):
        bad = L.row_fingerprints(self.after_db, self.old_schema); bad["zone"] = dict(bad["zone"], sha256="0" * 64)
        self.assertFalse(L.judge_rows_preserved(self.before, bad)[0])
        broken = {t: dict(c) for t, c in self.new_schema.items()}; broken["zone"] = {k: v for k, v in broken["zone"].items() if k != "slug"}
        self.assertFalse(L.judge_additive(self.old_schema, broken)[0])
        notnull = {t: dict(c) for t, c in self.new_schema.items()}; notnull["zone"] = dict(notnull["zone"], extra={"type": "TEXT", "notnull": True, "default": None, "pk": False})
        self.assertFalse(L.judge_additive(self.old_schema, notnull)[0])


if __name__ == "__main__":
    unittest.main()
