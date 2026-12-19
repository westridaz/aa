#!/usr/bin/env python
"""C4-R1-S1 Part A acceptance, run INSIDE the manager container (no network device, so everything goes to 127.0.0.1:8000):
    docker exec -i -w /app aa-c4r1s1-test-manager python - < partA_accept.py
Uses fresh synthetic data only (one synthetic server row whose password is encrypted with THIS instance's FERNET_KEY). Prints PASS/FAIL per
check with the evidence, and ends with RESULT. It uses the app's HTTP routes for every restore, so RequireAdmin, the size limit and the
route code are exercised. Live state is judged by a marker (the backup schedule's `keep` value) and by the number of pre-restore copies, not
by a file hash, because a running manager writes to its database in the background.
"""
import gzip, hashlib, json, os, re, shutil, sqlite3, sys, tempfile, urllib.error, urllib.parse, urllib.request, uuid
from pathlib import Path

BASE = os.environ.get("ACCEPT_URL", "http://127.0.0.1:8000")
USER, PASSWORD = os.environ["ADMIN_USERNAME"], os.environ["ADMIN_PASSWORD"]
fails = []
def ok(c, msg, ev=""):
    print(("PASS  " if c else "FAIL  ") + msg + (f"   [{ev}]" if ev else ""), flush=True)
    if not c: fails.append(msg)

def call(method, path, body=None, headers=None, raw=None):
    h = dict(headers or {})
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    if body is not None and raw is None: h["content-type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=120) as r: return r.status, r.read().decode()
    except urllib.error.HTTPError as e: return e.code, e.read().decode()

st, txt = call("POST", "/api/auth/token", raw=urllib.parse.urlencode({"username": USER, "password": PASSWORD}).encode(),
               headers={"content-type": "application/x-www-form-urlencoded"})
if st != 200: sys.exit(f"sign-in failed: {st}")
AUTH = {"authorization": "Bearer " + json.loads(txt)["access_token"]}

def upload(blob: bytes, filename="upload.db.gz"):
    b = uuid.uuid4().hex
    parts = (f'--{b}\r\nContent-Disposition: form-data; name="confirm"\r\n\r\nrestore\r\n'
             f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\nContent-Type: application/gzip\r\n\r\n').encode() + blob + f"\r\n--{b}--\r\n".encode()
    return call("POST", "/api/backups/restore-upload", raw=parts, headers={**AUTH, "content-type": f"multipart/form-data; boundary={b}"})

def settings(): return json.loads(call("GET", "/api/backups", headers=AUTH)[1])
def keep(): return settings()["keep"]
def set_keep(n): 
    s = settings(); s = {k: s[k] for k in ("enabled", "time", "timezone", "keep", "keep_weekly", "keep_monthly")}; s["keep"] = n
    return call("PUT", "/api/backups/settings", body=s, headers=AUTH)
def pre_restore_count(): return sum(1 for b in settings()["backups"] if b["kind"] == "pre-restore")

sys.path.insert(0, "/app")
from app import backup                      # noqa: E402  (the app's own helpers, to find the folder and seed one row)
from app.database import engine             # noqa: E402
from app.models import Server               # noqa: E402
from app.security import encrypt_secret, decrypt_secret   # noqa: E402
from sqlmodel import Session, select        # noqa: E402
from cryptography.fernet import Fernet      # noqa: E402

print("== setup: one synthetic server whose password is encrypted with this instance's FERNET_KEY")
with Session(engine) as s:
    if not s.exec(select(Server).where(Server.name == "synthetic-a")).first():
        s.add(Server(name="synthetic-a", url="http://192.0.2.10:3000", username="synthetic", password_enc=encrypt_secret("synthetic-password-A"))); s.commit()
    row = s.exec(select(Server).where(Server.name == "synthetic-a")).first()
    ok(bool(row and row.password_enc) and decrypt_secret(row.password_enc) == "synthetic-password-A", "synthetic encrypted server password present and readable with this key")
orig_keep = keep(); marker_good = 7 if orig_keep != 7 else 8; marker_bad = 9 if marker_good != 9 else 10
set_keep(marker_good)
st, txt = call("POST", "/api/backups/run", headers=AUTH)
made = json.loads(txt).get("made") if st == 200 else None
ok(st == 200 and bool(made), "manual backup made", made or txt[:120])
saved = backup.path_of(made); sidecar = backup.sum_path(saved)
ok(sidecar.exists() and backup.verify(saved) is True, "saved backup has a sidecar checksum that verifies", sidecar.read_text().split()[0][:16] + "...")

print("== a. an UPLOADED backup (no sidecar) restores")
set_keep(marker_bad)
pre0 = pre_restore_count()
st, txt = upload(saved.read_bytes())
ok(st == 200, "upload accepted without any stored checksum", f"HTTP {st} {txt[:100]}")
ok(keep() == marker_good, "the setting changed after the backup is back to the backed-up value", f"keep={keep()}")
ok(pre_restore_count() == pre0 + 1, "a pre-restore safety copy was taken", f"{pre0} -> {pre_restore_count()}")

print("== b. a SAVED backup whose sidecar differs by ONE valid hex digit is refused")
set_keep(marker_bad); pre1 = pre_restore_count()
orig_sum = sidecar.read_text(); word = orig_sum.split()[0]
flipped = format((int(word[0], 16) + 1) % 16, "x") + word[1:]
ok(re.fullmatch(r"[0-9a-f]{64}", flipped) is not None and flipped != word, "the altered checksum is still 64 valid lowercase hex digits and differs in exactly one position",
   f"{word[:8]}.. -> {flipped[:8]}..; positions differing: {sum(a != b for a, b in zip(word, flipped))}")
sidecar.write_text(orig_sum.replace(word, flipped, 1))
ok(backup.stored_sum(saved) == flipped and backup.verify(saved) is False, "the app reads it as a well-formed checksum that does not match (not 'no checksum')")
st, txt = call("POST", f"/api/backups/{made}/restore", body={"confirm": "restore"}, headers=AUTH)
ok(st == 400 and "changed since it was made" in txt, "restore refused as changed since it was made", f"HTTP {st} {txt[:140]}")
ok(keep() == marker_bad and pre_restore_count() == pre1, "database unchanged and no new pre-restore copy", f"keep={keep()}, pre-restore {pre1}->{pre_restore_count()}")
sidecar.write_text(orig_sum)
ok(backup.verify(saved) is True, "sidecar restored to its original value")

def raw_db() -> Path:
    d = Path(tempfile.mkdtemp(dir=backup.backup_dir())); p = d / "x.db"
    with gzip.open(saved, "rb") as fi, open(p, "wb") as fo: shutil.copyfileobj(fi, fo)
    return p
def to_gz(p: Path) -> bytes: return gzip.compress(p.read_bytes())

print("== c. the backup is made with ANOTHER FERNET_KEY (the synthetic server password is re-encrypted under a different key)")
p = raw_db(); other = Fernet(Fernet.generate_key())
c = sqlite3.connect(str(p)); n_enc = c.execute("SELECT count(*) FROM server WHERE password_enc IS NOT NULL AND password_enc != ''").fetchone()[0]
ok(n_enc >= 1 and decrypt_secret(c.execute("SELECT password_enc FROM server WHERE name='synthetic-a'").fetchone()[0]) == "synthetic-password-A",
   "the backup contains the synthetic encrypted server password (readable with the CURRENT key before the change)", f"{n_enc} encrypted row(s)")
c.execute("UPDATE server SET password_enc=? WHERE name='synthetic-a'", (other.encrypt(b"synthetic-other-key").decode(),)); c.commit(); c.close()
ok(decrypt_secret(sqlite3.connect(str(p)).execute("SELECT password_enc FROM server WHERE name='synthetic-a'").fetchone()[0]) is None, "after the change this key can no longer decrypt it")
keyfile = to_gz(p); pre2 = pre_restore_count()
st, txt = upload(keyfile)
ok(st == 400 and "FERNET_KEY" in txt, "refused with the key message", f"HTTP {st} {txt[:140]}")
ok(keep() == marker_bad and pre_restore_count() == pre2, "database unchanged and no new pre-restore copy")

print("== d. order proof: the SAME wrong-key file, now also carrying a virtual table, must be refused for the virtual table, not the key")
def with_virtual(src: Path, sql: str) -> Path:
    q = src.parent / "v.db"; shutil.copy(src, q); c = sqlite3.connect(str(q))
    c.execute("CREATE VIRTUAL TABLE docs USING fts5(body)"); c.execute("INSERT INTO docs(body) VALUES ('benign')")
    c.execute("PRAGMA writable_schema=ON"); c.execute("UPDATE sqlite_master SET sql=? WHERE name='docs'", (sql,)); c.commit(); c.close(); return q
q = with_virtual(p, "CREATE\tVIRTUAL TABLE docs USING fts5(body)")
st, txt = upload(to_gz(q))
ok(st == 400 and "virtual table" in txt and "FERNET_KEY" not in txt, "virtual-table refusal comes first", f"HTTP {st} {txt[:140]}")

print("== e. the four benign spellings (and the exact one) on a file whose key IS correct")
good = raw_db(); pre3 = pre_restore_count()
for label, sql in (("exact", "CREATE VIRTUAL TABLE docs USING fts5(body)"), ("double space", "CREATE  VIRTUAL TABLE docs USING fts5(body)"),
                   ("tab", "CREATE\tVIRTUAL TABLE docs USING fts5(body)"), ("newline", "CREATE\nVIRTUAL TABLE docs USING fts5(body)"),
                   ("inline comment", "CREATE /**/VIRTUAL TABLE docs USING fts5(body)")):
    q = with_virtual(good, sql); st, txt = upload(to_gz(q))
    ok(st == 400 and "virtual table" in txt, f"{label}: refused as declaring a virtual table", f"HTTP {st}")
ok(keep() == marker_bad and pre_restore_count() == pre3, "database unchanged and no pre-restore copy after all five refusals", f"keep={keep()}, pre-restore {pre3}->{pre_restore_count()}")

print("== cleanup: put the schedule setting back")
set_keep(orig_keep)
for d in backup.backup_dir().glob("tmp*"):
    shutil.rmtree(d, ignore_errors=True)
print("RESULT:", "PASS" if not fails else f"FAIL ({len(fails)}): " + "; ".join(fails))
sys.exit(1 if fails else 0)
