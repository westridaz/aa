# Complete restore code for final review (verbatim from commit 9d7be7e8f612a51c57684079abf8b3c4f95f7a2c, backend/app/backup.py)

Original line numbers are kept in the left column. Nothing is elided inside a listed range; ranges are chosen so each function is whole.

## lines 1-33: imports and module constants head
```python
   1  """Backups of the app's own database: users, servers, zones, lists, settings, history.
   2  
   3  A backup is a consistent snapshot of the SQLite file (taken with SQLite's online backup, so the app
   4  keeps running), compressed, checked, and stored in a folder next to the database. It deliberately
   5  does NOT contain SECRET_KEY or FERNET_KEY: those live in the .env file, and a backup that carried
   6  the key to its own secrets would not protect anything if it leaked. The list source files are not
   7  included either, because the app downloads them again.
   8  """
   9  from __future__ import annotations
  10  
  11  import asyncio
  12  import gzip
  13  import hashlib
  14  import logging
  15  import os
  16  import re
  17  import shutil
  18  import sqlite3
  19  import tempfile
  20  from datetime import datetime, timedelta, timezone
  21  from pathlib import Path
  22  from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
  23  
  24  from sqlmodel import Session
  25  
  26  from . import pki
  27  from .config import settings
  28  from .database import engine, init_db
  29  from .models import AppSetting
  30  from .security import decrypt_secret
  31  
  32  logger = logging.getLogger("adguard_admin.backup")
  33  
```

## lines 34-52: constants and BackupError
```python
  34  SETTINGS_KEY = "backup"
  35  STATE_KEY = "backup_state"
  36  KINDS = ("auto", "manual", "pre-restore")
  37  NAME_RE = re.compile(r"^adguard-admin-(\d{8}-\d{6})-(auto|manual|pre-restore)\.db\.gz$")
  38  KEEP_PRE_RESTORE = 3
  39  MAX_RESTORE_BYTES = 4 * 1024**3
  40  REQUIRED_TABLES = {"user", "server", "appsetting"}
  41  DEFAULTS = {"enabled": True, "time": "03:00", "timezone": "UTC", "keep": 10, "keep_weekly": 4, "keep_monthly": 12}
  42  _TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
  43  RETRY_AFTER_FAILURE = timedelta(minutes=30)
  44  
  45  
  46  class BackupError(Exception):
  47      """Something the admin can act on; the message is shown as is."""
  48  
  49  
  50  # --------------------------------------------------------------------------- #
  51  # where things are
  52  # --------------------------------------------------------------------------- #
```

## lines 157-186: checksum helpers (sha256_file, sum_path, stored_sum, verify)
```python
 157  SUM_SUFFIX = ".sha256"
 158  
 159  
 160  def sha256_file(path: Path) -> str:
 161      h = hashlib.sha256()
 162      with open(path, "rb") as f:
 163          for chunk in iter(lambda: f.read(1024 * 1024), b""):
 164              h.update(chunk)
 165      return h.hexdigest()
 166  
 167  
 168  def sum_path(gz: Path) -> Path:
 169      return gz.with_name(gz.name + SUM_SUFFIX)
 170  
 171  
 172  def stored_sum(gz: Path) -> str | None:
 173      """The SHA-256 written next to a backup when it was made, if there is one."""
 174      try:
 175          word = sum_path(gz).read_text().split()[0].lower()
 176      except (OSError, IndexError):
 177          return None
 178      return word if re.fullmatch(r"[0-9a-f]{64}", word) else None
 179  
 180  
 181  def verify(gz: Path) -> bool | None:
 182      """True if the file still matches its checksum, False if it changed, None if it has none."""
 183      want = stored_sum(gz)
 184      return None if want is None else sha256_file(gz) == want
 185  
 186  
```

## lines 195-218: list_backups and path_of
```python
 195  def list_backups() -> list[dict]:
 196      out = []
 197      for p in backup_dir().iterdir():
 198          m = NAME_RE.match(p.name)
 199          if not m or not p.is_file():
 200              continue
 201          stamp = datetime.strptime(m.group(1), "%Y%m%d-%H%M%S")
 202          out.append({"name": p.name, "kind": m.group(2), "size": p.stat().st_size, "created_at": stamp.isoformat(timespec="seconds"),
 203                      "sha256": stored_sum(p)})
 204      return sorted(out, key=lambda b: b["name"], reverse=True)
 205  
 206  
 207  def path_of(name: str) -> Path:
 208      """The file for a backup name. Only names this app made are accepted, so nothing else can be reached."""
 209      if not NAME_RE.match(name):
 210          raise BackupError("No such backup")
 211      p = backup_dir() / name
 212      if not p.is_file():
 213          raise BackupError("No such backup")
 214      return p
 215  
 216  
 217  # What a database written by this app can contain in its schema. SQLite itself writes the stored text of a table as "CREATE TABLE <name> ..." and of an index
 218  # as "CREATE [UNIQUE] INDEX <name> ..." whatever the original spelling was, so an exact, case-sensitive prefix is a property of every honest file.
```

## lines 220-318: S1 preflight: constants, _schema_preflight, _check_sqlite, _schema_only
```python
 220  _TABLE_PREFIX = "CREATE TABLE "
 221  _INDEX_PREFIXES = ("CREATE INDEX ", "CREATE UNIQUE INDEX ")
 222  _VIRTUAL_WORD = re.compile(r"\bVIRTUAL\b|\bUSING\b", re.IGNORECASE)
 223  _INTERNAL_TABLES = {"sqlite_sequence", "sqlite_stat1", "sqlite_stat2", "sqlite_stat3", "sqlite_stat4"}
 224  _MAX_SCHEMA_OBJECTS = 500
 225  _MAX_SCHEMA_SQL = 64 * 1024
 226  
 227  
 228  def _schema_preflight(rows: list[tuple]) -> set[str]:
 229      """Decide from the stored schema text alone whether this file may be examined any further. Fail closed: the first thing
 230      this app did not produce refuses the file. Returns the table names.
 231  
 232      It runs on the rows of one `SELECT ... FROM sqlite_master` and on nothing else. That statement reads the schema table;
 233      SQLite parses each stored entry but connects a virtual table's module only when a statement refers to that table
 234      (sqlite3VtabCallConnect, reached from sqlite3LocateTable and from PRAGMAs such as table_list, table_info and
 235      integrity_check). So nothing here can start FTS5 code, and nothing that can (integrity_check, table_list, a query on an
 236      application table) is allowed to run before this has accepted the file."""
 237      if len(rows) > _MAX_SCHEMA_OBJECTS:
 238          raise BackupError("That file is not a backup made by this app (its schema is too large).")
 239      tables: set[str] = set()
 240      indexed: list[str] = []
 241      for row in rows:
 242          if len(row) != 5:
 243              raise BackupError("That file is not a backup made by this app.")
 244          kind, name, tbl_name, rootpage, sql = row
 245          if not (isinstance(kind, str) and isinstance(name, str) and isinstance(tbl_name, str) and isinstance(rootpage, int)):
 246              raise BackupError("That file is not a backup made by this app.")
 247          if sql is not None:
 248              if not isinstance(sql, str) or len(sql) > _MAX_SCHEMA_SQL or "\x00" in sql or ";" in sql:
 249                  raise BackupError("That file is not a backup made by this app (its schema holds something this app does not write).")
 250          if kind == "table":
 251              if sql is None or not sql.startswith(_TABLE_PREFIX):
 252                  if sql is not None and _VIRTUAL_WORD.search(sql):
 253                      raise BackupError("That file is not a backup made by this app (it declares a virtual table).")
 254                  raise BackupError("That file is not a backup made by this app (its schema holds something this app does not write).")
 255              if _VIRTUAL_WORD.search(sql):
 256                  raise BackupError("That file is not a backup made by this app (it declares a virtual table).")
 257              if rootpage <= 0 or name != tbl_name or name in tables:
 258                  raise BackupError("That file is not a backup made by this app (its schema is inconsistent).")
 259              if name.lower().startswith("sqlite_") and name.lower() not in _INTERNAL_TABLES:
 260                  raise BackupError("That file is not a backup made by this app (its schema is inconsistent).")
 261              tables.add(name)
 262          elif kind == "index":
 263              if rootpage <= 0:
 264                  raise BackupError("That file is not a backup made by this app (its schema is inconsistent).")
 265              if sql is None:
 266                  if not name.startswith("sqlite_autoindex_"):
 267                      raise BackupError("That file is not a backup made by this app (its schema holds something this app does not write).")
 268              elif not sql.startswith(_INDEX_PREFIXES) or _VIRTUAL_WORD.search(sql):
 269                  raise BackupError("That file is not a backup made by this app (its schema holds something this app does not write).")
 270              indexed.append(tbl_name)
 271          else:                                       # a view, a trigger or anything else: this app writes none
 272              raise BackupError("That file is not a backup made by this app (its schema holds something this app does not write).")
 273      if any(t not in tables for t in indexed):
 274          raise BackupError("That file is not a backup made by this app (its schema is inconsistent).")
 275      return tables
 276  
 277  
 278  def _check_sqlite(path: Path) -> sqlite3.Connection:
 279      """Open a candidate database read-only and make sure it is whole and is ours."""
 280      with open(path, "rb") as fh:
 281          if fh.read(16) != b"SQLite format 3\x00":
 282              raise BackupError("That file is not a backup made by this app.")
 283      conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
 284      try:
 285          try:
 286              # An uploaded file is untrusted input to the system SQLite library, which has unfixed FTS5 flaws in Debian 13
 287              # (docs/release/finding-register.json). This app has no virtual table, so the stored schema is validated first, from
 288              # its text alone, and anything this app did not write refuses the file BEFORE any statement that could connect a
 289              # virtual table or parse an index (the integrity check does, PRAGMA table_list does too). The schema is also not
 290              # trusted to run functions. While the schema is read, an authorizer lets the connection read the schema table only.
 291              conn.execute("PRAGMA trusted_schema=OFF")
 292              conn.set_authorizer(_schema_only)
 293              try:
 294                  rows = conn.execute("SELECT type, name, tbl_name, rootpage, sql FROM sqlite_master").fetchall()
 295              finally:
 296                  conn.set_authorizer(None)
 297              tables = _schema_preflight(rows)
 298              ok = conn.execute("PRAGMA integrity_check").fetchone()[0]
 299          except sqlite3.DatabaseError as exc:
 300              raise BackupError("That file is damaged and cannot be read.") from exc
 301          if ok != "ok":
 302              raise BackupError("That backup is damaged (the integrity check failed).")
 303          if not REQUIRED_TABLES <= tables:
 304              raise BackupError("That file is not a backup made by this app.")
 305      except BackupError:
 306          conn.close()
 307          raise
 308      return conn
 309  
 310  
 311  def _schema_only(action, arg1, arg2, dbname, source):
 312      """Authorizer for the schema read: a SELECT of the columns of sqlite_master and nothing else."""
 313      if action == sqlite3.SQLITE_SELECT:
 314          return sqlite3.SQLITE_OK
 315      if action == sqlite3.SQLITE_READ and arg1 in ("sqlite_master", "sqlite_schema"):
 316          return sqlite3.SQLITE_OK
 317      return sqlite3.SQLITE_DENY
 318  
```

## lines 320-366: create_backup (calls _check_sqlite on its own snapshot)
```python
 320  def create_backup(kind: str = "manual") -> dict:
 321      assert kind in KINDS
 322      src_path = _require_supported()
 323      d = backup_dir()
 324      stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
 325      final = d / f"adguard-admin-{stamp}-{kind}.db.gz"
 326      n = 1
 327      while final.exists():                       # two in the same second (a manual one while the schedule fires)
 328          n += 1
 329          final = d / f"adguard-admin-{(datetime.now(timezone.utc) + timedelta(seconds=n)).strftime('%Y%m%d-%H%M%S')}-{kind}.db.gz"
 330      fd, raw = tempfile.mkstemp(prefix=".snapshot-", suffix=".db", dir=d)
 331      os.close(fd)
 332      tmp_gz = Path(str(final) + ".part")
 333      try:
 334          src = sqlite3.connect(str(src_path), timeout=30)
 335          try:
 336              dst = sqlite3.connect(raw)
 337              try:
 338                  src.backup(dst)
 339              finally:
 340                  dst.close()
 341          finally:
 342              src.close()
 343          _check_sqlite(Path(raw)).close()         # never keep a backup that cannot be read back
 344          with open(raw, "rb") as fi, open(tmp_gz, "wb") as fo:
 345              os.fchmod(fo.fileno(), 0o600)
 346              with gzip.GzipFile(fileobj=fo, mode="wb", compresslevel=6, mtime=0) as gz:
 347                  shutil.copyfileobj(fi, gz, 1024 * 1024)
 348          os.replace(tmp_gz, final)
 349          digest = sha256_file(final)
 350          sum_file = sum_path(final)
 351          sum_file.write_text(f"{digest}  {final.name}\n")       # the usual format: `sha256sum -c` understands it
 352          os.chmod(sum_file, 0o600)
 353      except BackupError:
 354          raise
 355      except Exception as exc:
 356          logger.exception("Backup failed")
 357          raise BackupError(f"Could not write the backup: {exc}") from exc
 358      finally:
 359          for p in (raw, tmp_gz):
 360              try:
 361                  os.unlink(p)
 362              except OSError:
 363                  pass
 364      logger.warning("Backup written: %s (%d bytes)", final.name, final.stat().st_size)
 365      return {"name": final.name, "kind": kind, "size": final.stat().st_size, "sha256": digest}
 366  
```

## lines 424-488: _unpack, _same_key_check, restore_from
```python
 424  def _unpack(gz_path: Path) -> Path:
 425      """Decompress to a temp file beside the backups, refusing anything absurdly large."""
 426      fd, raw = tempfile.mkstemp(prefix=".restore-", suffix=".db", dir=backup_dir())
 427      total = 0
 428      try:
 429          with os.fdopen(fd, "wb") as fo:
 430              try:
 431                  with gzip.open(gz_path, "rb") as fi:
 432                      while chunk := fi.read(1024 * 1024):
 433                          total += len(chunk)
 434                          if total > MAX_RESTORE_BYTES:
 435                              raise BackupError("That file is too large to be one of our backups.")
 436                          fo.write(chunk)
 437              except (OSError, EOFError) as exc:
 438                  raise BackupError("That file is not a backup made by this app.") from exc
 439      except BaseException:
 440          os.unlink(raw)
 441          raise
 442      return Path(raw)
 443  
 444  
 445  def _same_key_check(conn: sqlite3.Connection) -> None:
 446      """Stored AdGuard passwords are encrypted with FERNET_KEY; refuse a backup this key cannot open."""
 447      try:
 448          rows = conn.execute("SELECT password_enc FROM server WHERE password_enc IS NOT NULL AND password_enc != '' LIMIT 5").fetchall()
 449      except sqlite3.DatabaseError:
 450          return
 451      for (token,) in rows:
 452          if decrypt_secret(token) is None:
 453              raise BackupError(
 454                  "This backup was made with a different FERNET_KEY, so the saved server passwords could not be read. "
 455                  "Put the original FERNET_KEY (and SECRET_KEY) back in your .env first, then restore again."
 456              )
 457  
 458  
 459  def restore_from(gz_path: Path) -> dict:
 460      """Replace the live database with the contents of a backup. A safety copy of the current one is taken first."""
 461      live = _require_supported()
 462      if verify(gz_path) is False:                   # a saved backup that no longer matches the checksum made with it
 463          raise BackupError("This backup file has changed since it was made (its SHA-256 checksum no longer matches). It was not restored.")
 464      raw = _unpack(gz_path)
 465      try:
 466          conn = _check_sqlite(raw)
 467          try:
 468              _same_key_check(conn)
 469              safety = create_backup("pre-restore")
 470              engine.dispose()                      # drop pooled connections so the file can be overwritten
 471              dest = sqlite3.connect(str(live), timeout=60)
 472              try:
 473                  conn.backup(dest)                 # copies page by page into the live file, WAL included
 474                  dest.commit()
 475              finally:
 476                  dest.close()
 477          finally:
 478              conn.close()
 479      finally:
 480          try:
 481              os.unlink(raw)
 482          except OSError:
 483              pass
 484      engine.dispose()
 485      init_db()                                     # an older backup gets any columns added since
 486      pki.reset_cache()
 487      logger.warning("Database restored from %s (safety copy: %s)", gz_path.name, safety["name"])
 488      return {"safety_copy": safety["name"]}
```

## Call sites (backend/app/routers/backups.py at the same commit)
```python
 257  @router.post("/{name}/restore")
 258  def restore_saved(name: str, payload: RestoreIn, admin: RequireAdmin, tasks: BackgroundTasks, request: Request):
 259      if payload.confirm.strip().lower() != "restore":
 260          raise HTTPException(status_code=422, detail="Type restore to confirm")
 261      before = _alert_setup()
 262      try:
 263          result = backup.restore_from(backup.path_of(name))
 264      except backup.BackupError as exc:
 265          _fail(exc)
 266      tasks.add_task(alerts.notify_backup_restored, admin.username, f"the saved backup {name}", before)
 267      logger.warning("Database restored from %s by %s", name, admin.username)
 268      audit.record(admin.username, "backup.restore", name, "", request)
 269      return result
 272  @router.post("/restore-upload")
 273  def restore_upload(admin: RequireAdmin, tasks: BackgroundTasks, request: Request, file: UploadFile = File(...), confirm: str = Form("")):
 274      if confirm.strip().lower() != "restore":
 275          raise HTTPException(status_code=422, detail="Type restore to confirm")
 276      before = _alert_setup()
 277      fd, tmp = tempfile.mkstemp(prefix=".upload-", suffix=".gz", dir=backup.backup_dir())
 278      size = 0
 279      try:
 280          with os.fdopen(fd, "wb") as out:
 281              while chunk := file.file.read(1024 * 1024):
 282                  size += len(chunk)
 283                  if size > backup.MAX_RESTORE_BYTES:
 284                      raise HTTPException(status_code=413, detail="That file is too large to be one of our backups.")
 285                  out.write(chunk)
 286          try:
 287              result = backup.restore_from(Path(tmp))
 288          except backup.BackupError as exc:
 289              _fail(exc)
 290      finally:
 291          try:
 292              os.unlink(tmp)
 293          except OSError:
 294              pass
 295      tasks.add_task(alerts.notify_backup_restored, admin.username, "an uploaded backup file", before)
 296      logger.warning("Database restored from an uploaded file by %s", admin.username)
 297      audit.record(admin.username, "backup.restore", "uploaded file", "", request)
 298      return result
```
