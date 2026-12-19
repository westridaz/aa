"""Backups of the app's own database: users, servers, zones, lists, settings, history.

A backup is a consistent snapshot of the SQLite file (taken with SQLite's online backup, so the app
keeps running), compressed, checked, and stored in a folder next to the database. It deliberately
does NOT contain SECRET_KEY or FERNET_KEY: those live in the .env file, and a backup that carried
the key to its own secrets would not protect anything if it leaked. The list source files are not
included either, because the app downloads them again.
"""
from __future__ import annotations

import asyncio
import gzip
import hashlib
import logging
import os
import re
import shutil
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlmodel import Session

from . import pki
from .config import settings
from .database import engine, init_db
from .models import AppSetting
from .security import decrypt_secret

logger = logging.getLogger("adguard_admin.backup")

SETTINGS_KEY = "backup"
STATE_KEY = "backup_state"
KINDS = ("auto", "manual", "pre-restore")
NAME_RE = re.compile(r"^adguard-admin-(\d{8}-\d{6})-(auto|manual|pre-restore)\.db\.gz$")
KEEP_PRE_RESTORE = 3
MAX_RESTORE_BYTES = 4 * 1024**3
REQUIRED_TABLES = {"user", "server", "appsetting"}
DEFAULTS = {"enabled": True, "time": "03:00", "timezone": "UTC", "keep": 10, "keep_weekly": 4, "keep_monthly": 12}
_TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
RETRY_AFTER_FAILURE = timedelta(minutes=30)


class BackupError(Exception):
    """Something the admin can act on; the message is shown as is."""


# --------------------------------------------------------------------------- #
# where things are
# --------------------------------------------------------------------------- #
def db_path() -> Path | None:
    url = settings.database_url
    if not url.startswith("sqlite:///"):
        return None
    raw = url[len("sqlite:///"):]
    return None if not raw or raw == ":memory:" else Path(raw).resolve()


def supported() -> bool:
    return db_path() is not None


def backup_dir() -> Path:
    d = Path(settings.resolved_backup_dir)
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


def _require_supported() -> Path:
    p = db_path()
    if p is None:
        raise BackupError("Built-in backups work with the default SQLite database. Back up your database server instead.")
    return p


# --------------------------------------------------------------------------- #
# settings and state
# --------------------------------------------------------------------------- #
def valid_timezone(name: str) -> bool:
    try:
        ZoneInfo(name)
        return True
    except (ZoneInfoNotFoundError, ValueError, OSError):
        return False


def _count(v, default: int, lo: int, hi: int) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi else default


def get_settings(session: Session) -> dict:
    row = session.get(AppSetting, SETTINGS_KEY)
    saved = row.value if row and isinstance(row.value, dict) else {}
    tz = saved.get("timezone", DEFAULTS["timezone"])
    keep = saved.get("keep", DEFAULTS["keep"])
    t = saved.get("time", DEFAULTS["time"])
    return {
        "saved": row is not None,
        "enabled": bool(saved.get("enabled", DEFAULTS["enabled"])),
        "time": t if isinstance(t, str) and _TIME_RE.match(t) else DEFAULTS["time"],
        "timezone": tz if isinstance(tz, str) and valid_timezone(tz) else DEFAULTS["timezone"],
        "keep": keep if isinstance(keep, int) and 1 <= keep <= 365 else DEFAULTS["keep"],
        "keep_weekly": _count(saved.get("keep_weekly"), DEFAULTS["keep_weekly"], 0, 520),
        "keep_monthly": _count(saved.get("keep_monthly"), DEFAULTS["keep_monthly"], 0, 240),
    }


def save_settings(session: Session, data: dict) -> None:
    row = session.get(AppSetting, SETTINGS_KEY)
    if row is None:
        row = AppSetting(key=SETTINGS_KEY, value=data)
    else:
        row.value = data
    session.add(row)
    session.commit()


def get_state(session: Session) -> dict:
    row = session.get(AppSetting, STATE_KEY)
    return dict(row.value) if row and isinstance(row.value, dict) else {}


def _set_state(session: Session, **changes) -> None:
    state = get_state(session)
    state.update(changes)
    row = session.get(AppSetting, STATE_KEY)
    if row is None:
        row = AppSetting(key=STATE_KEY, value=state)
    else:
        row.value = state
    session.add(row)
    session.commit()


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds")


def next_run(s: dict, state: dict, now: datetime | None = None) -> str | None:
    """When the next scheduled backup is due, as a UTC timestamp, or None when it is off."""
    if not s["enabled"]:
        return None
    tz = ZoneInfo(s["timezone"])
    now = (now or datetime.now(timezone.utc)).astimezone(tz)
    hh, mm = (int(x) for x in s["time"].split(":"))
    due = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if state.get("last_day") == now.date().isoformat():     # today's is done
        due += timedelta(days=1)
    return due.astimezone(timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds")


# --------------------------------------------------------------------------- #
# the files
# --------------------------------------------------------------------------- #
SUM_SUFFIX = ".sha256"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sum_path(gz: Path) -> Path:
    return gz.with_name(gz.name + SUM_SUFFIX)


def stored_sum(gz: Path) -> str | None:
    """The SHA-256 written next to a backup when it was made, if there is one."""
    try:
        word = sum_path(gz).read_text().split()[0].lower()
    except (OSError, IndexError):
        return None
    return word if re.fullmatch(r"[0-9a-f]{64}", word) else None


def verify(gz: Path) -> bool | None:
    """True if the file still matches its checksum, False if it changed, None if it has none."""
    want = stored_sum(gz)
    return None if want is None else sha256_file(gz) == want


def disk_space() -> dict | None:
    try:
        u = shutil.disk_usage(backup_dir())
    except OSError:
        return None
    return {"free": u.free, "total": u.total}


def list_backups() -> list[dict]:
    out = []
    for p in backup_dir().iterdir():
        m = NAME_RE.match(p.name)
        if not m or not p.is_file():
            continue
        stamp = datetime.strptime(m.group(1), "%Y%m%d-%H%M%S")
        out.append({"name": p.name, "kind": m.group(2), "size": p.stat().st_size, "created_at": stamp.isoformat(timespec="seconds"),
                    "sha256": stored_sum(p)})
    return sorted(out, key=lambda b: b["name"], reverse=True)


def path_of(name: str) -> Path:
    """The file for a backup name. Only names this app made are accepted, so nothing else can be reached."""
    if not NAME_RE.match(name):
        raise BackupError("No such backup")
    p = backup_dir() / name
    if not p.is_file():
        raise BackupError("No such backup")
    return p


# What a database written by this app can contain in its schema. SQLite itself writes the stored text of a table as "CREATE TABLE <name> ..." and of an index
# as "CREATE [UNIQUE] INDEX <name> ..." whatever the original spelling was, so an exact, case-sensitive prefix is a property of every honest file.
# Anything else (a virtual table, a view, a trigger, a different spelling of CREATE, a comment, a second statement) is not something this app made.
_TABLE_PREFIX = "CREATE TABLE "
_INDEX_PREFIXES = ("CREATE INDEX ", "CREATE UNIQUE INDEX ")
_VIRTUAL_WORD = re.compile(r"\bVIRTUAL\b|\bUSING\b", re.IGNORECASE)
_INTERNAL_TABLES = {"sqlite_sequence", "sqlite_stat1", "sqlite_stat2", "sqlite_stat3", "sqlite_stat4"}
_MAX_SCHEMA_OBJECTS = 500
_MAX_SCHEMA_SQL = 64 * 1024


def _schema_preflight(rows: list[tuple]) -> set[str]:
    """Decide from the stored schema text alone whether this file may be examined any further. Fail closed: the first thing
    this app did not produce refuses the file. Returns the table names.

    It runs on the rows of one `SELECT ... FROM sqlite_master` and on nothing else. That statement reads the schema table;
    SQLite parses each stored entry but connects a virtual table's module only when a statement refers to that table
    (sqlite3VtabCallConnect, reached from sqlite3LocateTable and from PRAGMAs such as table_list, table_info and
    integrity_check). So nothing here can start FTS5 code, and nothing that can (integrity_check, table_list, a query on an
    application table) is allowed to run before this has accepted the file."""
    if len(rows) > _MAX_SCHEMA_OBJECTS:
        raise BackupError("That file is not a backup made by this app (its schema is too large).")
    tables: set[str] = set()
    indexed: list[str] = []
    for row in rows:
        if len(row) != 5:
            raise BackupError("That file is not a backup made by this app.")
        kind, name, tbl_name, rootpage, sql = row
        if not (isinstance(kind, str) and isinstance(name, str) and isinstance(tbl_name, str) and isinstance(rootpage, int)):
            raise BackupError("That file is not a backup made by this app.")
        if sql is not None:
            if not isinstance(sql, str) or len(sql) > _MAX_SCHEMA_SQL or "\x00" in sql or ";" in sql:
                raise BackupError("That file is not a backup made by this app (its schema holds something this app does not write).")
        if kind == "table":
            if sql is None or not sql.startswith(_TABLE_PREFIX):
                if sql is not None and _VIRTUAL_WORD.search(sql):
                    raise BackupError("That file is not a backup made by this app (it declares a virtual table).")
                raise BackupError("That file is not a backup made by this app (its schema holds something this app does not write).")
            if _VIRTUAL_WORD.search(sql):
                raise BackupError("That file is not a backup made by this app (it declares a virtual table).")
            if rootpage <= 0 or name != tbl_name or name in tables:
                raise BackupError("That file is not a backup made by this app (its schema is inconsistent).")
            if name.lower().startswith("sqlite_") and name.lower() not in _INTERNAL_TABLES:
                raise BackupError("That file is not a backup made by this app (its schema is inconsistent).")
            tables.add(name)
        elif kind == "index":
            if rootpage <= 0:
                raise BackupError("That file is not a backup made by this app (its schema is inconsistent).")
            if sql is None:
                if not name.startswith("sqlite_autoindex_"):
                    raise BackupError("That file is not a backup made by this app (its schema holds something this app does not write).")
            elif not sql.startswith(_INDEX_PREFIXES) or _VIRTUAL_WORD.search(sql):
                raise BackupError("That file is not a backup made by this app (its schema holds something this app does not write).")
            indexed.append(tbl_name)
        else:                                       # a view, a trigger or anything else: this app writes none
            raise BackupError("That file is not a backup made by this app (its schema holds something this app does not write).")
    if any(t not in tables for t in indexed):
        raise BackupError("That file is not a backup made by this app (its schema is inconsistent).")
    return tables


def _check_sqlite(path: Path) -> sqlite3.Connection:
    """Open a candidate database read-only and make sure it is whole and is ours."""
    with open(path, "rb") as fh:
        if fh.read(16) != b"SQLite format 3\x00":
            raise BackupError("That file is not a backup made by this app.")
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        try:
            # An uploaded file is untrusted input to the system SQLite library, which has unfixed FTS5 flaws in Debian 13
            # (docs/release/finding-register.json). This app has no virtual table, so the stored schema is validated first, from
            # its text alone, and anything this app did not write refuses the file BEFORE any statement that could connect a
            # virtual table or parse an index (the integrity check does, PRAGMA table_list does too). The schema is also not
            # trusted to run functions. While the schema is read, an authorizer lets the connection read the schema table only.
            conn.execute("PRAGMA trusted_schema=OFF")
            conn.set_authorizer(_schema_only)
            try:
                rows = conn.execute("SELECT type, name, tbl_name, rootpage, sql FROM sqlite_master").fetchall()
            finally:
                conn.set_authorizer(None)
            tables = _schema_preflight(rows)
            ok = conn.execute("PRAGMA integrity_check").fetchone()[0]
        except sqlite3.DatabaseError as exc:
            raise BackupError("That file is damaged and cannot be read.") from exc
        if ok != "ok":
            raise BackupError("That backup is damaged (the integrity check failed).")
        if not REQUIRED_TABLES <= tables:
            raise BackupError("That file is not a backup made by this app.")
    except BackupError:
        conn.close()
        raise
    return conn


def _schema_only(action, arg1, arg2, dbname, source):
    """Authorizer for the schema read: a SELECT of the columns of sqlite_master and nothing else."""
    if action == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ and arg1 in ("sqlite_master", "sqlite_schema"):
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def create_backup(kind: str = "manual") -> dict:
    assert kind in KINDS
    src_path = _require_supported()
    d = backup_dir()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    final = d / f"adguard-admin-{stamp}-{kind}.db.gz"
    n = 1
    while final.exists():                       # two in the same second (a manual one while the schedule fires)
        n += 1
        final = d / f"adguard-admin-{(datetime.now(timezone.utc) + timedelta(seconds=n)).strftime('%Y%m%d-%H%M%S')}-{kind}.db.gz"
    fd, raw = tempfile.mkstemp(prefix=".snapshot-", suffix=".db", dir=d)
    os.close(fd)
    tmp_gz = Path(str(final) + ".part")
    try:
        src = sqlite3.connect(str(src_path), timeout=30)
        try:
            dst = sqlite3.connect(raw)
            try:
                src.backup(dst)
            finally:
                dst.close()
        finally:
            src.close()
        _check_sqlite(Path(raw)).close()         # never keep a backup that cannot be read back
        with open(raw, "rb") as fi, open(tmp_gz, "wb") as fo:
            os.fchmod(fo.fileno(), 0o600)
            with gzip.GzipFile(fileobj=fo, mode="wb", compresslevel=6, mtime=0) as gz:
                shutil.copyfileobj(fi, gz, 1024 * 1024)
        os.replace(tmp_gz, final)
        digest = sha256_file(final)
        sum_file = sum_path(final)
        sum_file.write_text(f"{digest}  {final.name}\n")       # the usual format: `sha256sum -c` understands it
        os.chmod(sum_file, 0o600)
    except BackupError:
        raise
    except Exception as exc:
        logger.exception("Backup failed")
        raise BackupError(f"Could not write the backup: {exc}") from exc
    finally:
        for p in (raw, tmp_gz):
            try:
                os.unlink(p)
            except OSError:
                pass
    logger.warning("Backup written: %s (%d bytes)", final.name, final.stat().st_size)
    return {"name": final.name, "kind": kind, "size": final.stat().st_size, "sha256": digest}


def prune(keep: int, weekly: int = 0, monthly: int = 0) -> int:
    """Automatic backups: keep the newest `keep`, then one per week and one per month (see retention.py).
    The last few pre-restore ones stay too; manual ones are never removed."""
    from . import retention
    removed = 0
    autos = [b["name"] for b in list_backups() if b["kind"] == "auto"]
    keepers = retention.keep_names(autos, NAME_RE, keep, weekly, monthly)
    doomed = [n for n in autos if n not in keepers]
    doomed += [b["name"] for b in [b for b in list_backups() if b["kind"] == "pre-restore"][KEEP_PRE_RESTORE:]]
    for name in doomed:
        try:
            (backup_dir() / name).unlink()
            sum_path(backup_dir() / name).unlink(missing_ok=True)
            removed += 1
        except OSError:
            pass
    return removed


def offsite_status(session: Session) -> dict:
    """How the last copy went, per destination id: {ok_at, ok_name, error, error_at}."""
    st = get_state(session).get("offsite")
    return st if isinstance(st, dict) else {}


def offsite_copy(session: Session, name: str, only: str | None = None) -> list[dict]:
    """Copy one local backup to every enabled off-server destination (or just `only`).
    Returns the destinations that failed, as [{id, name, error}]; empty when all went well or none are set up."""
    from . import backup_offsite
    results = backup_offsite.push_all(session, backup_dir() / name, name, NAME_RE, only)
    status = dict(offsite_status(session))
    now = _now_iso()
    for r in results:
        cur = dict(status.get(r["id"], {}))
        if r["error"]:
            cur.update(error=r["error"], error_at=now)
            logger.error("Off-server copy to %s failed: %s", r["name"], r["error"])
        else:
            local = backup_dir() / name
            cur.update(ok_at=now, ok_name=name, error=None, error_at=None,
                       ok_size=local.stat().st_size if local.is_file() else None, ok_sha=stored_sum(local) if local.is_file() else None)
        status[r["id"]] = cur
    if results:
        _set_state(session, offsite=status)
    return [r for r in results if r["error"]]


def delete_backup(name: str) -> None:
    p = path_of(name)
    p.unlink()
    sum_path(p).unlink(missing_ok=True)


# --------------------------------------------------------------------------- #
# restore
# --------------------------------------------------------------------------- #
def _unpack(gz_path: Path) -> Path:
    """Decompress to a temp file beside the backups, refusing anything absurdly large."""
    fd, raw = tempfile.mkstemp(prefix=".restore-", suffix=".db", dir=backup_dir())
    total = 0
    try:
        with os.fdopen(fd, "wb") as fo:
            try:
                with gzip.open(gz_path, "rb") as fi:
                    while chunk := fi.read(1024 * 1024):
                        total += len(chunk)
                        if total > MAX_RESTORE_BYTES:
                            raise BackupError("That file is too large to be one of our backups.")
                        fo.write(chunk)
            except (OSError, EOFError) as exc:
                raise BackupError("That file is not a backup made by this app.") from exc
    except BaseException:
        os.unlink(raw)
        raise
    return Path(raw)


def _same_key_check(conn: sqlite3.Connection) -> None:
    """Stored AdGuard passwords are encrypted with FERNET_KEY; refuse a backup this key cannot open."""
    try:
        rows = conn.execute("SELECT password_enc FROM server WHERE password_enc IS NOT NULL AND password_enc != '' LIMIT 5").fetchall()
    except sqlite3.DatabaseError:
        return
    for (token,) in rows:
        if decrypt_secret(token) is None:
            raise BackupError(
                "This backup was made with a different FERNET_KEY, so the saved server passwords could not be read. "
                "Put the original FERNET_KEY (and SECRET_KEY) back in your .env first, then restore again."
            )


def restore_from(gz_path: Path) -> dict:
    """Replace the live database with the contents of a backup. A safety copy of the current one is taken first."""
    live = _require_supported()
    if verify(gz_path) is False:                   # a saved backup that no longer matches the checksum made with it
        raise BackupError("This backup file has changed since it was made (its SHA-256 checksum no longer matches). It was not restored.")
    raw = _unpack(gz_path)
    try:
        conn = _check_sqlite(raw)
        try:
            _same_key_check(conn)
            safety = create_backup("pre-restore")
            engine.dispose()                      # drop pooled connections so the file can be overwritten
            dest = sqlite3.connect(str(live), timeout=60)
            try:
                conn.backup(dest)                 # copies page by page into the live file, WAL included
                dest.commit()
            finally:
                dest.close()
        finally:
            conn.close()
    finally:
        try:
            os.unlink(raw)
        except OSError:
            pass
    engine.dispose()
    init_db()                                     # an older backup gets any columns added since
    pki.reset_cache()
    logger.warning("Database restored from %s (safety copy: %s)", gz_path.name, safety["name"])
    return {"safety_copy": safety["name"]}


# --------------------------------------------------------------------------- #
# the schedule
# --------------------------------------------------------------------------- #
def run_scheduled(now: datetime | None = None) -> str | None:
    """Make today's backup when it is due. Returns the file name, or None when nothing was due."""
    if not supported():
        return None
    with Session(engine) as session:
        s = get_settings(session)
        if not s["enabled"]:
            return None
        state = get_state(session)
        tz = ZoneInfo(s["timezone"])
        local = (now or datetime.now(timezone.utc)).astimezone(tz)
        hh, mm = (int(x) for x in s["time"].split(":"))
        if (local.hour, local.minute) < (hh, mm) or state.get("last_day") == local.date().isoformat():
            return None
        last_try = state.get("last_attempt_at")
        if last_try and state.get("last_error") and datetime.fromisoformat(last_try) + RETRY_AFTER_FAILURE > datetime.now(timezone.utc).replace(tzinfo=None):
            return None                           # failed a moment ago; wait before trying again
        _set_state(session, last_attempt_at=_now_iso())
        try:
            made = create_backup("auto")
            prune(s["keep"], s["keep_weekly"], s["keep_monthly"])
        except BackupError as exc:
            first = not state.get("last_error")
            _set_state(session, last_error=str(exc), last_error_at=_now_iso())
            if first:                              # one email per run of failures, not one per retry
                from . import alerts
                alerts.notify_backup_failed(str(exc))
            return None
        _set_state(session, last_day=local.date().isoformat(), last_ok_at=_now_iso(), last_ok_name=made["name"], last_error=None, last_error_at=None)
        from . import alerts
        was_failing = any(v.get("error") for v in offsite_status(session).values())
        problems = offsite_copy(session, made["name"])
        if state.get("last_error") or (was_failing and not problems):
            alerts.notify_backup_recovered(made["name"])
        if problems and not was_failing:           # one message per run of failures
            why = "; ".join(f"{p['name']}: {p['error']}" for p in problems)
            alerts.notify_backup_failed(f"The backup was made, but copying it off the server failed: {why}")
        alerts.notify_backup_done(made["name"])
        return made["name"]


async def backup_loop() -> None:
    await asyncio.sleep(45)
    while True:
        try:
            await asyncio.to_thread(run_scheduled)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Scheduled backup check failed")
        await asyncio.sleep(60)
