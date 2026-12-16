"""R6.2.7 evidence for the SQLite finding CVE-2026-119586 (the sqlite3 shell's .recover command).

The flaw is in the command-line shell, not the library. It is reachable only if something runs the shell. These tests pin the
facts the proposed applicability statement rests on, so a later change that starts a process, loads an extension or
runs SQL from a script fails here instead of silently invalidating the statement.
"""
import re
from pathlib import Path

APP = Path(__file__).resolve().parent.parent / "app"
EXEC = re.compile(r"\b(subprocess|os\.system|os\.popen|os\.exec\w*|os\.spawn\w*|create_subprocess\w*|pty\.spawn)\b")
SQL_SCRIPT = re.compile(r"executescript|load_extension|enable_load_extension|\.recover\b|iterdump|\.shell\b|\.system\b|sqlite3 -|\"sqlite3\"|'sqlite3'")


def _sources():
    for p in APP.rglob("*.py"):
        yield p, p.read_text(errors="replace")


def test_the_backend_never_starts_a_process():
    hits = [str(p.relative_to(APP)) for p, s in _sources() if EXEC.search(s)]
    assert hits == [], hits


def test_the_backend_never_runs_sql_text_from_a_file_or_loads_an_extension():
    hits = [str(p.relative_to(APP)) for p, s in _sources() if SQL_SCRIPT.search(s)]
    assert hits == [], hits


def test_restore_reaches_sqlite_only_through_the_library_api():
    s = (APP / "backup.py").read_text()
    # an uploaded file is opened read-only through the library, checked, and copied with the online backup API
    assert 'mode=ro' in s and "PRAGMA trusted_schema=OFF" in s and "conn.backup(dest)" in s
    assert "executescript" not in s and "subprocess" not in s
