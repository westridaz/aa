"""R6.3 evidence for the SQLite FTS5 findings CVE-2026-154739 and CVE-2026-154740 (TEST-only register entries, review by 2027-01-08).

Both flaws need FTS5 code, which SQLite connects only for a declared virtual table. These tests pin the two facts the entries rest on, next to
the backup-restore guard (test_backup.py::test_a_file_that_declares_a_virtual_table_is_refused_before_anything_touches_it).
"""
import re
from pathlib import Path

from sqlalchemy import inspect, text

from app.database import engine

APP = Path(__file__).resolve().parent.parent / "app"
FTS = re.compile(r"(?i:\bfts[345]\b|\bfts5vocab\b|CREATE\s+VIRTUAL\s+TABLE|\bUSING\s+fts)|\bMATCH\s*['\"?:(]")  # SQL MATCH is upper case; Python's .match( is not


def test_the_backend_never_declares_or_queries_a_full_text_table():
    hits = []
    for p in APP.rglob("*.py"):
        if p.name == "backup.py":      # the guard itself names the words it refuses
            continue
        for n, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
            if FTS.search(line):
                hits.append(f"{p.relative_to(APP)}:{n}")
    assert hits == [], hits


def test_the_schema_the_application_creates_has_no_virtual_table():
    with engine.connect() as c:
        rows = c.execute(text("select name, sql from sqlite_master")).all()
    assert rows, "the schema was not created"
    assert [r[0] for r in rows if r[1] and re.search(r"\bVIRTUAL\b|\bUSING\b", r[1], re.I)] == []
    assert not any(n.startswith("fts") for n in inspect(engine).get_table_names())
