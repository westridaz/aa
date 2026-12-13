from datetime import datetime, timedelta

from app import backup
from app.retention import keep_names


def _names(days, start=datetime(2027, 3, 31, 3, 0, 0)):
    return [f"adguard-admin-{(start - timedelta(days=i)).strftime('%Y%m%d-%H%M%S')}-auto.db.gz" for i in range(days)]


def test_keeps_daily_then_one_per_week_and_month():
    names = _names(200)
    kept = keep_names(names, backup.NAME_RE, 7, 4, 3)
    assert set(names[:7]) <= kept                       # the newest seven days
    assert names[0] in kept                              # the newest is always there
    weeks = {datetime.strptime(n.split("-")[2] + n.split("-")[3][:0], "%Y%m%d").isocalendar()[:2] for n in kept}
    assert len(kept) <= 7 + 4 + 3
    assert len(kept) > 7                                 # older ones survive as weekly/monthly
    assert len(weeks) >= 5


def test_never_removes_everything_and_ignores_other_kinds():
    names = _names(3) + ["adguard-admin-20200101-000000-manual.db.gz", "notes.txt"]
    kept = keep_names(names, backup.NAME_RE, 1, 0, 0)
    assert kept == {sorted(_names(3))[-1]}               # newest automatic one only; manual/foreign names are not its business


def test_prune_only_touches_automatic_and_keeps_more_than_before(tmp_path, monkeypatch):
    monkeypatch.setattr(backup, "backup_dir", lambda: tmp_path)
    for n in _names(40):
        (tmp_path / n).write_bytes(b"x")
    manual = tmp_path / "adguard-admin-20190101-000000-manual.db.gz"
    manual.write_bytes(b"x")
    removed = backup.prune(10, 4, 12)
    left = [p.name for p in tmp_path.iterdir()]
    assert manual.name in left                            # manual is never pruned
    assert len([n for n in left if n.endswith("-auto.db.gz")]) >= 10   # at least what plain "keep 10" kept
    assert removed == 40 - len([n for n in left if n.endswith("-auto.db.gz")])
