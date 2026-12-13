"""Which automatic backups to keep: the newest few days, then one per week, then one per month.

Used for the copies on this server and for every remote destination, so the same rule applies
everywhere. A backup is kept when it is one of the newest `daily`, or the newest of one of the
latest `weekly` weeks, or the newest of one of the latest `monthly` months.
"""
from __future__ import annotations

from datetime import datetime


def stamp_of(name: str, name_re) -> datetime | None:
    m = name_re.match(name)
    if not m:
        return None
    try:
        return datetime.strptime(m.group(1), "%Y%m%d-%H%M%S")
    except ValueError:
        return None


def keep_names(names: list[str], name_re, daily: int, weekly: int, monthly: int) -> set[str]:
    """Return the names to keep out of `names` (automatic backups only; others are ignored)."""
    items = sorted(((stamp_of(n, name_re), n) for n in names), key=lambda x: (x[0] or datetime.min), reverse=True)
    items = [(ts, n) for ts, n in items if ts is not None]
    keep = {n for _, n in items[: max(daily, 0)]}
    for limit, bucket in ((weekly, lambda ts: ts.isocalendar()[:2]), (monthly, lambda ts: (ts.year, ts.month))):
        seen: list = []
        for ts, n in items:                        # newest first, so the first one in a bucket is its newest
            b = bucket(ts)
            if b in seen:
                continue
            if len(seen) >= max(limit, 0):
                break
            seen.append(b)
            keep.add(n)
    return keep
