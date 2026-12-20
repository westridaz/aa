"""R6.3 C8 combined acceptance (GAP-1, GAP-2, GAP-3): helpers and judges. Standard library only. PREPARED, NOT RUN LIVE.

Everything here is a pure function over data the run reads (a SQLite file, an HTTP answer, a host snapshot), so each judge has a unit test, and the
GAP-3 judges are also exercised in `test_c8_gap3_real.py` against the real backend code of two source versions (the pinned earlier release and this one).
A judge returns (passed: bool, why: str). It never turns a missing fact into a pass."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import urllib.error
import urllib.parse
import urllib.request

# Tables that change by themselves while a manager runs (journals, samples, observations): not part of the "preserved records" claim.
VOLATILE_TABLES = {"auditentry", "metricsample", "unboundobservation", "listevent", "emailtoken"}
# Columns that the running manager (or a login) rewrites by design; identity, ownership and configuration columns are NOT in this pattern.
VOLATILE_COLUMNS = re.compile(r"(^|_)(last_|status|seen|checked|synced|updated|error|info|agent_state|runtime|health|token_version|in_sync)|_at$")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------------------------------------------------------------------------------- database
def snapshot(src: str, dst: str) -> str:
    """A consistent copy through SQLite's own backup API. The manager runs SQLite in WAL mode: a plain file copy of manager.db silently misses everything
    still in manager.db-wal (found while validating this procedure locally: the first 'backup' held no rows). Returns the copy's SHA-256."""
    a = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
    b = sqlite3.connect(dst)
    try:
        a.backup(b)
        b.execute("pragma journal_mode=delete")
    finally:
        b.close(); a.close()
    return sha256_file(dst)


def schema_of(db: str) -> dict[str, dict[str, dict]]:
    """{table: {column: {type, notnull, default, pk}}} read from the file with PRAGMA table_info (read-only open)."""
    out: dict[str, dict[str, dict]] = {}
    with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as c:
        for (t,) in c.execute("select name from sqlite_master where type='table' and name not like 'sqlite_%' order by 1"):
            out[t] = {r[1]: {"type": (r[2] or "").upper(), "notnull": bool(r[3]), "default": r[4], "pk": bool(r[5])} for r in c.execute(f'pragma table_info("{t}")')}
    return out


def integrity(db: str) -> tuple[bool, str]:
    with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as c:
        res = [r[0] for r in c.execute("pragma integrity_check")]
        fk = list(c.execute("pragma foreign_key_check"))
    ok = res == ["ok"] and not fk
    return ok, f"integrity_check={res} foreign_key_violations={len(fk)}"


def judge_additive(old: dict, new: dict) -> tuple[bool, str]:
    """The upgrade only ADDED: no table or column of the earlier release is gone, none changed type or primary-key status, and every new column
    can be empty (nullable or with a default) so the earlier rows stay valid."""
    problems, added_t, added_c = [], [], []
    for t, cols in old.items():
        if t not in new:
            problems.append(f"table {t} was removed")
            continue
        for c, d in cols.items():
            n = new[t].get(c)
            if n is None:
                problems.append(f"column {t}.{c} was removed")
            elif n["type"] != d["type"] or n["pk"] != d["pk"]:
                problems.append(f"column {t}.{c} changed {d['type']}/pk={d['pk']} -> {n['type']}/pk={n['pk']}")
        for c, n in new[t].items():
            if c not in cols:
                added_c.append(f"{t}.{c}")
                if n["notnull"] and n["default"] is None and not n["pk"]:
                    problems.append(f"new column {t}.{c} is NOT NULL without a default")
    added_t = sorted(set(new) - set(old))
    why = f"added tables {added_t}; added columns {sorted(added_c)}"
    return (not problems), ("; ".join(problems) + " | " if problems else "") + why


def row_fingerprints(db: str, old_schema: dict) -> dict[str, dict]:
    """Per table of the EARLIER release: {rows, sha256} over the stable columns the earlier release already had, ordered by the first column."""
    out: dict[str, dict] = {}
    with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as c:
        for t, cols in old_schema.items():
            if t in VOLATILE_TABLES:
                continue
            keep = [x for x in cols if not VOLATILE_COLUMNS.search(x)]
            if not keep:
                continue
            q = 'select ' + ",".join(f'"{x}"' for x in keep) + f' from "{t}" order by 1'
            try:
                rows = [list(r) for r in c.execute(q)]
            except sqlite3.OperationalError as exc:
                out[t] = {"error": str(exc)}
                continue
            out[t] = {"rows": len(rows), "columns": keep, "sha256": hashlib.sha256(json.dumps(rows, default=str, sort_keys=True).encode()).hexdigest()}
    return out


def judge_rows_preserved(before: dict, after: dict) -> tuple[bool, str]:
    bad = [f"{t}: {before[t].get('rows')} rows -> {after.get(t, {}).get('rows')}" for t in before if after.get(t, {}).get("sha256") != before[t].get("sha256") or "error" in before[t] or "error" in after.get(t, {})]
    n = sum(v.get("rows", 0) for v in before.values())
    return (not bad), (f"changed: {bad}" if bad else f"{len(before)} tables, {n} rows identical (stable columns)")


def judge_seed_present(fp: dict, minimum: dict) -> tuple[bool, str]:
    """The synthetic data really exists before the upgrade (an empty database would make the preservation check meaningless)."""
    short = {t: (fp.get(t, {}).get("rows", 0), n) for t, n in minimum.items() if fp.get(t, {}).get("rows", 0) < n}
    return (not short), (f"too few rows (have, need): {short}" if short else f"seed present: {({t: fp[t]['rows'] for t in minimum})}")


# ------------------------------------------------------------------------------------------------------------------------------- HTTP
class Api:
    def __init__(self, base: str, user: str = "admin", password: str = ""):
        self.base, self.user, self.password, self.token = base.rstrip("/"), user, password, ""

    def call(self, method: str, path: str, body=None, form=None, auth=True, timeout=60):
        data, hdr = None, {}
        if form is not None:
            data, hdr["Content-Type"] = urllib.parse.urlencode(form).encode(), "application/x-www-form-urlencoded"
        elif body is not None:
            data, hdr["Content-Type"] = json.dumps(body).encode(), "application/json"
        if auth and self.token:
            hdr["Authorization"] = "Bearer " + self.token
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=hdr)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw, code = r.read(), r.status
        except urllib.error.HTTPError as e:
            raw, code = e.read(), e.code
        try:
            return code, json.loads(raw or b"null")
        except ValueError:
            return code, {"raw": raw.decode("utf-8", "replace")[:300]}

    def login(self):
        code, j = self.call("POST", "/api/auth/token", form={"username": self.user, "password": self.password}, auth=False)
        if code != 200 or "access_token" not in (j or {}):
            raise RuntimeError(f"login failed: {code} {str(j)[:120]}")
        self.token = j["access_token"]

    def get(self, p, **k): return self.call("GET", p, **k)
    def post(self, p, body=None, **k): return self.call("POST", p, body=body if body is not None else {}, **k)
    def put(self, p, body=None, **k): return self.call("PUT", p, body=body if body is not None else {}, **k)


# ------------------------------------------------------------------------------------------------------------------------------- refusals and host facts
REFUSAL_WORDS = ("does not manage", "not manage", "installation AdGuard Admin made", "no preview")


def judge_refused(code: int, body, *, host_before, host_after) -> tuple[bool, str]:
    """A C7 lifecycle request on a non-managed Unbound is REFUSED (HTTP 409 with the manager's own refusal text) and the host is byte-identical afterwards."""
    detail = (body or {}).get("detail", "") if isinstance(body, dict) else str(body)
    if code != 409:
        return False, f"expected HTTP 409, got {code}: {str(detail)[:120]}"
    if not any(w in str(detail) for w in REFUSAL_WORDS):
        return False, f"409 without the manager's refusal text: {str(detail)[:160]}"
    if host_before != host_after:
        return False, f"the host changed although the request was refused: {host_before} != {host_after}"
    return True, f"refused (409): {str(detail)[:110]}"


def judge_no_new_apt_transaction(before: str, after: str) -> tuple[bool, str]:
    return (before == after), f"/var/log/apt/history.log checksum before {before[:12]} after {after[:12]}"


def judge_loopback_only(ss_lines: list[str], port: int) -> tuple[bool, str]:
    """Every listener on `port` is on 127.0.0.1 or [::1]; at least one exists."""
    mine = [l for l in ss_lines if re.search(rf"[:\]]{port}\s", l + " ")]
    bad = [l for l in mine if not re.search(rf"(127\.0\.0\.1|\[::1\]):{port}\s", l + " ")]
    return (bool(mine) and not bad), f"{len(mine)} listener(s) on {port}; non-loopback: {bad}"


def summary(results: list[tuple[bool, str]], minimum: int) -> tuple[bool, str]:
    fails = [m for ok, m in results if not ok]
    return (not fails and len(results) >= minimum), f"{len(results) - len(fails)} PASS, {len(fails)} FAIL ({len(results)} checks; minimum {minimum})"
