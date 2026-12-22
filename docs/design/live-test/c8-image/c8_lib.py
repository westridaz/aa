"""R6.3 C8 combined acceptance (GAP-1, GAP-2, GAP-3): helpers and judges. Standard library only. PREPARED, NOT RUN LIVE.

Everything here is a pure function over data the run reads (a SQLite file, an HTTP answer, a host snapshot), so each judge has a unit test, and the
GAP-3 judges are also exercised in `test_c8_gap3_real.py` against the real backend code of two source versions (the pinned earlier release and this one).
A judge returns (passed: bool, why: str). It never turns a missing fact into a pass."""
from __future__ import annotations

import ast
import hashlib
import json
import re
import sqlite3
import sys
import urllib.error
import urllib.parse
import urllib.request

from pathlib import Path  # noqa: E402

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent / "c7-life"))
import c7_helpers as h7  # noqa: E402  (the qualified C7 package inventory, ownership, backup and apt-history judges are REUSED, not rewritten)

# Tables that change by themselves while a manager runs (journals, samples, observations): not part of the "preserved records" claim.
VOLATILE_TABLES = {"auditentry", "metricsample", "unboundobservation", "listevent", "emailtoken"}
# Columns that the running manager (or a login) rewrites by design; identity, ownership and configuration columns are NOT in this pattern.
VOLATILE_COLUMNS = re.compile(r"(^|_)(last_|status|seen|checked|synced|updated|error|info|agent_state|runtime|health|token_version|in_sync)|_at$")      # `managed_state` is deliberately NOT here: it holds persistent ownership information and must survive the migration unchanged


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
            out[t] = {"rows": len(rows), "columns": keep, "sha256": hashlib.sha256(json.dumps(rows, default=str, sort_keys=True).encode()).hexdigest(),
                      # per column, so a failure NAMES the column that changed (run 50678077750 reported only `server: 2 rows -> 2`)
                      "col_sha256": {x: hashlib.sha256(json.dumps([r[i] for r in rows], default=str, sort_keys=True).encode()).hexdigest() for i, x in enumerate(keep)}}
    return out


def judge_rows_preserved(before: dict, after: dict) -> tuple[bool, str]:
    bad = []
    for t, b in before.items():
        a = after.get(t, {})
        if a.get("sha256") != b.get("sha256") or "error" in b or "error" in a:
            cols = sorted(c for c, h in (b.get("col_sha256") or {}).items() if (a.get("col_sha256") or {}).get(c) != h)
            bad.append(f"{t}: {b.get('rows')} rows -> {a.get('rows')}" + (f", changed columns {cols}" if cols else ""))
    n = sum(v.get("rows", 0) for v in before.values())
    return (not bad), (f"changed: {bad}" if bad else f"{len(before)} tables, {n} rows identical (stable columns)")


def judge_seed_present(fp: dict, minimum: dict) -> tuple[bool, str]:
    """The synthetic data really exists before the upgrade (an empty database would make the preservation check meaningless)."""
    short = {t: (fp.get(t, {}).get("rows", 0), n) for t, n in minimum.items() if fp.get(t, {}).get("rows", 0) < n}
    return (not short), (f"too few rows (have, need): {short}" if short else f"seed present: {({t: fp[t]['rows'] for t in minimum})}")


def summarize_preview(code, j) -> dict:
    """A complete, sanitized description of one adopt/preview exchange (status, shape and every field the harness judges). Never raises, whatever came back.
    The preview holds no credentials: it is options, refusals, a short fragment and hashes."""
    d: dict = {"http_status": code, "body_type": type(j).__name__}
    if not isinstance(j, dict):
        d["body"] = repr(j)[:600]
        return d
    d["top_level_keys"] = sorted(j)[:40]
    if "detail" in j or "raw" in j:
        d["error_body"] = {k: j[k] for k in ("detail", "raw") if k in j}
    for k in ("state", "available", "preview_outdated"):
        if k in j:
            d[k] = j[k]
    prev = j.get("preview")
    d["preview_type"] = type(prev).__name__
    if not isinstance(prev, dict):
        return d
    d["preview_keys"] = sorted(prev)[:20]
    d["request"] = prev.get("request")
    resp = prev.get("response")
    d["response_type"] = type(resp).__name__
    if not isinstance(resp, dict):
        d["response"] = repr(resp)[:600]
        return d
    ref = resp.get("refusals")
    frag = resp.get("fragment")
    opts = resp.get("options")
    d["response_keys"] = sorted(resp)[:40]
    d["refusals_type"] = type(ref).__name__
    d["refusals"] = ref if isinstance(ref, list) else repr(ref)[:300]
    d["refusals_equal_empty_list"] = ref == []
    d["fragment_type"] = type(frag).__name__
    d["fragment"] = frag if isinstance(frag, str) else repr(frag)[:300]
    d["fragment_contains_msg_cache_size_64m"] = isinstance(frag, str) and "msg-cache-size: 64m" in frag
    d["preview_hash"] = resp.get("preview_hash")
    d["fragment_sha256"] = resp.get("fragment_sha256")
    d["level"] = resp.get("level"); d["state"] = resp.get("state")
    d["options"] = ([{k: o.get(k) for k in ("name", "requested", "current", "status", "reason")} for o in opts if isinstance(o, dict)] if isinstance(opts, list) else repr(opts)[:300])
    d["notes"] = resp.get("notes"); d["included_by"] = resp.get("included_by"); d["needs_restart"] = resp.get("needs_restart"); d["will_reload"] = resp.get("will_reload")
    return d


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


# ------------------------------------------------------------------------------------------------------------------------------- pinned identities
AGENT_PORT = 18443        # the one port: provisioning token agent_port == the port the generated agent listens on == the guest side of the QEMU forward == the manager's URL port
EXPECTED = {
    "old": {"image": "ghcr.io/westridaz/aa@sha256:beee9a1bce9eca56765fb4523c9f9a6fb61fee0894cf5c844ac4a6a2682eb24f",
            "agent_commit": "063a294b3bb1bf2c0ee97ffb609e00cd3621d763", "agent_tree": "cbd53f1c3fc1b2a2c8783817fb40cc84e643f348", "agent_version": "0.6.0-rc1-dev.cbd53f1c3fc1"},
    "new": {"image": "ghcr.io/westridaz/aa@sha256:02bcc4f5e57ac620e466c2d2c087d8dcc2cb9aef9c92d27e30b2a18595788457",
            "agent_commit": "41ca794f210b6e1a3d19be18ebfdbb227004c2de", "agent_tree": "b3858d7578029b8193373e802f25183fe592605b", "agent_version": "0.6.0-rc1-dev.b3858d757802"},
    # the C8-R1 corrected candidate (agent state-directory fix), used ONLY by the focused GAP-2 run; "new" stays the image of the GAP-1/GAP-3 evidence (run 50682861431)
    "gap2": {"image": "ghcr.io/westridaz/aa@sha256:1cc655038db6983f5ea8216776b90fba4d3a033761ac7e4ac12a07ce7d40f2a7",
             "agent_commit": "4ddd2995ff9dff68e5bd0414b42c382a7d3de44b", "agent_tree": "ef5c1b606bfb44c48fd310891f70dfdae50fd790", "agent_version": "0.6.0-rc1-dev.ef5c1b606bfb"},
    # the R6.3 combined acceptance candidate (C8_MODE=r63): CI run 50807238241, image run 50807238133, candidate commit 05167c1, agent stamped to 88c9cfc (OR-1 safety correction)
    "r63": {"image": "ghcr.io/westridaz/aa@sha256:54ce96ce31ec3e14095dccd7a74fdf7a630d52289dfc0e5634d9c16f31bcb2f8",
            "agent_commit": "88c9cfcd0c49d66cdaba48b9f3a6d2d2a1385f4e", "agent_tree": "af01975dda58bc881e0f56e25a18314e94a49ca8", "agent_version": "0.6.0-rc1-dev.af01975dda58"},
    # the FINAL candidate: impl b8923581 (B5 correction ae8869b, L1 b4ad3f0 and d8c4e48, closure test corrections and register entries), stamp b611445 (image run 51140426745).
    # Superseded candidates: 66f44d61... (run 50826827083), ccf98ee7..., f68f1455... (failed CI on 3554a81).
    "r63t": {"image": "ghcr.io/westridaz/aa@sha256:b27871b09801dae8f1dfc5745cac3c3da1ef8a530c26624b805514876c639106",
             "agent_commit": "b8923581f393d580ccedd1bdb06fdba352084d18", "agent_tree": "25f8a3820750d180a1ceae8cc19dc3898a5e1a23", "agent_version": "0.6.0-rc1-dev.25f8a3820750"},
}


def candidate() -> dict:
    """The identity of the candidate under test: the corrected image in the focused GAP-2 mode, otherwise the combined run's candidate."""
    import os
    mode = os.environ.get("C8_MODE")
    return EXPECTED["gap2" if mode == "gap2-clean" else "r63" if mode in ("r63", "r63diag") else "r63t" if mode == "r63t" else "new"]


def judge_agent_identity(manifest, expect: dict, label: str) -> tuple[bool, str]:
    """The image's own agent manifest (/app/agent-bin/manifest.json) names exactly the expected stamped commit and version, and carries a linux/amd64 checksum."""
    if not isinstance(manifest, dict):
        return False, f"{label}: no agent manifest was read"
    got = {k: manifest.get(k) for k in ("version", "commit")}
    sha = ((manifest.get("files") or {}).get("linux/amd64") or {}).get("sha256", "")
    problems = []
    if got["version"] != expect["agent_version"]:
        problems.append(f"version {got['version']!r} != {expect['agent_version']!r}")
    if got["commit"] != expect["agent_commit"]:
        problems.append(f"commit {got['commit']!r} != {expect['agent_commit']!r}")
    if not re.fullmatch(r"[0-9a-f]{64}", sha or ""):
        problems.append("no linux/amd64 sha256 in the manifest")
    return (not problems), (f"{label}: " + ("; ".join(problems) if problems else f"agent {got['version']} stamped {got['commit'][:12]}, linux/amd64 {sha[:12]}"))


def judge_image_ref(inspect_json, pinned: str) -> tuple[bool, str]:
    """`docker image inspect` of the pulled image lists the pinned digest among its RepoDigests (a tag could have moved; the digest cannot)."""
    try:
        d = inspect_json[0] if isinstance(inspect_json, list) else inspect_json
        digs = d.get("RepoDigests") or []
    except Exception:  # noqa: BLE001
        return False, "docker image inspect was not readable"
    return (pinned in digs), (f"{pinned[-19:]} is among the image's RepoDigests" if pinned in digs else f"pinned digest not in RepoDigests {digs}")


# ------------------------------------------------------------------------------------------------------------------------------- fail closed
# phase -> the least number of recorded checks that can honestly count as "the phase ran": fewer is a FAIL, never a pass.
# phase -> the number of checks the phase records on its success path. It is EXACT, not a rough floor: test_c8_phases_sim.py drives every phase function through the real
# wrapper and asserts equality, so a floor that could never be met (a phase that can never pass) or one that hides a check that stopped running cannot be committed.
MIN_CHECKS = {"verify-images": 4, "gap3-seed": 1, "wait-provisioned": 9, "gap3-backup": 3, "gap3-verify": 6, "gap3-live": 19,
              "chain-install": 16, "chain-config-and-stability": 7, "mark-reboot": 2, "chain-after-reboot": 10, "chain-uninstall": 24,
              "gap2-fixture": 34, "gap2": 23}
MANDATORY = list(MIN_CHECKS)
PREREQ = {"gap3-seed": ["verify-images"], "wait-provisioned": ["gap3-seed"], "gap3-backup": ["wait-provisioned"], "gap3-verify": ["gap3-backup"],
          "gap3-live": ["gap3-verify"], "chain-install": ["gap3-live"], "chain-config-and-stability": ["chain-install"], "mark-reboot": ["chain-config-and-stability"],
          "chain-after-reboot": ["mark-reboot"], "chain-uninstall": ["chain-after-reboot"], "gap2-fixture": ["chain-uninstall"], "gap2": ["gap2-fixture"]}


# ---- the focused GAP-2 acceptance on a FRESH guest (C8_MODE=gap2-clean): GAP-1 and GAP-3 are NOT repeated (their evidence is run 50682861431)
MIN_CHECKS_G2 = {"verify-images": 2, "gap2-seed": 2, "gap2-provision": 11, "gap2-fixture": 34, "gap2": 23}
MANDATORY_G2 = list(MIN_CHECKS_G2)
PREREQ_G2 = {"gap2-seed": ["verify-images"], "gap2-provision": ["gap2-seed"], "gap2-fixture": ["gap2-provision"], "gap2": ["gap2-fixture"]}


# ---- the R6.3 combined acceptance (C8_MODE=r63): ONE run, TWO disposable guests on one runner, in this order. Guest 2's phases do not depend on guest 1's outcome (only on the verified images).
# Guest 1 (the focused database and agent UPGRADE from the earlier release, the managed plain-DNS chain, the REAL C5 plain upstream, a real reboot, the release lock):
#   verify-images, gap3-*, chain-install, chain-config-and-stability, c5-plain, mark-reboot, chain-after-reboot, c5-after-reboot, release-lock, c5-restore, chain-uninstall
# Guest 2 (a FRESH guest provisioned by the candidate: B5; the real operator Unbound with the stock remote control: OR-1; a real IPVS director: B2):
#   ipvs-gate, gap2-seed, gap2-provision, b5-fresh, gap2-fixture, gap2, or1, b2-rollback, b2-reboot
# The numbers are FLOORS (the least number of recorded checks that can honestly count as the phase having run); the phases of the C8 run keep their exact counts.
MIN_CHECKS_R = {**{k: v for k, v in MIN_CHECKS.items() if k not in ("gap2-fixture", "gap2")},
                "c5-plain": 12, "c5-after-reboot": 5, "release-lock": 14, "c5-restore": 5,
                "ipvs-gate": 7, "gap2-seed": 2, "gap2-provision": 11, "b5-fresh": 8, "gap2-fixture": 34, "gap2": 23, "or1": 12, "b2-rollback": 32, "b2-reboot": 10}
MANDATORY_R = ["verify-images", "gap3-seed", "wait-provisioned", "gap3-backup", "gap3-verify", "gap3-live", "chain-install", "chain-config-and-stability", "c5-plain", "mark-reboot",
               "chain-after-reboot", "c5-after-reboot", "release-lock", "c5-restore", "chain-uninstall",
               "ipvs-gate", "gap2-seed", "gap2-provision", "b5-fresh", "gap2-fixture", "gap2", "or1", "b2-rollback", "b2-reboot"]
PREREQ_R = {"gap3-seed": ["verify-images"], "wait-provisioned": ["gap3-seed"], "gap3-backup": ["wait-provisioned"], "gap3-verify": ["gap3-backup"],
            "gap3-live": ["gap3-verify"], "chain-install": ["gap3-live"], "chain-config-and-stability": ["chain-install"], "c5-plain": ["chain-config-and-stability"],
            "mark-reboot": ["c5-plain"], "chain-after-reboot": ["mark-reboot"], "c5-after-reboot": ["chain-after-reboot"], "release-lock": ["c5-after-reboot"],
            "c5-restore": ["release-lock"], "chain-uninstall": ["c5-restore"],
            "ipvs-gate": [], "gap2-seed": ["verify-images"], "gap2-provision": ["gap2-seed", "ipvs-gate"], "b5-fresh": ["gap2-provision"],
            "gap2-fixture": ["b5-fresh"], "gap2": ["gap2-fixture"], "or1": ["gap2"], "b2-rollback": ["or1"], "b2-reboot": ["b2-rollback"]}


# ---- the B5 diagnostic run (C8_MODE=r63diag): ONE fresh guest, the pinned candidate only. Capture first, then the unchanged B5 checks.
MIN_CHECKS_D = {"verify-images": 2, "gap2-seed": 2, "gap2-provision": 11, "b5-diag": 6, "b5-fresh": 8}
MANDATORY_D = ["verify-images", "gap2-seed", "gap2-provision", "b5-diag", "b5-fresh"]
PREREQ_D = {"gap2-provision": ["gap2-seed"], "b5-diag": ["gap2-provision"], "b5-fresh": ["gap2-provision"]}


def summarize_b5(role, proxy, guest, rows):
    """Pure analysis of the 1 Hz capture. role: [{t, state, message, desired_hash, applied_hash, version, retry, err}], proxy: [{t, code}],
    guest: [{t, direct, inv, nrestarts, yaml, ports}], rows: [{t, status, in_sync, last_error}]. Returns plain facts; it decides nothing."""
    windows, cur = [], None
    for r in role:
        st = r.get("state") if not r.get("err") else "unreachable"
        if st != "ready":
            if cur is None:
                cur = {"start": r["t"], "end": r["t"], "states": {st}, "messages": {r.get("message") or ""}, "n": 1}
            else:
                cur["end"] = r["t"]; cur["states"].add(st); cur["messages"].add(r.get("message") or ""); cur["n"] += 1
        elif cur is not None:
            windows.append(cur); cur = None
    if cur is not None:
        windows.append(cur)
    norm = [{"start": w["start"], "end": w["end"], "samples": w["n"], "states": sorted(w["states"]), "messages": sorted(w["messages"])} for w in windows]
    c503 = [p["t"] for p in proxy if p.get("code") == 503]
    inside = [t for t in c503 if any(w["start"] - 1.0 <= t <= w["end"] + 1.0 for w in norm)]
    starts = [w["start"] for w in norm]
    gaps = [round(b - a, 1) for a, b in zip(starts, starts[1:])]
    cnt = lambda xs: {str(k): xs.count(k) for k in sorted(set(xs), key=str)}  # noqa: E731
    return {
        "role_samples": len(role), "proxy_samples": len(proxy), "guest_samples": len(guest), "row_samples": len(rows),
        "role_states": cnt([("unreachable" if r.get("err") else r.get("state")) for r in role]),
        "role_messages_outside_ready": sorted({m for w in norm for m in w["messages"]}),
        "distinct_desired_hashes": len({r.get("desired_hash") for r in role if not r.get("err")}),
        "distinct_applied_hashes": len({r.get("applied_hash") for r in role if not r.get("err")}),
        "retry_ever_present": any(r.get("retry") for r in role),
        "not_ready_windows": len(norm), "window_starts_gap_seconds": gaps,
        "window_seconds": [round(w["end"] - w["start"], 1) for w in norm],
        "proxy_codes": cnt([p.get("code") for p in proxy]),
        "proxy_503_total": len(c503), "proxy_503_inside_windows": len(inside),
        "direct_codes": cnt([g.get("direct") for g in guest]),
        "distinct_invocation_ids": len({g.get("inv") for g in guest}), "nrestarts": sorted({g.get("nrestarts") for g in guest}, key=str),
        "distinct_yaml_hashes": len({g.get("yaml") for g in guest}), "distinct_port_owner_sets": len({g.get("ports") for g in guest}),
        "server_status": cnt([r.get("status") for r in rows]), "server_in_sync": cnt([r.get("in_sync") for r in rows]),
        "server_last_errors": sorted({r.get("last_error") or "" for r in rows}),
        "windows": norm[:12],
    }


# ---- the targeted acceptance of the corrected candidate (C8_MODE=r63t): THREE sequential disposable guests, independent groups.
MIN_CHECKS_T = {"verify-images": 4, "gap3-seed": 1, "wait-provisioned": 9, "gap3-backup": 3, "gap3-verify": 6, "gap3-live": 19,
                "a-seed": 2, "a-provision": 13, "b5-diag": 8, "b5-fresh": 8, "chain-install": 16, "chain-config-and-stability": 7, "mark-reboot": 2, "chain-after-reboot": 10,
                "or1-managed": 19, "c5-plain": 10, "release-lock": 10, "c5-restore": 5, "chain-uninstall": MIN_CHECKS.get("chain-uninstall", 1),
                "ipvs-gate": 7, "b-seed": 2, "b-provision": 13, "gap2-fixture": MIN_CHECKS.get("gap2-fixture", 1), "gap2": MIN_CHECKS.get("gap2", 1), "or1": 12, "b2-rollback": 32, "b2-reboot": 10}
MANDATORY_T = list(MIN_CHECKS_T)
# The final targeted run: three independent parts (one runner, manager and guest each), and the phases whose evidence from run 50826827083 is REUSED (the corrected code
# does not touch the B5 and C5 paths) are not run again.
REUSED_T = {"b5-diag", "b5-fresh", "c5-plain", "c5-restore"}
PARTS_T = {"U": ["verify-images", "gap3-seed", "wait-provisioned", "gap3-backup", "gap3-verify", "gap3-live"],
           "A": ["verify-images", "a-seed", "a-provision", "chain-install", "chain-config-and-stability", "mark-reboot", "chain-after-reboot", "or1-managed", "release-lock", "chain-uninstall"],
           "B": ["verify-images", "ipvs-gate", "b-seed", "b-provision", "gap2-fixture", "gap2", "or1", "b2-rollback", "b2-reboot"]}
PREREQ_T = {"gap3-seed": ["verify-images"], "wait-provisioned": ["gap3-seed"], "gap3-backup": ["wait-provisioned"], "gap3-verify": ["gap3-backup"], "gap3-live": ["gap3-verify"],
            "a-seed": ["verify-images"], "a-provision": ["a-seed"], "b5-diag": ["a-provision"], "b5-fresh": ["a-provision"], "chain-install": ["a-provision"],
            "chain-config-and-stability": ["chain-install"], "mark-reboot": ["chain-config-and-stability"], "chain-after-reboot": ["mark-reboot"],
            "or1-managed": ["chain-after-reboot"], "c5-plain": ["chain-after-reboot"], "release-lock": ["a-provision"], "c5-restore": ["c5-plain"], "chain-uninstall": ["chain-install"],
            "b-seed": ["verify-images"], "b-provision": ["b-seed"], "gap2-fixture": ["b-provision"], "gap2": ["gap2-fixture"], "or1": ["gap2"],
            "b2-rollback": ["ipvs-gate", "b-provision"], "b2-reboot": ["b2-rollback"]}


def cfg():
    """(check minimums, mandatory phases, prerequisites) of the profile selected by C8_MODE (default: the C8 combined run)."""
    import os
    if os.environ.get("C8_MODE") == "gap2-clean":
        return MIN_CHECKS_G2, MANDATORY_G2, PREREQ_G2
    if os.environ.get("C8_MODE") == "r63":
        return MIN_CHECKS_R, MANDATORY_R, PREREQ_R
    if os.environ.get("C8_MODE") == "r63t":
        keep = set(PARTS_T.get(os.environ.get("C8_PART", ""), MANDATORY_T)) - REUSED_T
        return ({k: v for k, v in MIN_CHECKS_T.items() if k in keep}, [k for k in MANDATORY_T if k in keep],
                {k: [d for d in v if d in keep] for k, v in PREREQ_T.items() if k in keep})
    if os.environ.get("C8_MODE") == "r63diag":
        return MIN_CHECKS_D, MANDATORY_D, PREREQ_D
    return MIN_CHECKS, MANDATORY, PREREQ


def judge_phase(name: str, results: list[tuple[bool, str]]) -> tuple[bool, str]:
    need = cfg()[0].get(name)
    if need is None:
        return False, f"{name} is not a known phase"
    fails = [m for ok, m in results if not ok]
    if fails:
        return False, f"{len(fails)} failed of {len(results)}"
    if len(results) < need:
        return False, f"only {len(results)} checks ran, at least {need} are mandatory (an unexecuted check is not a pass)"
    return True, f"{len(results)} checks passed (minimum {need})"


def prereq_missing(name: str, passed: dict) -> list[str]:
    return [p for p in cfg()[2].get(name, []) if not (passed or {}).get(p)]


def judge_run(passed: dict) -> tuple[bool, str]:
    """The overall verdict: every mandatory phase passed. A phase that never ran is missing, and missing is a failure."""
    mandatory = cfg()[1]
    missing = [p for p in mandatory if not (passed or {}).get(p)]
    return (not missing), ("every mandatory phase passed: " + ", ".join(mandatory) if not missing else f"mandatory phases not passed or not run: {missing}")


# ------------------------------------------------------------------------------------------------------------------------------- secrets
def redact(text: str, secrets) -> str:
    for s in secrets or []:
        if s and len(s) >= 8:
            text = text.replace(s, "<redacted>")
    return text


# ------------------------------------------------------------------------------------------------------------------------------- the qualified C3 fixture (reused, not retyped)
def c3_fixture(path: Path | None = None) -> dict:
    """OPCONF and FRAG exactly as the qualified C3 harness (`reconcile/recon_live.py`) defines them, read from its source without executing it."""
    src = (path or (_HERE.parent / "reconcile" / "recon_live.py")).read_text()
    out = {}
    for node in ast.parse(src).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and getattr(node.targets[0], "id", "") in ("OPCONF", "FRAG"):
            out[node.targets[0].id] = ast.literal_eval(node.value)
    return out



def c3_hermetic_v6_command(path: Path | None = None) -> str:
    """The guest shell command of the qualified C3 harness's `hermetic_v6()` (`reconcile/recon_live.py`), read from its source without executing it, so the preparation is
    the previously qualified one and not a retyped copy. It makes the missing IPv6 egress of the disposable host explicit (accept_ra off, the IPv6 default route replaced by an
    immediate `unreachable`); IPv6 loopback and the IPv4 routes are not touched."""
    tree = ast.parse((path or (_HERE.parent / "reconcile" / "recon_live.py")).read_text())
    for fn in tree.body:
        if isinstance(fn, ast.FunctionDef) and fn.name == "hermetic_v6":
            for node in ast.walk(fn):
                if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "hx" and node.args:
                    cmd = ast.literal_eval(node.args[0])
                    if isinstance(cmd, str):
                        return cmd
    raise ValueError("hermetic_v6() with its hx command was not found in the qualified harness")


# ------------------------------------------------------------------------------------------------------------------------------- the fixture's network and DNSSEC preflight
PROBE_LIMIT_MS = 20000      # the agent's own per-probe wait (run 50695859508 recorded "timeout after ~20000 ms"): an answer later than this is invisible to its verification
PROBE_NAMES = {"valid": "cloudflare.com", "bogus": "dnssec-failed.org"}
LOOPBACKS = ("127.0.0.1", "::1")
ROOT_V4 = "198.41.0.4"      # a.root-servers.net, IPv4: the upstream reachability probe (plain DNS over UDP and TCP)


def probe_command(addr: str, name: str, tcp: bool, port: int = 5335, cd: bool = False, limit_s: int = PROBE_LIMIT_MS // 1000) -> str:
    """One timed query as run INSIDE the guest: the wall time is measured by the guest's own clock and printed as WALL_MS= after dig's output."""
    flags = " ".join(f for f in ("+tcp" if tcp else "", "+cd" if cd else "") if f)
    return (f"s=$(date +%s%N); dig +time={limit_s} +tries=1 +dnssec +adflag {flags} -p {port} @{addr} {name} A 2>&1; rc=$?; "
            f"e=$(date +%s%N); echo \"DIG_RC=$rc\"; echo \"WALL_MS=$(( (e-s)/1000000 ))\"; true")


def parse_dig(out: str) -> dict:
    """Facts of one dig run. `status` is None when the resolver sent no DNS response at all (timeout, refusal to connect, communications error)."""
    m = re.search(r"status:\s*([A-Z]+)", out or "")
    fl = re.search(r"flags:\s*([a-z ]*);", out or "")
    an = re.search(r"ANSWER:\s*(\d+)", out or "")
    wall = re.search(r"WALL_MS=(\d+)", out or "")
    return {"status": m.group(1) if m else None, "flags": set(fl.group(1).split()) if fl else set(), "answers": int(an.group(1)) if an else 0,
            "wall_ms": int(wall.group(1)) if wall else None, "no_response": m is None}


def judge_dns_probe(kind: str, out: str, limit_ms: int = PROBE_LIMIT_MS) -> tuple[bool, str]:
    """kind: valid (NOERROR + AD + an answer), bogus (a genuine SERVFAIL: no answer, no AD) or bogus_cd (checking disabled: NOERROR + an answer, which proves the SERVFAIL
    above was DNSSEC validation and not a dead path). A timeout, a missing response or a late answer is NEVER a pass, and never counts as DNSSEC rejection."""
    p = parse_dig(out)
    if p["no_response"]:
        return False, f"no DNS response at all (timeout or transport failure), wall {p['wall_ms']} ms: never counted as an answer or as DNSSEC rejection"
    if p["wall_ms"] is None:
        return False, "the wall time was not measured"
    if p["wall_ms"] > limit_ms:
        return False, f"{p['status']} after {p['wall_ms']} ms, later than the {limit_ms} ms the agent's verification waits"
    if kind == "valid":
        good = p["status"] == "NOERROR" and "ad" in p["flags"] and p["answers"] >= 1
        return good, f"{p['status']} flags {sorted(p['flags'])} answers {p['answers']} in {p['wall_ms']} ms" + ("" if good else " (needs NOERROR, AD and an answer)")
    if kind == "bogus":
        good = p["status"] == "SERVFAIL" and "ad" not in p["flags"] and p["answers"] == 0
        return good, f"{p['status']} flags {sorted(p['flags'])} answers {p['answers']} in {p['wall_ms']} ms" + ("" if good else " (needs a genuine SERVFAIL without answer or AD)")
    if kind == "bogus_cd":
        good = p["status"] == "NOERROR" and p["answers"] >= 1
        return good, f"{p['status']} answers {p['answers']} in {p['wall_ms']} ms with checking disabled" + ("" if good else " (needs NOERROR and an answer: otherwise the SERVFAIL is not proven to be validation)")
    return False, f"unknown probe kind {kind!r}"


def judge_reload(out: str) -> tuple[bool, str]:
    """The fixture's `systemctl reload unbound` must have SUCCEEDED (exit 0) and the service must still be active afterwards: only then is a cold-cache probe meaningful."""
    rc = re.search(r"RELOAD_RC=(\d+)", out or ""); act = re.search(r"ACTIVE=(\S*)", out or "")
    good = bool(rc) and rc.group(1) == "0" and bool(act) and act.group(1) == "active"
    return good, f"reload exit {rc.group(1) if rc else 'unknown'}, service {act.group(1) if act else 'unknown'}"


RELEASE_REFUSED_TEXT = "another Unbound action is already running"      # the agent's 429 text (adoptAction: unboundMu.TryLock failed BEFORE the body is read or anything is changed)
RELEASE_WAIT_S = 35                                                    # longer than one role convergence interval (30 s), the shortest holder of the lock known from the code


def release_not_started(code, body, view, record, host_unchanged: bool, fragment_present: bool, db_state) -> tuple[bool, str]:
    """May the harness send ONE more explicit release? Only if the first one is PROVEN not to have started: the manager says the agent refused it with the lock text (an HTTP 429 is
    classified as a refusal by the manager, never as an unknown outcome), the manager's own history records that refusal, the agent's own record is still the adoption (no release
    entry, same state) and the host, the fragment and the manager's state are exactly as they were. A timeout, a dropped connection, a 5xx, any other 409 text, an unknown outcome or
    ANY sign of a change is never retried."""
    text = json.dumps(body, sort_keys=True) if body is not None else ""
    if code != 409 or RELEASE_REFUSED_TEXT not in text or "did not answer" in text or "could not be confirmed" in text:
        return False, f"the response ({code}) is not the agent's explicit refusal because another Unbound action was running"
    hist = (view or {}).get("history") or []
    last = hist[-1] if hist else {}
    if not (last.get("action") == "release" and last.get("result") == "refused" and RELEASE_REFUSED_TEXT in str(last.get("detail", ""))):
        return False, f"the manager's own history does not end with that refusal: {last}"
    rec = record or {}
    if rec.get("state") != "adopted_fragment" or any(h.get("action") == "release" for h in rec.get("history") or []):
        return False, f"the agent's own record is not the untouched adoption: state {rec.get('state')!r}"
    if not host_unchanged or not fragment_present or tuple(db_state or ()) != ("adopted_fragment", 0):
        return False, f"something changed: host unchanged {host_unchanged}, fragment present {fragment_present}, manager state {db_state}"
    return True, "refused before it started: the agent's lock text, the manager's refusal entry, the agent's untouched record, the unchanged host, fragment and manager state"


def parse_listeners(ss_out: str) -> set[tuple[str, str, int]]:
    """(proto, address, port) of every listening socket in `ss -H -lntu` output; IPv6 addresses without brackets."""
    found = set()
    for line in (ss_out or "").splitlines():
        f = line.split()
        if len(f) < 5 or f[0] not in ("tcp", "udp"):
            continue
        host, _, port = f[4].rpartition(":")
        if port.isdigit():
            found.add((f[0], host.strip("[]"), int(port)))
    return found


def judge_loopback_listeners(ss_out: str, ip6_lo: str, port: int = 5335) -> tuple[bool, str]:
    """IPv6 loopback must survive the preparation and the fixture must listen with BOTH TCP and UDP on BOTH loopback addresses."""
    have = parse_listeners(ss_out)
    want = {(pr, a, port) for pr in ("tcp", "udp") for a in LOOPBACKS}
    missing = sorted(want - have)
    lo6 = "::1" in (ip6_lo or "")
    return (not missing and lo6), (f"::1 on lo: {lo6}; missing listeners: {missing or 'none'}")


def judge_v6_unreachable(route_get_out: str) -> tuple[bool, str]:
    """After the preparation an IPv6 destination fails IMMEDIATELY in the kernel, not by timeout, which is how a v4-only host behaves. For an `unreachable` route the kernel
    answers `RTNETLINK answers: No route to host` (observed in run 50698107281 on the Ubuntu 24.04 guest, whose route table showed `unreachable default dev lo metric 1`);
    with no route at all it answers `Network is unreachable`. Both are immediate refusals. A route that goes somewhere (`via` / `dev ens3`) is not."""
    t = (route_get_out or "").lower()
    good = ("no route to host" in t or "network is unreachable" in t or "unreachable" in t) and " via " not in t
    return good, ("IPv6 egress fails at once in the kernel: " + (route_get_out or "").strip()[:80] if good else f"IPv6 egress is not refused at once: {route_get_out[:160]!r}")


def judge_removed_states(states: dict[str, str]) -> tuple[bool, str]:
    bad = {}
    for n, raw in states.items():
        raw = (raw or "").strip()
        if raw in ("",):
            continue
        st = h7.parse_abbrev(raw)
        if st is None or h7.present(st):
            bad[n] = raw
    return (not bad), (f"still present or unreadable: {bad}" if bad else f"removed (not purged): {states}")


def judge_uninstall_inventory(before: dict, after: dict, remove: list[str], deps: list[str], preexisting: list[str]) -> tuple[bool, str]:
    """C7's exact-inventory judge: exactly the removals changed (each to absent), nothing else; every recorded dependency and every pre-existing package present
    in `before` is still there at the same version."""
    ok1, why1 = h7.judge_update(before, after, {n: (before.get(n, ""), "") for n in remove})
    if not all(n in before for n in remove):
        return False, f"a package to remove was not installed before: {[n for n in remove if n not in before]}"
    kept = [n for n in list(deps) + [p for p in preexisting if p in before] if after.get(n) != before.get(n) or not after.get(n)]
    return (ok1 and not kept), (why1 if ok1 and not kept else f"{why1} | dependencies or pre-existing packages not kept at the same version: {kept}")


def judge_c8_history(history: str) -> tuple[bool, list[str]]:
    """Every apt transaction since the chain started was the product's own install or remove of the Unbound set: allowed verbs install, remove and download;
    none of C7's forbidden words; the packages named (words that are not options, `-o key=value` pairs or the apt-get command itself) are only the Unbound family."""
    bad = []
    for c in h7.commandlines(history):
        verb, toks = h7.verb_of(c), c.split()
        names, skip = [], False
        for t in toks:
            if skip:
                skip = False
            elif t == "-o":
                skip = True
            elif t.startswith("-") or t in ("apt-get", "apt", verb) or t.endswith("/apt-get") or "=" in t:
                continue
            else:
                names.append(t)
        if verb not in ("install", "remove", "download") or any(w in h7.FORBIDDEN_WORDS for w in toks) or not all(h7.is_family(n) for n in names):
            bad.append(c)
    return (not bad), bad


def judge_cache_exact(checkconf_out: str, megabytes: int) -> tuple[bool, str]:
    want = str(megabytes * 1024 * 1024)
    got = (checkconf_out or "").strip()
    return (got == want), f"effective msg-cache-size {got!r}, configured {megabytes}m = {want}"


def judge_reboot(before: dict, after: dict, uptime_s: float) -> tuple[bool, str]:
    """A real reboot with a freshly activated service: a different boot id; the unit was activated in THIS boot (monotonic stamp > 0 and not older than the uptime);
    a different systemd invocation id. A numeric PID is deliberately not compared (a PID may repeat after a reboot)."""
    problems = []
    if not after.get("boot_id") or after.get("boot_id") == before.get("boot_id"):
        problems.append("the boot id did not change")
    mono = int(after.get("active_enter_monotonic_us") or 0)
    if mono <= 0 or mono > uptime_s * 1_000_000 + 5_000_000:
        problems.append(f"the unit's activation stamp {mono} us does not belong to this boot (uptime {uptime_s:.0f} s)")
    if not after.get("invocation_id") or after.get("invocation_id") == before.get("invocation_id"):
        problems.append("the systemd invocation id did not change (no fresh activation)")
    return (not problems), ("; ".join(problems) if problems else "new boot id, unit activated in this boot, new invocation id")


def judge_fresh(observed_iso: str | None, boot_instant: float) -> tuple[bool, str]:
    """An observation is fresh when it was made after the guest booted. A missing timestamp is not fresh."""
    from datetime import datetime, timezone
    if not observed_iso:
        return False, "no observation timestamp"
    try:
        t = datetime.fromisoformat(observed_iso.replace("Z", "+00:00"))
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
    except ValueError:
        return False, f"unreadable timestamp {observed_iso!r}"
    return (t.timestamp() > boot_instant), f"observed {observed_iso} {'after' if t.timestamp() > boot_instant else 'BEFORE'} the guest booted"
