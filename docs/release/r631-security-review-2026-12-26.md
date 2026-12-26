# R6.3.1: updated security review, 26 December 2026

**For decision. Nothing here is accepted.** It adds the 19 SQLite findings of 24 December to the review of the image prepared for production. The [decision of 24 December](r631-axios-1.23-security-decision-for-review.md) (18 decisions, until 15 January 2027) stays as it is and does not cover them.

| | |
|---|---|
| Image | `ghcr.io/westridaz/aa@sha256:61088720b0f0d484b97a10122c1aeeb1e86a3369505b8a865e703626510467e3` (`25ad2cb`) |
| In production now | R6.3, `sha256:b27871b09801dae8f1dfc5745cac3c3da1ef8a530c26624b805514876c639106` |
| Last scan of this image | run 51456812915, 24 December, **before** the 19 findings were published. No new scan was made |

## 1. The point that matters most

**Deploying R6.3.1 does not solve 15 January.** Its approval ends on the same day as the one for R6.3. It removes two known axios findings from production, and that is worth doing. A new decision, or a rebuilt image, is needed before that date in any case.

## 2. What changed since the last decision

| | R6.3 in production | R6.3.1 |
|---|---|---|
| 53 high entries, 16 CVEs, and OpenSSL CVE-2026-120664 | accepted until 15 January | accepted until 15 January |
| axios CVE-2026-139876 (high), CVE-2026-144616 | **present, not accepted** | fixed |
| axios CVE-2026-151520 (medium), no 1.x fix; 1.23.0 was still the newest on 26 December | present, not accepted | present, accepted until 15 January |
| **19 SQLite findings** | **present by package version, open** | **present by package version, open** |

## 3. The 19 SQLite findings

* **Package:** `libsqlite3-0` 3.46.1-7+deb13u2. **Fix:** SQLite 3.55.0.
* **Debian, as reported on 25 December:** fixed in the development versions (`3.55.0-1`). Debian 13 is listed as vulnerable, with no fixed version and no decision. I could not open Debian's tracker myself; this comes from OSV and from other projects that quote it.
* **Next planned Debian 13 update:** 13.9 on **9 January 2027**. Debian says its dates can change. Nothing says that it will contain this fix.
* **Worst one:** CVE-2026-159452, 7.8 (CVSS 3.1), 8.5 (CVSS 4.0). It needs a crafted database and a full-text query on it.

What each one needs is in the [findings document](r64-sqlite-findings-2026-12-24.md). For R6.3.1 the same reading holds: `backup.py`, the only place that opens a foreign database file, is **identical** in R6.3.1 and in the version that was analysed.

| Group | CVEs | Way in | Read in the R6.3.1 code |
|---|---|---|---|
| A | 159452, 159458, 159504, 159502, 159451 | a crafted database file, restored by an administrator | a file with a virtual table, view or trigger is refused from its schema text before anything uses it |
| B | 159453, 159450 | several attached databases; a special build | the product attaches none; the build option is not checked |
| C | 159503, 159456, 159449, 159457, 159445, 159447, 159448, 159455, 159446, 159454, 159459 | add-on functions and tools | not used by the product; whether Debian builds them in is not checked |
| D | 159460 | the SQLite shell, from 3.54.0 | outside the affected versions, by the CVE record |

**Not proved:** this is reading, not a test. You can close one gap yourself. The command only reads, and shows which of the group B and C parts are really in the image:

```bash
docker exec -i -u 10001 adguard-admin python - <<'END'
import sqlite3
c = sqlite3.connect(":memory:")
print(sqlite3.sqlite_version, sorted(r[0] for r in c.execute("pragma compile_options") if "SORTER" in r[0] or r[0].startswith(("ENABLE", "OMIT"))))
have = {r[0] for r in c.execute("select name from pragma_module_list")} | {r[0] for r in c.execute("select name from pragma_function_list")}
print({n: n in have for n in ("fts5", "zipfile", "decimal", "regexp", "ieee754")})
END
```

## 4. Ways forward

| | Way | For | Against |
|---|---|---|---|
| 1 | Deploy R6.3.1 now, decide the 19 for a short time | axios fixed at once; no new image | the 19 stay in production; another decision soon |
| 2 | Rebuild on or after 9 January, if Debian has a fix | removes them | may not come; needs one CI cycle; tight before the 15th |
| 3 | Rebuild with SQLite 3.55.0 made from its own source | does not wait for Debian | we then maintain that library; a change to the image, with full tests |
| 4 | Do nothing | | from 15 January production has no approval at all |

**Recommendation:** way 1, then way 2, and way 3 if Debian has nothing by the review on **8 January**. An R6.4 image has the same package, so the work counts for both.

## 5. Decisions, not filled in

| # | Subject | Proposal, not a decision | Operator |
|---|---|---|---|
| 19 | Group A, 5 CVEs, for the R6.3.1 digest above | accept until 31 January 2027, only with: backups of this manager only, no other database file ever; ends when Debian publishes a fix | [ ] accept  [ ] accept with changes  [ ] not accepted |
| 20 | Group B, 2 CVEs | as 19, after the command in section 3 | [ ] accept  [ ] accept with changes  [ ] not accepted |
| 21 | Group C, 11 CVEs | as 19, after the command in section 3 | [ ] accept  [ ] accept with changes  [ ] not accepted |
| 22 | Group D, 1 CVE | record as not affected | [ ] agreed  [ ] not agreed |
| 23 | The 18 decisions that end on 15 January | look again on 8 January, one by one; no automatic extension | [ ] planned  [ ] otherwise |

Decisions 19 to 22 cover the R6.3.1 digest only. As long as R6.3 is still running, the 19 are open there.

Operator: Name ______________________   Date ______________   Signature ______________________

Sources, read on 26 December 2026: cve.org and osv.dev for CVE-2026-159452; github.com/jonikanerva/telemetry pull 151 and github.com/maksimtech/apkradar pull 205 for Debian's state; release.debian.org for the dates; the npm registry for axios.
