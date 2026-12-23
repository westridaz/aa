# R6.3.1 (rebuilt with axios 1.23.0): security decision record

**Status: DECIDED BY THE OPERATOR, 24 December 2026, 00:09 (Paris time), by written instruction in the working session.** Boxes were entered by Claude as instructed; Claude granted nothing on its own. The handwritten signature is still to be added. This is **not** a deployment approval.

**The operator's decision (verbatim):** "Accept the 18 security decisions conditionally for the exact rebuilt R6.3.1 image digest, retaining re-review 2027-01-08, expiry 2027-01-15 and the previous operating conditions. Record the new Axios finding for the currently deployed R6.3 image as well. A published fix ends the applicable acceptance. No automatic renewal."

| | |
|---|---|
| Image this decision covers | `ghcr.io/westridaz/aa@sha256:61088720b0f0d484b97a10122c1aeeb1e86a3369505b8a865e703626510467e3` and no other |
| Commit | `25ad2cbcc78aae0ca99d214e5020967678338556` (`hotfix/r6.3.1`, `testing/r631`) |
| Agent | `0.6.0-rc1-dev.25f8a3820750`, commit `b8923581f393d580ccedd1bdb06fdba352084d18`, unchanged |
| Runs | CI 51456812929, image 51456812926, release security 51456812915: all success, first attempt |
| Scan | HIGH 53, CRITICAL 0, MEDIUM 71, LOW 68, UNKNOWN 22 (214); fixable 0, unreviewed 0, release blockers 0; `npm audit` 0 |
| Regression | 3,036 of 3,036: Go 1,095, backend 1,659, browser 146, frontend unit 105, acceptance self-test 31. Go, browser and self-test compared by name with R6.3: none missing |
| Live acceptance | Not repeated; qualified evidence reused as instructed |

## 1. What changed

* Against frozen R6.3 (`b611445`) three files differ: `frontend/package.json`, `frontend/package-lock.json`, `docs/release/frontend-licences.txt`. In the lockfile: axios 1.20.0 -> **1.23.0, pinned exactly**, and its former dependency `proxy-from-env` is gone. Nothing else moved.
* The 214 scanner findings are the same package, CVE and severity set as for `sha256:67e132b2...`: none added, none removed.
* axios findings now fixed: CVE-2026-139876 (GHSA-6746-99mh-37fc) and CVE-2026-144616 (GHSA-26pv-57r2-4g6r).
* axios 1.23.0 was the newest stable release and only a day old (npm, 22 December 2026). Its registry signature was verified against npm's key, and the attested build source is the official repository's `v1.23.0` tag and matches the lockfile digest. The signature on the attestation itself could not be checked here.

## 2. Decisions 1 to 16

Same findings and packages as before; the reasoning in `docs/design/encrypted-dns-r63-final-operator-decision.md` section 3 still applies. Recommendations are Claude's, not decisions.

| # | CVE | Subject | Entries | Applicability | Recommendation | Operator decision |
|---|---|---|---|---|---|---|
| 1 | CVE-2025-69720 | ncurses terminfo overflow | 4 | limited | Accept, conditional | [x] Accept, original conditions  [ ] Accept with changes  [ ] Not accepted |
| 2 | CVE-2026-119373 | SQLite FTS5 heap overflow | 1 | limited | Accept, conditional | [x] Accept, original conditions  [ ] Accept with changes  [ ] Not accepted |
| 3 | CVE-2026-119374 | SQLite corrupted FTS5 index | 1 | limited | Accept, conditional | [x] Accept, original conditions  [ ] Accept with changes  [ ] Not accepted |
| 4 | CVE-2026-119379 | SQLite session changesets | 1 | not_applicable | Accept | [x] Accept, original conditions  [ ] Accept with changes  [ ] Not accepted |
| 5 | CVE-2026-119586 | sqlite3 shell .recover (shell absent) | 1 | not_applicable | Accept; keep the 2027-01-15 date | [x] Accept, original conditions  [ ] Accept with changes  [ ] Not accepted |
| 6 | CVE-2026-146838 | glibc wcrtomb/wcsrtombs with CP1255 locale | 2 | limited | Accept, conditional; re-review 2027-01-08 | [x] Accept, original conditions  [ ] Accept with changes  [ ] Not accepted |
| 7 | CVE-2026-154739 | SQLite FTS5 NEAR heap overflow | 1 | limited | Accept as a short dated decision only; re-review 2027-01-08 | [x] Accept, original conditions  [ ] Accept with changes  [ ] Not accepted |
| 8 | CVE-2026-154740 | SQLite FTS5 prefix merge heap overflow | 1 | limited | Accept as a short dated decision only; re-review 2027-01-08 | [x] Accept, original conditions  [ ] Accept with changes  [ ] Not accepted |
| 9 | CVE-2026-16742 | systemd-homed (absent) | 2 | not_applicable | Accept | [x] Accept, original conditions  [ ] Accept with changes  [ ] Not accepted |
| 10 | CVE-2026-54369 | libacl symlink traversal | 1 | limited | Accept, conditional; re-scan after Debian 13.9 | [x] Accept, original conditions  [ ] Accept with changes  [ ] Not accepted |
| 11 | CVE-2026-76642 | mount helper post-hooks (local, set-uid mount) | 9 | limited | Accept, conditional | [x] Accept, original conditions  [ ] Accept with changes  [ ] Not accepted |
| 12 | CVE-2026-78408 | nsenter --join-cgroup (needs namespace privilege) | 9 | limited | Accept, conditional | [x] Accept, original conditions  [ ] Accept with changes  [ ] Not accepted |
| 13 | CVE-2026-78409 | X-mount.subdir symlink escape (local, set-uid mount) | 9 | limited | Accept, conditional | [x] Accept, original conditions  [ ] Accept with changes  [ ] Not accepted |
| 14 | CVE-2026-78410 | bind-mount source not pinned (local, set-uid mount) | 9 | limited | Accept, conditional | [x] Accept, original conditions  [ ] Accept with changes  [ ] Not accepted |
| 15 | CVE-2026-91094 | dpkg-source quilt traversal (absent) | 1 | limited | Accept, conditional; renew or retire before 2027-01-15 | [x] Accept, original conditions  [ ] Accept with changes  [ ] Not accepted |
| 16 | CVE-2026-9538 | perl Archive::Tar (absent) | 1 | not_applicable | Accept | [x] Accept, original conditions  [ ] Accept with changes  [ ] Not accepted |

[x] I accept decisions 1 to 16 for the image named above, on the terms in section 5, retaining every original condition.

## 3. Decision 17: CVE-2026-120664 (OpenSSL)

Same packages: `libssl3t64`, `openssl`, `openssl-provider-legacy` 3.5.10-1~deb13u1. OpenSSL's official rating is **Low**: a malformed chain can cost up to about a minute of CPU. **Precondition:** the application installs a verification callback that accepts errors. Reading the source found none in the manager; this was **not verified dynamically**. Debian 13 listed no fixed package on 23 December. The scanner still rates it UNKNOWN, so the gate does not count it; a change to HIGH would make the gate fail.

Recommendation: accept, conditional, same conditions as on 23 December.  Decision: [x] Accept, conditional  [ ] Not accepted

## 4. Decision 18 (new): CVE-2026-151520 (axios, no 1.x fix)

| | |
|---|---|
| Source | Snyk SNYK-JS-AXIOS-24427179, GHSA-5gxj-9r28-x6r4, medium, CVSS 4.0 score 6.3. **`npm audit` does not report it**, so the gate is green |
| Flaw | A `data:` address written in another letter case skips a size limit and can exhaust memory |
| Precondition | The axios *fetch* adapter, a set `maxContentLength`, and an attacker-chosen address |
| Reach (static reading) | Not reached as far as Claude can establish: the interface creates one client with `baseURL: '/api'`, sets neither option, and in a browser axios uses its XHR adapter first. Not verified dynamically |
| Affected | 1.7.0-beta.0 and later, so also the R6.3 image in production and the earlier R6.3.1 image |

Recommendation: accept, conditional: do not set the fetch adapter; take the fix when one is published.  Decision: [x] Accept, conditional  [ ] Not accepted

**Recorded for the deployed R6.3 image** `sha256:b27871b09801dae8f1dfc5745cac3c3da1ef8a530c26624b805514876c639106` (axios 1.20.0): it is affected by CVE-2026-151520 as well, with the same static reading. The operator asked for this to be recorded; the acceptance above names the rebuilt R6.3.1 digest only, so it is **recorded, not accepted**, for R6.3. That image also still has CVE-2026-139876 and CVE-2026-144616, which the rebuilt R6.3.1 fixes.

## 5. Terms

1. Valid for the exact image digest above only.
2. Re-review 2027-01-08, expiry 2027-01-15. No automatic renewal.
3. A published fixed package ends the acceptance of that CVE.
4. Restore only trusted SQLite backups made by this manager.
5. Encrypted DNS stays locked; at most one director per zone.

## 6. To confirm at a later deployment approval

The checks in section 5 of the 23 December record, with this digest. Rollback image: `sha256:b27871b09801dae8f1dfc5745cac3c3da1ef8a530c26624b805514876c639106` (no database change).

Operator: Name ______________________   Date ______________   Signature ______________________

## Annex: the 53 entries

| # | CVE | Packages and installed versions |
|---|---|---|
| 1 | CVE-2025-69720 | libncursesw6 6.5+20250216-2; libtinfo6 6.5+20250216-2; ncurses-base 6.5+20250216-2; ncurses-bin 6.5+20250216-2 |
| 2 | CVE-2026-119373 | libsqlite3-0 3.46.1-7+deb13u2 |
| 3 | CVE-2026-119374 | libsqlite3-0 3.46.1-7+deb13u2 |
| 4 | CVE-2026-119379 | libsqlite3-0 3.46.1-7+deb13u2 |
| 5 | CVE-2026-119586 | libsqlite3-0 3.46.1-7+deb13u2 |
| 6 | CVE-2026-146838 | libc-bin 2.41-12+deb13u6; libc6 2.41-12+deb13u6 |
| 7 | CVE-2026-154739 | libsqlite3-0 3.46.1-7+deb13u2 |
| 8 | CVE-2026-154740 | libsqlite3-0 3.46.1-7+deb13u2 |
| 9 | CVE-2026-16742 | libsystemd0 257.13-1~deb13u1; libudev1 257.13-1~deb13u1 |
| 10 | CVE-2026-54369 | libacl1 2.3.2-2+b1 |
| 11 | CVE-2026-76642 | bsdutils 1:2.41.5-0+deb13u1; libblkid1 2.41.5-0+deb13u1; liblastlog2-2 2.41.5-0+deb13u1; libmount1 2.41.5-0+deb13u1; libsmartcols1 2.41.5-0+deb13u1; libuuid1 2.41.5-0+deb13u1; login 1:4.16.0-2+really2.41.5-0+deb13u1; mount 2.41.5-0+deb13u1; util-linux 2.41.5-0+deb13u1 |
| 12 | CVE-2026-78408 | bsdutils 1:2.41.5-0+deb13u1; libblkid1 2.41.5-0+deb13u1; liblastlog2-2 2.41.5-0+deb13u1; libmount1 2.41.5-0+deb13u1; libsmartcols1 2.41.5-0+deb13u1; libuuid1 2.41.5-0+deb13u1; login 1:4.16.0-2+really2.41.5-0+deb13u1; mount 2.41.5-0+deb13u1; util-linux 2.41.5-0+deb13u1 |
| 13 | CVE-2026-78409 | bsdutils 1:2.41.5-0+deb13u1; libblkid1 2.41.5-0+deb13u1; liblastlog2-2 2.41.5-0+deb13u1; libmount1 2.41.5-0+deb13u1; libsmartcols1 2.41.5-0+deb13u1; libuuid1 2.41.5-0+deb13u1; login 1:4.16.0-2+really2.41.5-0+deb13u1; mount 2.41.5-0+deb13u1; util-linux 2.41.5-0+deb13u1 |
| 14 | CVE-2026-78410 | bsdutils 1:2.41.5-0+deb13u1; libblkid1 2.41.5-0+deb13u1; liblastlog2-2 2.41.5-0+deb13u1; libmount1 2.41.5-0+deb13u1; libsmartcols1 2.41.5-0+deb13u1; libuuid1 2.41.5-0+deb13u1; login 1:4.16.0-2+really2.41.5-0+deb13u1; mount 2.41.5-0+deb13u1; util-linux 2.41.5-0+deb13u1 |
| 15 | CVE-2026-91094 | dpkg 1.22.22 |
| 16 | CVE-2026-9538 | perl-base 5.40.1-6+deb13u1 |

Sources for decision 17: https://openssl-library.org/news/vulnerabilities/ (official severity), https://security-tracker.debian.org/tracker/CVE-2026-120664 and https://cvefocus.com/cve/CVE-2026-120664 (read 23 December 2026).
