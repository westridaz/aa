# R6.3 security remediation plan (proposal, for approval)

Status: **proposal only.** Written 2026-12-21 on `testing/c8`. Nothing in this document has been applied: no dependency or base-image change, no
register entry, no new acceptance, no waiver, no scan, no CI run, no deployment, no merge, no protected-branch change. Certificate activation stays
locked and OR-1 stays outstanding. The C0 to C8 evidence and the 2,933 qualified regression events are untouched.

Scope note (revised 2026-12-21): R6.3 is now the reduced release (`encrypted-dns-r63-release-readiness.md`). The findings below sit in the base image and the manager database, not in the deferred encrypted features, so this plan applies unchanged to the reduced release.

Inputs: `docs/release/finding-register.json` (49 entries), the release-security run `50694365918` (head `8bec38d`, Trivy 0.58.1, base
`python:3.14-slim`, Debian 13.8, Trivy DB of 2026-12-20: 51 HIGH, 0 CRITICAL, **0 fixable, 2 unreviewed, 49 accepted for TEST only**), the gate
(`.github/scripts/trivy_register.py`), and public vendor pages read on 2026-12-21 (Debian security tracker, upstream release notes, Alpine package
index, NVD/VulnCheck/Red Hat records). Where a page was not read, this document says so.

## 1. Result in five lines

1. **No finding can be fixed by a dependency update today.** For all 13 CVEs the Debian 13 (trixie) tracker shows no fixed package; the fixes exist
   only in Debian 14 (forky) or unstable, or in upstream releases Debian has not taken. Debian 13.8 (21 Nov 2026) is the newest point release I found.
2. **The two unreviewed SQLite CVEs (154739, 154740)** are the same class as two entries already in the register (119373, 119374) and have the same
   reachability analysis, but **no upstream release contains a fix yet** (both affect SQLite through 3.55.0; only trunk check-ins exist). They need
   new register entries (your decision) and cannot be cleared by any base-image choice today.
3. **Two TEST acceptances expire on 2027-01-15 (25 days).** Nothing fixes them by then. After that date the gate fails on them again unless they are
   re-reviewed. I recommend a short, dated renewal decision, not a silent extension (section 4).
4. **The 49 TEST-only acceptances are not a release position.** The gate itself says they are "for TEST qualification only". A production release
   with these findings needs a separate, explicit production risk decision by you, or a base image that does not carry them. That decision is
   yours; I only prepare the evidence (section 5).
5. **Smallest practical scope:** keep the current base, re-pin it when Debian ships fixes (point release 13.9 is the first realistic chance for acl
   and possibly more), add two register entries after your approval, and decide the production policy. A different base (Alpine, hardened images,
   Debian 14) shrinks the util-linux, ncurses, acl, dpkg, systemd and perl findings but **does not fix SQLite**, and costs a full re-qualification.

## 2. What can be fixed now and what needs an upstream fix

| Finding (entries) | Package in image | Debian 13 status (tracker) | Where a fix exists | Fix now? |
|---|---|---|---|---|
| CVE-2026-76642 (9) | util-linux family 2.41.5-0+deb13u1 | vulnerable | upstream 2.41.6; Debian forky/sid 2.42.3-1 | No: needs Debian |
| CVE-2026-78409 (9) | same | `no-dsa` (minor issue) | upstream 2.42.3; Debian unstable 2.42.3-1 | No: needs Debian |
| CVE-2026-78410 (9) | same | tracker table not read; upstream notes list it in 2.42.3 | upstream 2.42.3 | No: needs Debian |
| CVE-2026-78408 (9) | same | not individually read | not individually read | Unknown: verify before relying on it |
| CVE-2025-69720 (4) | ncurses 6.5+20250216-2 | vulnerable, `no-dsa` (minor, crash in a CLI tool) | upstream 6.5-20251213; Debian unstable 6.6+20251231-1 | No: needs Debian |
| CVE-2026-54369 (1) | libacl1 2.3.2-2+b1 | vulnerable, `no-dsa`: "fixed first in unstable, then point release update; not to be backported" | acl 2.4.0 (new `acl_*_at()` ABI) | **Possibly in the next point release**; re-scan after 13.9 |
| CVE-2026-16742 (2) | libsystemd0, libudev1 257.13-1~deb13u1 | vulnerable, `no-dsa` (minor) | upstream 261.2; forky 262.2-1 | No: needs Debian |
| CVE-2026-9538 (1) | perl-base 5.40.1-6+deb13u1 | `postponed` ("wait for regressions upstream sorted out"), unfixed even in unstable | Archive::Tar 3.10 | No: needs Debian and upstream |
| CVE-2026-91094 (1, **expires 2027-01-15**) | dpkg 1.22.22 | vulnerable | forky/sid 1.23.12 | No: needs Debian |
| CVE-2026-119373 (1) | libsqlite3-0 3.46.1-7+deb13u2 | no fix in trixie | upstream 3.54.0 (patch also in 3.53.4) | No: needs Debian (or a custom SQLite, section 6) |
| CVE-2026-119374 (1), -119379 (1) | same | no fix in trixie | fixed version not read in this pass | No / unverified |
| CVE-2026-119586 (1, **expires 2027-01-15**) | same | no fix in trixie | register says affected "through 3.54.1"; fixed version not read | No / unverified |
| **CVE-2026-154739** (unreviewed) | same | "No fix yet" (Debian 12/13/14, as shown by a third-party mirror of the tracker) | **none released**: affects "through 3.55.0"; trunk patch `2f98790dd2` | **No: upstream first** |
| **CVE-2026-154740** (unreviewed) | same | no fix listed | **none released**: affects "through 3.55.0"; trunk check-in `89c3edfb3a` | **No: upstream first** |

Counts: 36 (util-linux) + 4 (ncurses) + 1 (acl) + 2 (systemd) + 1 (perl) + 1 (dpkg) + 4 (SQLite entries) = 49 register entries for 13 CVEs.

What *is* in our hands today, and costs little:

- **Nothing changes the scanner result.** The only moves that change it are a Debian update or a different base. Everything else (tests, evidence
  checks, entry wording) changes how well each finding is *understood*, not whether it is present.
- **The gate already enforces the applicability claims in CI:** no set-id file, no `systemd-homed`, no `Archive::Tar`, no `dpkg-source`/`quilt`, no
  SQLite executable, no process execution in `backend/app`. These stay as they are.

## 3. The two unreviewed SQLite CVEs

| | CVE-2026-154739 | CVE-2026-154740 |
|---|---|---|
| Published | 2026-12-17 (VulnCheck CNA) | 2026-12-17 (VulnCheck CNA) |
| Flaw | heap overflow in `fts5ExprNearIsMatch()` for a `NEAR` query on an FTS5 table with `pgsz=65536` | heap overflow in `fts5MergePrefixLists()` for crafted FTS5 indexes, triggered by a prefix `MATCH` |
| Needs | the ability to run SQL against an FTS5 table | a malicious database file or SQL that builds a malformed FTS5 index, then a prefix `MATCH` |
| Affected | SQLite through 3.55.0, built with FTS5 | SQLite through 3.55.0, built with FTS5 |
| Fixed release | none found; trunk patch only | none found; trunk check-in only |
| Debian 13 | no fix | no fix listed |
| Severity | CVSS 4.0 8.5, local; no known exploitation seen (not in KEV in the pages read) | CVSS 8.5; same |

Reachability in this application (re-read from the code, **not newly tested**): `backend/app` defines no FTS3/FTS4/FTS5 table and runs no
`MATCH` query. The one route by which untrusted SQLite data reaches the library is the admin-only backup restore (`backend/app/backup.py`): it opens
the file read-only, validates the stored schema from the raw bytes and **refuses any file that declares a virtual table before anything that could
connect the FTS5 module runs** (`PRAGMA trusted_schema=OFF` and the integrity check come after). FTS5 code is only reached through a declared virtual
table, so both flaws need a precondition the application never creates and the restore path refuses. This is the same argument, with the same
regression test (`test_a_file_that_declares_a_virtual_table_is_refused_before_anything_touches_it`), as the existing entries for 119373 and 119374.

Proposed handling (**needs your approval; nothing added yet**):

1. Add two register entries `CVE-2026-154739` and `CVE-2026-154740` for `libsqlite3-0`, applicability `limited`, rationale and mitigation copied
   from 119373/119374 with the NEAR/pgsz and prefix-merge details above, evidence = the code paths and the test named above, reviewed
   "R6.3 security remediation review 2026-12-21; operator acceptance for TEST qualification only", **with `expires` set** (suggested: 2027-02-28,
   about when Debian 13.9 and a new SQLite release are likely; this is my estimate from the 13.6, 13.7 and 13.8 dates of 11 Jul, 12 Sep and 21 Nov,
   not a Debian commitment).
2. Run the release-security workflow once afterwards. Expected summary, if nothing else changed: `FIXABLE 0`, `UNREVIEWED 0`, `RELEASE BLOCKERS 0`,
   `ACCEPTED FOR TEST ONLY 51`.
3. No product code change is needed. An optional hardening, **not proposed unless you ask**: a second guard that also refuses FTS shadow-table
   names. I do not think it is needed, because without a virtual-table declaration the FTS5 module is never connected.

## 4. The two acceptances that expire on 2027-01-15

| | CVE-2026-91094 (dpkg) | CVE-2026-119586 (libsqlite3-0) |
|---|---|---|
| Nature | directory traversal when `dpkg-source` unpacks quilt source packages | `.recover` in the sqlite3 **shell** can emit shell dot-commands; not a library flaw |
| Why it is `limited` / `not_applicable` | `dpkg-dev`, `libdpkg-perl`, `quilt` absent; app runs no program | no sqlite3 executable anywhere in the image; app runs no SQL script |
| Debian 13 | vulnerable; fixed only in forky/sid 1.23.12 | no fixed package |
| Gate checks that keep the claim true | no `dpkg-source`/`quilt`/`Dpkg::Source`; no dpkg/apt reference or process execution in `/app` | no SQLite executable; `test_r627_sqlite_scope.py` |
| Will anything fix it by 15 Jan? | Unlikely: Debian marks nothing for trixie | Unlikely; fixed version not read |

On 2027-01-16 the gate turns both back into UNREVIEWED and the run fails (`trivy_register.py`, expiry rule). Recommendation, for your decision by about
2027-01-08 so a re-run fits before the date:

- **Re-review, do not silently extend.** Re-run the applicability evidence step on the current image, confirm the Debian tracker pages still show no trixie
  fix, and then either (a) renew each entry to a **new, shorter, explicit date** (suggest 2027-02-28, aligned with the new SQLite entries), or (b) let
  them lapse and accept a failing security gate for the interval. Option (a) needs your explicit acceptance, as the original ones did.
- Tie both to one trigger: when Debian 13.9 lands (or a trixie security update for dpkg or sqlite3 appears), re-pin the base and re-scan before renewing.

## 5. Assessment of all 49 TEST-only acceptances for production

The register states these are accepted "for TEST qualification only". For release there are three possible positions, and the choice is yours:

- **A. Production risk acceptance** of the findings that are demonstrably unreachable, each with owner, evidence, review date and expiry, recorded
  separately from the TEST acceptances (needs a register/gate change: today the gate prints them as "ACCEPTED FOR TEST ONLY" and has no release mode).
- **B. Fix-or-do-not-release:** require fixed packages. For SQLite this means no release until SQLite and Debian ship fixes; there is no date for that.
- **C. Change the base** (section 6) to remove the families a different base does not carry; SQLite still needs A or B.

Per family, my assessment of how strong a production argument is. "Strength" is my judgement from the register evidence and public descriptions, not
a measurement; items marked *to verify* I could not confirm in this pass.

| Family (entries) | Entry point of the flaw | Why it is not reachable in the image | Strength for production | Residual / what to verify |
|---|---|---|---|---|
| util-linux, 4 CVEs (36) | local mount(8) paths: `X-mount.*` post-hooks, symlink and TOCTOU on mount sources; local privilege escalation | no set-id file (checked in CI), no mount capability (`cap_drop ALL`), runs as uid 10001, no fstab user mounts | **Strong** | 78408 not read individually; confirm it needs the same preconditions |
| ncurses, 1 CVE (4) | `infocmp` stack overflow on attacker-supplied terminfo (local CLI tool; Debian rates it minor) | `ncurses-bin` ships `infocmp`, but nothing feeds it terminfo; no shell access to the container is part of the design | **Medium-strong**; depends on nobody exec-ing into the container with attacker data | `infocmp` is present in the image: a purge is an option (section 6, item 4) |
| libacl, 1 CVE (1) | symlink traversal in privileged recursive ACL operations | app calls no libacl function; entrypoint only repairs ownership of its own data volume before dropping privileges | **Medium-strong** | likely fixed by 13.9, re-scan then |
| systemd, 1 CVE (2) | `systemd-homed` only | `systemd-homed` absent (checked in CI); libraries only | **Strong** | none |
| perl, 1 CVE (1) | `Archive::Tar` memory exhaustion | `Archive/Tar.pm` absent (checked in CI); no Perl is run | **Strong** | none |
| dpkg, 1 CVE (1) | `dpkg-source` unpacking quilt source packages | source-unpacking code absent (checked in CI); no package manager invoked | **Strong** | expiry 2027-01-15 |
| SQLite, 4 old + 2 new CVEs (4 + 2) | FTS5 overflows (119373, 119374, 154739, 154740), changesets (119379), CLI shell `.recover` (119586) | no FTS table, no `MATCH`, no sessions extension, no sqlite3 shell, restore refuses virtual tables first (tested) | **Medium**: the only family where hostile *data* reaches the library, through an admin-only upload | needs the strongest guard and the shortest review dates; unaffected by any base choice today |

I would not describe any family as "fixed". The honest production statement is "present in the base, not reachable by the design, with CI checks that
fail if the design changes", and whether that suffices is a risk decision for you.

## 6. Base-image and dependency alternatives, smallest scope first

1. **Stay on `python:3.14-slim` and re-pin on the next fixes (smallest).** The base is pinned by digest (Debian 13.8). When Debian 13.9 or a security
   update lands, bump the digest, re-scan, and delete entries that no longer match (the gate reports stale entries). Expected effect: possibly
   acl; nothing else is announced. Cost: one digest change plus a scan; no product change.
2. **Add the two SQLite entries and renew the two expiring ones** (sections 3 and 4). Cost: register edit and one security run.
3. **Debian 14 (forky) or unstable base.** Would clear util-linux (2.42.3-1+), ncurses (6.6), dpkg (1.23.12) and systemd (262.2-1) findings, and probably
   acl; **not SQLite** (sid was seen at 3.53 to 3.55.0, inside the affected range for 154739/154740) and not necessarily perl 9538 (unfixed in sid).
   It is not a stable release base: new Debian-testing churn, a full re-qualification, and I did not verify that a `python:3.14` forky tag exists.
   **Not recommended.**
4. **Reduce the package set in the existing base (experiment, needs approval).** Purge packages the container never uses (for example `mount`, `login`,
   `ncurses-bin`) in the runtime stage. This removes their findings from the package database the scanner reads; whether it is safe is **unverified**
   (Debian marks some as `required`, the build would need `--force-depends`, and shared libraries stay). Value: removes the most "local-only tool"
   findings at the smallest scope; risk: a fragile, non-standard image. A disposable branch and a before/after scan would show the real effect.
5. **`python:3.14-alpine`.** Alpine 3.23 ships `sqlite-libs 3.51.2-r0` (Alpine package index), **which is inside the affected range for 119373 (before
   3.54.0) and for 154739/154740 (through 3.55.0)**, so it does not remove the SQLite findings. It uses busybox instead of util-linux and ncurses, so
   those families likely disappear (*to verify by scan*), but a third-party scan of `python:alpine` (python 3.14.6) listed three HIGH Python findings
   with fixes only in 3.15 (undated issue page; *to verify*). musl needs musllinux wheels for every compiled dependency. Large change, full
   re-qualification. **Not recommended now.**
6. **Docker Hardened Images (`dhi.io/python:3.14-alpine`)**, already an optional build argument in the Dockerfile. Its SQLite version and finding
   list are **not verified** (the host is outside this workspace's network allowlist). Worth a read-only evaluation if you want, not a change.
7. **Custom SQLite (compile from upstream, or compile out FTS5).** 3.54.0 or later fixes 119373. For 154739/154740 no release exists, so a custom
   build would have to take a trunk snapshot, and Python's `_sqlite3` links `libsqlite3.so.0`, so replacing it is an intrusive change to the base. The
   scanner would still report the Debian package unless that package were removed. **Highest effort, not smallest, not recommended.**

## 7. Proposed sequence (each step waits for your approval)

| Step | What | Approval needed | Output |
|---|---|---|---|
| R1 | Add register entries for 154739 and 154740 (TEST-only, dated), update `docs/design` references | yes: new acceptances | commit on `testing/c8` or a new branch, one release-security run |
| R2 | Decide renewal for 91094 and 119586 (renew to a dated expiry, or let lapse) | yes, by about 2027-01-08 | register edit or recorded decision |
| R3 | Track Debian 13.9 / trixie security updates for sqlite3, acl, dpkg; on release, re-pin the digest and re-scan | yes for the digest change | re-scan report, stale entries removed |
| R4 | Decide the production position for the 49 (A, B or C) | yes: your risk decision | decision record; if A, a design for a production-acceptance schema and a release mode in the gate |
| R5 | Optional: disposable-branch experiment for package purge (item 4) and a read-only evaluation of the hardened image (item 6) | yes | comparison scan, no change to the release image |
| R6 | Re-qualification decision for the final candidate image | yes | existing P4 item in the readiness checklist |

Until each step is approved: no dependency changes, no new acceptance cycles, no product implementation, no waivers, no deployment, no merge, no
protected-branch changes. R1 to R3 are small; R4 is the real release decision and is not one I can make.

## 8. Open items I could not settle from the pages available

- Fixed versions for CVE-2026-119374, 119379 and 119586, and the Debian tracker entries for CVE-2026-78408 and 78410, were not read.
- Whether Debian 13.9 will carry the acl 2.4.0 update is the Debian security team's stated intent ("point release update"), not a date.
- Alpine, the hardened image and forky were assessed from package-index and tracker pages only; none was scanned.
- The third-party tracker mirror that showed "No fix yet" for 154739 should be rechecked against the Debian tracker before the entries are written.
