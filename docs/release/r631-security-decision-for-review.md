# R6.3.1 security decision, for operator review

**Status: UNDECIDED. Prepared 23 December 2026 by Claude. Every box is blank and nothing is accepted.** This is not a deployment approval.

| | |
|---|---|
| Image this decision covers | `ghcr.io/westridaz/aa@sha256:67e132b24c2261bce57f94f32076a16c03004c25e8898f0f12d910d3401ee55c` and no other |
| Commit | `373308ca9fe76cc563f396b89dcd56b98bcf6d6c` (`testing/r631`) |
| Agent | `0.6.0-rc1-dev.25f8a3820750`, commit `b8923581`, unchanged |
| Scan | release-security run 51429789313, Trivy 0.58.1, 23 December 2026: HIGH 53, CRITICAL 0, fixable 0, unreviewed 0, release blockers 0 |
| Earlier decision | `r63-security-review-and-acceptance-record.md` covers `sha256:b27871b0...` only and does **not** carry over |

## 1. What differs from the 53 findings accepted for R6.3

* **HIGH and CRITICAL: no difference.** The same 53 combinations of CVE, package and installed version; none added, none removed, none with a fix. They match both the R6.3 acceptance record and the TEST register exactly.
* **axios:** GHSA-6746-99mh-37fc (CVE-2026-139876) is gone. It was never one of the 53; `npm audit` reports it, not the image scan.
* **One new identifier, not in the 53: CVE-2026-120664 (OpenSSL).** It is decision 17 below. The scanner lists it with severity UNKNOWN on three packages, which is why the gate does not count it.

## 2. Decisions 1 to 16: the findings already accepted for R6.3

Same findings, packages and versions, so the reasoning, residual risk and mitigations in `docs/design/encrypted-dns-r63-final-operator-decision.md` section 3 still apply. The applicability evidence step (no set-id files, no systemd-homed, no Archive::Tar, no dpkg-source or quilt, no SQLite shell, no process execution by the application, virtual-table restore guard) passed again on this image. The recommendations are mine, not decisions.

| # | CVE | Subject | Entries | Applicability | Recommendation | Operator decision |
|---|---|---|---|---|---|---|
| 1 | CVE-2025-69720 | ncurses terminfo overflow | 4 | limited | Accept, conditional | [ ] Accept  [ ] Accept with changes  [ ] Not accepted |
| 2 | CVE-2026-119373 | SQLite FTS5 heap overflow | 1 | limited | Accept, conditional | [ ] Accept  [ ] Accept with changes  [ ] Not accepted |
| 3 | CVE-2026-119374 | SQLite corrupted FTS5 index | 1 | limited | Accept, conditional | [ ] Accept  [ ] Accept with changes  [ ] Not accepted |
| 4 | CVE-2026-119379 | SQLite session changesets | 1 | not_applicable | Accept | [ ] Accept  [ ] Accept with changes  [ ] Not accepted |
| 5 | CVE-2026-119586 | sqlite3 shell .recover (shell absent) | 1 | not_applicable | Accept; keep the 2027-01-15 date | [ ] Accept  [ ] Accept with changes  [ ] Not accepted |
| 6 | CVE-2026-146838 | glibc wcrtomb/wcsrtombs with CP1255 locale | 2 | limited | Accept, conditional; re-review 2027-01-08 | [ ] Accept  [ ] Accept with changes  [ ] Not accepted |
| 7 | CVE-2026-154739 | SQLite FTS5 NEAR heap overflow | 1 | limited | Accept as a short dated decision only; re-review 2027-01-08 | [ ] Accept  [ ] Accept with changes  [ ] Not accepted |
| 8 | CVE-2026-154740 | SQLite FTS5 prefix merge heap overflow | 1 | limited | Accept as a short dated decision only; re-review 2027-01-08 | [ ] Accept  [ ] Accept with changes  [ ] Not accepted |
| 9 | CVE-2026-16742 | systemd-homed (absent) | 2 | not_applicable | Accept | [ ] Accept  [ ] Accept with changes  [ ] Not accepted |
| 10 | CVE-2026-54369 | libacl symlink traversal | 1 | limited | Accept, conditional; re-scan after Debian 13.9 | [ ] Accept  [ ] Accept with changes  [ ] Not accepted |
| 11 | CVE-2026-76642 | mount helper post-hooks (local, set-uid mount) | 9 | limited | Accept, conditional | [ ] Accept  [ ] Accept with changes  [ ] Not accepted |
| 12 | CVE-2026-78408 | nsenter --join-cgroup (needs namespace privilege) | 9 | limited | Accept, conditional | [ ] Accept  [ ] Accept with changes  [ ] Not accepted |
| 13 | CVE-2026-78409 | X-mount.subdir symlink escape (local, set-uid mount) | 9 | limited | Accept, conditional | [ ] Accept  [ ] Accept with changes  [ ] Not accepted |
| 14 | CVE-2026-78410 | bind-mount source not pinned (local, set-uid mount) | 9 | limited | Accept, conditional | [ ] Accept  [ ] Accept with changes  [ ] Not accepted |
| 15 | CVE-2026-91094 | dpkg-source quilt traversal (absent) | 1 | limited | Accept, conditional; renew or retire before 2027-01-15 | [ ] Accept  [ ] Accept with changes  [ ] Not accepted |
| 16 | CVE-2026-9538 | perl Archive::Tar (absent) | 1 | not_applicable | Accept | [ ] Accept  [ ] Accept with changes  [ ] Not accepted |

To decide all 16 at once: [ ] I accept decisions 1 to 16 for the image named above, on the terms in section 4.

## 3. Decision 17: CVE-2026-120664 (OpenSSL)

| | |
|---|---|
| Packages | `libssl3t64`, `openssl`, `openssl-provider-legacy`, all 3.5.10-1~deb13u1 |
| Flaw | Checking a specially malformed certificate chain can use up to about a minute of CPU (denial of service). No memory corruption or disclosure; the chain is still rejected |
| Needed for the attack | The application must install a certificate-check callback that accepts verification errors, which OpenSSL advises against |
| Severity | Scanner: UNKNOWN. Third-party CVE pages: 7.5 HIGH. Debian: minor, fix postponed to the next OpenSSL security update |
| Fix | Upstream OpenSSL 3.5.11. Debian 13: none yet |
| Reach in the manager (static reading) | **Not reached as far as I can establish.** The application code creates its TLS connections with Python's default verifying contexts and installs no such callback; there is no pyOpenSSL in the locked packages. Agents are Go programs and do not use OpenSSL. Not tested dynamically |
| **Also in production now** | The deployed R6.3 image has the same OpenSSL packages. The CVE was published on 22 December and was not in the scan your R6.3 decision was based on, so **that decision does not cover it** |

Recommendation (mine): accept as not applicable, with the same short dates, and take the Debian fix when it is published.

**Consequence to expect:** if the scanner's database changes the rating to HIGH, the release-security gate will fail as "unreviewed" on every branch, including R6.4.3, until a register entry is approved. No register change was made.

* For R6.3.1 (`sha256:67e132b2...`): [ ] Accept  [ ] Accept with changes  [ ] Not accepted
* For the deployed R6.3 image (`sha256:b27871b0...`): [ ] Accept  [ ] Accept with changes  [ ] Not accepted

## 4. Terms proposed (the R6.3 terms, unchanged)

1. Valid for the exact image digest above only.
2. Re-review date: ____________ Expiry date: ____________ (R6.3 uses 2027-01-08 and 2027-01-15. I suggest the same dates so that everything is reviewed together. No automatic renewal.)
3. A fixed package ends the acceptance of that CVE for that package.
4. SQLite findings (decisions 2 to 5, 7, 8): restore only trusted backups made by this manager. This is an operator procedure; the product does not enforce it.
5. Encrypted DNS stays locked; at most one director per zone.

## 5. To confirm if you later approve deployment

Exact digest running; not privileged, no `CAP_SYS_ADMIN`, no shared host namespaces, capabilities dropped, `no-new-privileges`; process uid 10001; `ENCRYPTED_DNS_RELEASE_LOCK=true` and release eligibility `eligible=true` with no blockers; `AGENT_AUTO_UPDATE=false`; at most one director per zone; SQLite restore rule acknowledged; dates in the calendar; separate final deployment approval. Rollback image: `sha256:b27871b09801dae8f1dfc5745cac3c3da1ef8a530c26624b805514876c639106` (no database change between the two).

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

Sources for decision 17: https://security-tracker.debian.org/tracker/CVE-2026-120664 and https://cvefocus.com/cve/CVE-2026-120664 (read 23 December 2026).
