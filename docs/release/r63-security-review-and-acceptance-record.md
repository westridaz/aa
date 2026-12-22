# R6.3 security review and acceptance record (FOR OPERATOR SIGNATURE)

**Status: UNSIGNED. NO ACCEPTANCE IS GRANTED BY THIS DOCUMENT.** It was prepared on 2026-12-22 for the frozen candidate and exists only to be completed and signed by the operator. Claude has not ticked any box, written any date of acceptance, or modified `docs/release/finding-register.json` (all 53 entries stay "accepted for isolated TEST qualification only").

Candidate: stamp `b6114453592539da0b3bc823a18a6261eb517fe1`, image `ghcr.io/westridaz/aa@sha256:b27871b09801dae8f1dfc5745cac3c3da1ef8a530c26624b805514876c639106`, agent `0.6.0-rc1-dev.25f8a3820750`. Scanner: Trivy 0.58.1, base `python:3.14-slim` (Debian 13.8). Release-security run `51140426758`: FIXABLE 0, UNREVIEWED 0, RELEASE BLOCKERS 0, accepted for TEST only 53 (the applicability evidence step passed on this image). None of the 53 entries has a fix in Debian 13 at the scan time. Full reasoning, residual risk and mitigation evidence per CVE: `encrypted-dns-r63-final-operator-decision.md` section 3 (the recommendations below repeat it and are not decisions).

## How to complete this record
1. For each of the 16 decisions choose **one** box. 2. Where you accept, enter a re-review date and an expiry date (47 of the 53 entries have **no** expiry today). 3. Sign and date section 3. 4. Choose where the acceptance is recorded (section 4). A decision left blank means **not accepted**.

Common conditions that apply to every "accept" (each is enforced by the release-security evidence step or tests that passed on the candidate): every set-id bit cleared; deployment without `--privileged`, without `CAP_SYS_ADMIN`, without a shared host namespace; no SQLite shell, dpkg-source, quilt or Archive::Tar in the image; the application starts no process and selects no locale; the backup-restore guard test (`test_a_file_that_declares_a_virtual_table_is_refused_before_anything_touches_it`) stays a release gate; the encrypted-DNS lock is proven with `release-eligibility` `eligible: true` at deployment.

## 1. The 16 CVE decisions (53 register entries)
| # | CVE | Subject | Entries | Applicability | Register expiry | Recommendation (mine, not a decision) | Operator decision | Re-review date | Expiry date |
|---|---|---|---|---|---|---|---|---|---|
| 1 | CVE-2025-69720 | ncurses terminfo overflow | 4 | limited | none | Accept, conditional | [ ] Accept  [ ] Accept with changed conditions  [ ] Not accepted | ____ | ____ |
| 2 | CVE-2026-119373 | SQLite FTS5 heap overflow | 1 | limited | none | Accept, conditional | [ ] Accept  [ ] Accept with changed conditions  [ ] Not accepted | ____ | ____ |
| 3 | CVE-2026-119374 | SQLite corrupted FTS5 index | 1 | limited | none | Accept, conditional | [ ] Accept  [ ] Accept with changed conditions  [ ] Not accepted | ____ | ____ |
| 4 | CVE-2026-119379 | SQLite session changesets | 1 | not_applicable | none | Accept | [ ] Accept  [ ] Accept with changed conditions  [ ] Not accepted | ____ | ____ |
| 5 | CVE-2026-119586 | sqlite3 shell .recover (shell absent) | 1 | not_applicable | 2027-01-15 | Accept; keep the 2027-01-15 date | [ ] Accept  [ ] Accept with changed conditions  [ ] Not accepted | ____ | ____ |
| 6 | CVE-2026-146838 | glibc wcrtomb/wcsrtombs with CP1255 locale | 2 | limited | 2027-01-15 | Accept, conditional; re-review 2027-01-08 | [ ] Accept  [ ] Accept with changed conditions  [ ] Not accepted | ____ | ____ |
| 7 | CVE-2026-154739 | SQLite FTS5 NEAR heap overflow | 1 | limited | 2027-01-15 | Accept as a short dated decision only; re-review 2027-01-08 | [ ] Accept  [ ] Accept with changed conditions  [ ] Not accepted | ____ | ____ |
| 8 | CVE-2026-154740 | SQLite FTS5 prefix merge heap overflow | 1 | limited | 2027-01-15 | Accept as a short dated decision only; re-review 2027-01-08 | [ ] Accept  [ ] Accept with changed conditions  [ ] Not accepted | ____ | ____ |
| 9 | CVE-2026-16742 | systemd-homed (absent) | 2 | not_applicable | none | Accept | [ ] Accept  [ ] Accept with changed conditions  [ ] Not accepted | ____ | ____ |
| 10 | CVE-2026-54369 | libacl symlink traversal | 1 | limited | none | Accept, conditional; re-scan after Debian 13.9 | [ ] Accept  [ ] Accept with changed conditions  [ ] Not accepted | ____ | ____ |
| 11 | CVE-2026-76642 | mount helper post-hooks (local, set-uid mount) | 9 | limited | none | Accept, conditional | [ ] Accept  [ ] Accept with changed conditions  [ ] Not accepted | ____ | ____ |
| 12 | CVE-2026-78408 | nsenter --join-cgroup (needs namespace privilege) | 9 | limited | none | Accept, conditional | [ ] Accept  [ ] Accept with changed conditions  [ ] Not accepted | ____ | ____ |
| 13 | CVE-2026-78409 | X-mount.subdir symlink escape (local, set-uid mount) | 9 | limited | none | Accept, conditional | [ ] Accept  [ ] Accept with changed conditions  [ ] Not accepted | ____ | ____ |
| 14 | CVE-2026-78410 | bind-mount source not pinned (local, set-uid mount) | 9 | limited | none | Accept, conditional | [ ] Accept  [ ] Accept with changed conditions  [ ] Not accepted | ____ | ____ |
| 15 | CVE-2026-91094 | dpkg-source quilt traversal (absent) | 1 | limited | 2027-01-15 | Accept, conditional; renew or retire before 2027-01-15 | [ ] Accept  [ ] Accept with changed conditions  [ ] Not accepted | ____ | ____ |
| 16 | CVE-2026-9538 | perl Archive::Tar (absent) | 1 | not_applicable | none | Accept | [ ] Accept  [ ] Accept with changed conditions  [ ] Not accepted | ____ | ____ |

Total entries covered by the 16 decisions: **53** (CVE-2026-76642, -78408, -78409, -78410: 9 each = 36; CVE-2025-69720: 4; CVE-2026-146838, -16742: 2 each; the other nine CVEs: 1 each).

## 2. Entries per decision (every register entry appears exactly once)

| Decision # | CVE | Package | Installed version |
|---|---|---|---|
| 1 | CVE-2025-69720 | libncursesw6 | 6.5+20250216-2 |
| 1 | CVE-2025-69720 | libtinfo6 | 6.5+20250216-2 |
| 1 | CVE-2025-69720 | ncurses-base | 6.5+20250216-2 |
| 1 | CVE-2025-69720 | ncurses-bin | 6.5+20250216-2 |
| 2 | CVE-2026-119373 | libsqlite3-0 | 3.46.1-7+deb13u2 |
| 3 | CVE-2026-119374 | libsqlite3-0 | 3.46.1-7+deb13u2 |
| 4 | CVE-2026-119379 | libsqlite3-0 | 3.46.1-7+deb13u2 |
| 5 | CVE-2026-119586 | libsqlite3-0 | 3.46.1-7+deb13u2 |
| 6 | CVE-2026-146838 | libc-bin | 2.41-12+deb13u6 |
| 6 | CVE-2026-146838 | libc6 | 2.41-12+deb13u6 |
| 7 | CVE-2026-154739 | libsqlite3-0 | 3.46.1-7+deb13u2 |
| 8 | CVE-2026-154740 | libsqlite3-0 | 3.46.1-7+deb13u2 |
| 9 | CVE-2026-16742 | libsystemd0 | 257.13-1~deb13u1 |
| 9 | CVE-2026-16742 | libudev1 | 257.13-1~deb13u1 |
| 10 | CVE-2026-54369 | libacl1 | 2.3.2-2+b1 |
| 11 | CVE-2026-76642 | bsdutils | 1:2.41.5-0+deb13u1 |
| 11 | CVE-2026-76642 | libblkid1 | 2.41.5-0+deb13u1 |
| 11 | CVE-2026-76642 | liblastlog2-2 | 2.41.5-0+deb13u1 |
| 11 | CVE-2026-76642 | libmount1 | 2.41.5-0+deb13u1 |
| 11 | CVE-2026-76642 | libsmartcols1 | 2.41.5-0+deb13u1 |
| 11 | CVE-2026-76642 | libuuid1 | 2.41.5-0+deb13u1 |
| 11 | CVE-2026-76642 | login | 1:4.16.0-2+really2.41.5-0+deb13u1 |
| 11 | CVE-2026-76642 | mount | 2.41.5-0+deb13u1 |
| 11 | CVE-2026-76642 | util-linux | 2.41.5-0+deb13u1 |
| 12 | CVE-2026-78408 | bsdutils | 1:2.41.5-0+deb13u1 |
| 12 | CVE-2026-78408 | libblkid1 | 2.41.5-0+deb13u1 |
| 12 | CVE-2026-78408 | liblastlog2-2 | 2.41.5-0+deb13u1 |
| 12 | CVE-2026-78408 | libmount1 | 2.41.5-0+deb13u1 |
| 12 | CVE-2026-78408 | libsmartcols1 | 2.41.5-0+deb13u1 |
| 12 | CVE-2026-78408 | libuuid1 | 2.41.5-0+deb13u1 |
| 12 | CVE-2026-78408 | login | 1:4.16.0-2+really2.41.5-0+deb13u1 |
| 12 | CVE-2026-78408 | mount | 2.41.5-0+deb13u1 |
| 12 | CVE-2026-78408 | util-linux | 2.41.5-0+deb13u1 |
| 13 | CVE-2026-78409 | bsdutils | 1:2.41.5-0+deb13u1 |
| 13 | CVE-2026-78409 | libblkid1 | 2.41.5-0+deb13u1 |
| 13 | CVE-2026-78409 | liblastlog2-2 | 2.41.5-0+deb13u1 |
| 13 | CVE-2026-78409 | libmount1 | 2.41.5-0+deb13u1 |
| 13 | CVE-2026-78409 | libsmartcols1 | 2.41.5-0+deb13u1 |
| 13 | CVE-2026-78409 | libuuid1 | 2.41.5-0+deb13u1 |
| 13 | CVE-2026-78409 | login | 1:4.16.0-2+really2.41.5-0+deb13u1 |
| 13 | CVE-2026-78409 | mount | 2.41.5-0+deb13u1 |
| 13 | CVE-2026-78409 | util-linux | 2.41.5-0+deb13u1 |
| 14 | CVE-2026-78410 | bsdutils | 1:2.41.5-0+deb13u1 |
| 14 | CVE-2026-78410 | libblkid1 | 2.41.5-0+deb13u1 |
| 14 | CVE-2026-78410 | liblastlog2-2 | 2.41.5-0+deb13u1 |
| 14 | CVE-2026-78410 | libmount1 | 2.41.5-0+deb13u1 |
| 14 | CVE-2026-78410 | libsmartcols1 | 2.41.5-0+deb13u1 |
| 14 | CVE-2026-78410 | libuuid1 | 2.41.5-0+deb13u1 |
| 14 | CVE-2026-78410 | login | 1:4.16.0-2+really2.41.5-0+deb13u1 |
| 14 | CVE-2026-78410 | mount | 2.41.5-0+deb13u1 |
| 14 | CVE-2026-78410 | util-linux | 2.41.5-0+deb13u1 |
| 15 | CVE-2026-91094 | dpkg | 1.22.22 |
| 16 | CVE-2026-9538 | perl-base | 5.40.1-6+deb13u1 |

## 3. Review and acceptance statement (to be completed by the operator)
I have reviewed the evidence in `encrypted-dns-r63-final-operator-decision.md` section 3 and the register for the 16 decisions above. The acceptances I ticked apply **to the R6.3 candidate named above only**, for the R6.3 scope (encrypted DNS locked, single-director zones), and expire on the dates I entered. They are not renewed automatically; any renewal needs a new signed decision. A fix published by Debian for any accepted CVE ends its acceptance.

Open items that remain regardless of this record: B8 historical contact and isolation of a restarted dev manager (unverified, see the B8 scoped decision), the DoT key-copy question for R6.4, the ten production blockers as recorded.

Reviewed and decided by: ______________________________   Role: ______________   Date: ______________   Signature: ______________________

## 4. Where the decision is recorded (choose one)
[ ] (a) In this signed record only; the register stays unchanged and the frozen candidate untouched (recommended).
[ ] (b) By editing the register: requires a separate instruction, one CI cycle, a new stamp, and may change the image digest.

## 5. Dates that follow from the register today
2027-01-08 re-review (CVE-2026-146838, -154739, -154740); 2027-01-15 register expiry (CVE-2026-91094, -119586, -146838, -154739, -154740: six entries); re-scan after Debian 13.9 or any trixie security update.
