# R6.3 security review and acceptance record

**Status: DECIDED BY THE OPERATOR, 2026-12-22 21:13 (Paris time), by written instruction in the working session. The handwritten signature in section 3 is still to be added by the operator.** The boxes and dates below were entered by Claude exactly as instructed in that message; Claude granted nothing on its own. `docs/release/finding-register.json` was **not** modified (its 53 entries stay "accepted for isolated TEST qualification only"); this signed record is the only place the production decision is recorded, and the frozen candidate is unchanged.

**The operator's decision (verbatim essentials):** "I approve the 16 documented CVE decisions covering all 53 register entries, subject to their individual mitigation conditions, for the frozen R6.3 candidate only. Set the re-review date to 2027-01-08 and the expiry date to 2027-01-15 for every acceptance. No automatic renewal. Availability of a fixed package ends the applicable acceptance. For the SQLite findings, restrict backup restoration to trusted internally generated backups. ... Production deployment remains conditional on confirming the actual deployment satisfies the documented security conditions, the encrypted-DNS release eligibility check and the supported single-director scope. No further development, CI, merge or deployment until I give the final deployment approval."

Candidate: stamp `b6114453592539da0b3bc823a18a6261eb517fe1`, image `ghcr.io/westridaz/aa@sha256:b27871b09801dae8f1dfc5745cac3c3da1ef8a530c26624b805514876c639106`, agent `0.6.0-rc1-dev.25f8a3820750`. Scanner: Trivy 0.58.1, base `python:3.14-slim` (Debian 13.8). Release-security run `51140426758`: FIXABLE 0, UNREVIEWED 0, RELEASE BLOCKERS 0, accepted for TEST only 53 (the applicability evidence step passed on this image). None of the 53 entries has a fix in Debian 13 at the scan time. Full reasoning, residual risk and mitigation evidence per CVE: `encrypted-dns-r63-final-operator-decision.md` section 3 (the recommendations below repeat it and are not decisions).

## Terms of the acceptance
1. Scope: the frozen R6.3 candidate only (stamp and image above). Any other image, stamp or release needs a new decision.
2. Every acceptance: **re-review 2027-01-08, expiry 2027-01-15**. **No automatic renewal**; after 2027-01-15 an acceptance does not exist unless a new signed decision is made. (47 of the 53 register entries have no expiry date in the TEST register; this record supplies one for all 53.)
3. **A fixed package ends the applicable acceptance**: when Debian (or upstream, for a library the image carries) publishes a fixed version of an accepted package, the acceptance of that CVE for that package ends and the fixed package must be taken before any further deployment.
4. **SQLite condition (CVE-2026-119373, -119374, -119379, -119586, -154739, -154740): backup restoration is restricted to trusted, internally generated backups** (a backup produced by this manager or its own scheduled/off-site backup of this deployment). A backup file from any other origin is not restored. This is an operator procedure: the product does not enforce it (the restore endpoint is administrator-only and accepts any file, and its virtual-table guard stays as the technical backstop), and no development was done for it.
5. Production deployment remains **conditional** (section 6): it needs the deployment check below, and the operator's separate final deployment approval, which has not been given.

Common conditions that apply to every "accept" (each is enforced by the release-security evidence step or tests that passed on the candidate): every set-id bit cleared; deployment without `--privileged`, without `CAP_SYS_ADMIN`, without a shared host namespace; no SQLite shell, dpkg-source, quilt or Archive::Tar in the image; the application starts no process and selects no locale; the backup-restore guard test (`test_a_file_that_declares_a_virtual_table_is_refused_before_anything_touches_it`) stays a release gate; the encrypted-DNS lock is proven with `release-eligibility` `eligible: true` at deployment.

## 1. The 16 CVE decisions (53 register entries)
| # | CVE | Subject | Entries | Applicability | Register expiry | Recommendation (mine, not a decision) | Operator decision | Re-review date | Expiry date |
|---|---|---|---|---|---|---|---|---|---|
| 1 | CVE-2025-69720 | ncurses terminfo overflow | 4 | limited | none | Accept, conditional | [x] Accept  [ ] Accept with changed conditions  [ ] Not accepted | 2027-01-08 | 2027-01-15 |
| 2 | CVE-2026-119373 | SQLite FTS5 heap overflow | 1 | limited | none | Accept, conditional | [x] Accept  [ ] Accept with changed conditions  [ ] Not accepted | 2027-01-08 | 2027-01-15 |
| 3 | CVE-2026-119374 | SQLite corrupted FTS5 index | 1 | limited | none | Accept, conditional | [x] Accept  [ ] Accept with changed conditions  [ ] Not accepted | 2027-01-08 | 2027-01-15 |
| 4 | CVE-2026-119379 | SQLite session changesets | 1 | not_applicable | none | Accept | [x] Accept  [ ] Accept with changed conditions  [ ] Not accepted | 2027-01-08 | 2027-01-15 |
| 5 | CVE-2026-119586 | sqlite3 shell .recover (shell absent) | 1 | not_applicable | 2027-01-15 | Accept; keep the 2027-01-15 date | [x] Accept  [ ] Accept with changed conditions  [ ] Not accepted | 2027-01-08 | 2027-01-15 |
| 6 | CVE-2026-146838 | glibc wcrtomb/wcsrtombs with CP1255 locale | 2 | limited | 2027-01-15 | Accept, conditional; re-review 2027-01-08 | [x] Accept  [ ] Accept with changed conditions  [ ] Not accepted | 2027-01-08 | 2027-01-15 |
| 7 | CVE-2026-154739 | SQLite FTS5 NEAR heap overflow | 1 | limited | 2027-01-15 | Accept as a short dated decision only; re-review 2027-01-08 | [x] Accept  [ ] Accept with changed conditions  [ ] Not accepted | 2027-01-08 | 2027-01-15 |
| 8 | CVE-2026-154740 | SQLite FTS5 prefix merge heap overflow | 1 | limited | 2027-01-15 | Accept as a short dated decision only; re-review 2027-01-08 | [x] Accept  [ ] Accept with changed conditions  [ ] Not accepted | 2027-01-08 | 2027-01-15 |
| 9 | CVE-2026-16742 | systemd-homed (absent) | 2 | not_applicable | none | Accept | [x] Accept  [ ] Accept with changed conditions  [ ] Not accepted | 2027-01-08 | 2027-01-15 |
| 10 | CVE-2026-54369 | libacl symlink traversal | 1 | limited | none | Accept, conditional; re-scan after Debian 13.9 | [x] Accept  [ ] Accept with changed conditions  [ ] Not accepted | 2027-01-08 | 2027-01-15 |
| 11 | CVE-2026-76642 | mount helper post-hooks (local, set-uid mount) | 9 | limited | none | Accept, conditional | [x] Accept  [ ] Accept with changed conditions  [ ] Not accepted | 2027-01-08 | 2027-01-15 |
| 12 | CVE-2026-78408 | nsenter --join-cgroup (needs namespace privilege) | 9 | limited | none | Accept, conditional | [x] Accept  [ ] Accept with changed conditions  [ ] Not accepted | 2027-01-08 | 2027-01-15 |
| 13 | CVE-2026-78409 | X-mount.subdir symlink escape (local, set-uid mount) | 9 | limited | none | Accept, conditional | [x] Accept  [ ] Accept with changed conditions  [ ] Not accepted | 2027-01-08 | 2027-01-15 |
| 14 | CVE-2026-78410 | bind-mount source not pinned (local, set-uid mount) | 9 | limited | none | Accept, conditional | [x] Accept  [ ] Accept with changed conditions  [ ] Not accepted | 2027-01-08 | 2027-01-15 |
| 15 | CVE-2026-91094 | dpkg-source quilt traversal (absent) | 1 | limited | 2027-01-15 | Accept, conditional; renew or retire before 2027-01-15 | [x] Accept  [ ] Accept with changed conditions  [ ] Not accepted | 2027-01-08 | 2027-01-15 |
| 16 | CVE-2026-9538 | perl Archive::Tar (absent) | 1 | not_applicable | none | Accept | [x] Accept  [ ] Accept with changed conditions  [ ] Not accepted | 2027-01-08 | 2027-01-15 |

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

Open items that remain regardless of this record (and not covered by it): B8 historical contact and isolation of a restarted dev manager (unverified, see the B8 scoped decision), the DoT key-copy question for R6.4, the ten production blockers as recorded.

Decision given in the session on 2026-12-22 21:13 (Paris time).
Handwritten signature (to be added by the operator): Name ______________________   Role ______________   Date ______________   Signature ______________________

## 4. Where the decision is recorded
[x] (a) In this signed record only; the register stays unchanged and the frozen candidate untouched (chosen by the operator).
[ ] (b) By editing the register (not chosen).

## 5. Dates
Re-review **2027-01-08**, expiry **2027-01-15**, for all 16 decisions. Re-scan after Debian 13.9 or any trixie security update (an applicable fix ends the acceptance, term 3).

## 6. Conditions to be confirmed on the ACTUAL deployment before production (checklist; nothing here has been confirmed, no deployment exists)
| # | Condition | How it is confirmed | Result |
|---|---|---|---|
| C1 | Image is exactly `ghcr.io/westridaz/aa@sha256:b27871b09801dae8f1dfc5745cac3c3da1ef8a530c26624b805514876c639106` | `docker inspect` of the running container (image digest) | Operator-reported 2026-12-22 |
| C2 | Container runs without `--privileged`, without `CAP_SYS_ADMIN`, without shared host PID, network or cgroup namespace, with `no-new-privileges` and capabilities dropped as in the compose file | `docker inspect` (HostConfig: Privileged, CapAdd, CapDrop, PidMode, NetworkMode, SecurityOpt) | Operator-confirmed 2026-12-22 21:50 |
| C3 | Process runs as uid 10001 after start | `docker exec <container> id` | Operator-reported 2026-12-22 |
| C4 | No set-id file in the image | release-security evidence step passed on the candidate (run 51140426758); confirm the image is that image (C1) | ____ |
| C5 | Encrypted-DNS lock on: `ENCRYPTED_DNS_RELEASE_LOCK` unset or true; `GET /api/encrypted-dns/release-eligibility` returns `eligible: true` with no blockers (as an administrator, on the target manager, after the agents reported) | the API response, kept with the date | Operator-reported 2026-12-22: locked=true, eligible=true, blockers=[], inert=[] |
| C6 | Single-director scope: every zone has at most one director | Fleet → Load Balancers (the product does not enforce this) | Operator-confirmed 2026-12-22 21:50: zero directors in LAB, LAN, IoT, TEST |
| C7 | SQLite condition: operators know the backup-restore rule (term 4) | procedure acknowledged | ____ |
| C8 | Dates diarised: 2027-01-08 review, 2027-01-15 expiry | calendar | ____ |
| C9 | Final deployment approval given by the operator | separate instruction (NOT given yet) | ____ |

## 7. Deployment note (2026-12-22)
The operator reported the production manager deployed on the exact digest, with the lock on and `eligible=true` (see `docs/design/encrypted-dns-r63-production-deployment-record.md`, which maps the report to C1 to C9; C6, C7, C8 are not reported and C2 is partly reported). The acceptance terms above are unchanged and apply to that digest only.

Update 21:50: C2 and C6 confirmed by the operator and the rollback digest and pre-upgrade backup recorded (see the deployment record, sections 2 to 2b). C7, C8 and C9 remain open.

## 8. Addendum, 23 December 2026: CVE-2026-120664 (OpenSSL)
This finding was not in the scan behind the 16 decisions above. The operator accepted it **conditionally** on 2026-12-23 at 21:42 for this exact image (`sha256:b27871b09801dae8f1dfc5745cac3c3da1ef8a530c26624b805514876c639106`) and for the R6.3.1 image only: official OpenSSL severity Low; it requires a verification callback that accepts errors; non-exploitability is **not** claimed as dynamically verified; re-review 2027-01-08, expiry 2027-01-15, no automatic renewal; a published fixed package ends it. Full text: `r631-security-decision-for-review.md`, decision 17. The 16 decisions above and their terms are unchanged.

## 9. Addendum, 24 December 2026: axios findings in the deployed R6.3 image

Recorded at the operator's instruction. This image ships axios 1.20.0. Published or found after the decision above, and **not accepted for this image**:

| Finding | Rating | Fixed in | Reach (static reading, not verified dynamically) |
|---|---|---|---|
| CVE-2026-151520 (GHSA-5gxj-9r28-x6r4) | medium | no 1.x fix | Needs the fetch adapter, a set `maxContentLength` and an attacker-chosen address; the interface has none of these |
| CVE-2026-144616 (GHSA-26pv-57r2-4g6r) | moderate | 1.22.0 | Needs a base address of only slashes; the interface uses `/api` |
| CVE-2026-139876 (GHSA-6746-99mh-37fc) | high | 1.21.0 | See the R6.3.1 hotfix proposal |

The last two are fixed by the rebuilt R6.3.1 (`sha256:61088720b0f0d484b97a10122c1aeeb1e86a3369505b8a865e703626510467e3`), which is accepted but not deployed.
