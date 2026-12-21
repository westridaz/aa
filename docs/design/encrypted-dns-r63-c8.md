# R6.3 C8: qualification consolidation of the managed Unbound role (documentation checkpoint)

> **CLOSURE (2026-12-21): C8 development qualification approved by the operator for the two-guest, two-image scope recorded in section 8.** Sections 1 to 7 below are the record as written before the live acceptance and are kept unchanged except for the three checklist rows (F9, E6, E7) and the readiness pointer in section 5, which now carry their closed status and a pointer. Development qualification only: **not production-qualified.** The prioritized path to a release is `encrypted-dns-r63-release-readiness.md`.

Status: **documentation checkpoint on `testing/c8`, based on `dcbb6bf75c937b4861b0e361e431d0d830ac4197` (C7 closure, independently accepted 2026-12-20 16:43).** Scope: `r63-managed-unbound-proposal.md` sections 14 and 15 (C8 = qualification, docs, fresh-install and existing-install acceptance checklists). **No product, agent, backend, frontend or release change; no live test was run; nothing deployed; `main` stays at `f73bfe5`.** Every figure below is copied from the checkpoint documents named in the table; where a record says "operator-supplied" it stays that way. Nothing here is production qualification.

## 1. Qualification evidence, C0 to C7 (reused, not repeated)

| Checkpoint | State | CI / regression record | Live evidence | Source |
|---|---|---|---|---|
| C0 real-binary spikes | findings, amended the proposal | none (document only) | runs `49788080329`, `49789906041` (disposable) | `encrypted-dns-r63-c0-findings.md` |
| C1 discovery (read-only) | closed | 2,145 events | TEST-DNS: core invariants, discovery results and remaining cases passed (operator-supplied, not independently captured) | `...-c1.md` sec 9, 14 |
| C2 fresh native install | closed 2026-12-17 | head `844495271a`; Go 781, backend 1,284, e2e 79 | QEMU real-VM matrix (run `49876550207`) + runner VMs; TEST-UNBOUND live incl. reboot (operator-measured) | `...-c2.md` sec 5, 8, 16, 18 |
| C3 adoption | qualified; live on TEST-DNS | 2,398 events | disposable live + reconcile jobs; TEST-DNS functional lifecycle operator-supplied; hash-only rollback record accepted with disclosures | `...-c3.md` sec 3, 9, 10 |
| C4 managed configuration | qualified (C4-R1-S1 closed) | **2,524 events at C4-R1-S1** (corrected); candidate `9d7be7e` | B1: 14 of 14 reconcile jobs, 2,828 live assertions; KMS Part A 12/12 isolation and 22/22 backup acceptance (operator-reported) | `...-c4.md` sec 15-17; `...-c5.md` sec 11 |
| C5 AdGuard upstream | **development-qualified** (C5-R2, `8398150`) | CI `50529333730` 8/8; **2,691 events** | run `50529333699`: 73 PASS, 0 FAIL (runs 1-5 failed first, all recorded) | `...-c5.md` sec 12-13 |
| C6 local DoT | **development-qualified** (`60fb6cb`) | CI `50546218625` attempt 2, 8/8; **2,787 events** | run `50555111744`: 79 PASS, 2 FAIL (both harness assertions; corrected steps not run live); runs 1-2 unsuccessful attempts recorded | `...-c6.md` sec 11 |
| C7 lifecycle | **development-qualified with a documented harness exception** (`dcbb6bf`) | CI `029a413` run `50638960948` 8/8, attempt 1; **2,909 events** (1,597 backend, 105 unit, 146 e2e, 1,030 Go, 31 self-tests) | run 1 `50629998790`: 38 PASS/5 FAIL; run 2 `50635724326`: 45 PASS/1 FAIL (product defect, fixed); run `50640931508`: aborted (harness path defect); run `50644486169`: **29 PASS/1 FAIL (stale `dns-root-data` assertion), accepted as an explicit exception, original result preserved, corrected assertion validated locally only** | `...-c7.md` sec 14-26 |

The regression record only grows: 2,145 (C1) → 2,398 (C3) → **2,524 (C4-R1-S1)** → **2,566 (initial C5)** → 2,691 (C5-R2) → 2,787 (C6) → **2,909 (C7, final baseline, preserved)**. *Correction (operator review of 2026-12-20): an earlier draft of this record attributed 2,566 to C4-R1-S1.* Events are counted by the method of each checkpoint document; the totals are not recomputed here.

### 1.1 Disclosed exceptions (all carried forward)
- **C7:** stale `dns-root-data` harness assertion in run `50644486169` (29 PASS/1 FAIL, job conclusion `failure`; never relabelled); corrected harness not run live. Historical test renamed (`TestUninstallRefusesRecordNamingForeignPackage` → `TestUninstallNeverRemovesARecordedPackageOutsideTheFamily`), disclosed.
- **C6:** two failed harness assertions (step 4 filesystem probe, cause not measured; step 5 expected 127.0.0.1 only, product correctly listens on both loopbacks); a misleading step 14 label; modified assertions `TestMTLSPolicy`, `test_no_route_can_change_unbound_configuration`.
- **CI retries with unknown cause (not called flaky):** C7 `8949dfd` browser e2e (`unbound-upstream.e2e.mjs:225`); C6 `test_totp.py::test_sign_in_then_asks_for_the_code`; earlier e2e and HTTP 429 observations (`...-c6.md` 11.6).
- **Operator-supplied evidence (not independently captured):** C1 and C3 TEST-DNS live results, C2 TEST-UNBOUND live results, KMS Part A.

### 1.2 Outstanding limitations (all retained, none closed here)
1. **Ten formal production blockers open:** B2 rollback/reboot; B5 fresh port-3000 provisioning; B8 DEV isolation; dual-stack encrypted interoperability; DoH external admin exposure; client identity; certificate renewal/generation race; multi-director/multi-backend HA; DoQ/QUIC limits; production security assessment. `docs/release/finding-register.json` is unchanged.
2. **49 TEST-only acceptances** stand. **CVE-2026-91094 and CVE-2026-119586 expire 2027-01-15.**
3. **Unresolved SQLite CVEs:** CVE-2026-154739 and CVE-2026-154740 (`libsqlite3-0 3.46.1-7+deb13u2`, no fixed version) are **unreviewed: not accepted, not waived**; the release-security gate stays failed (expected: `UNREVIEWED (fail): 2`, `RELEASE BLOCKERS (fail): 0`).
4. **Certificate activation restrictions:** production certificate role lock intact (`certificates.Available = false`); DoT works only under a temporary TEST-scope `dot` grant; no production wildcard key on any runner; the DoT key copy readable by the `unbound` group is a production decision (`...-c6.md` sec 3).
5. **OR-1 outstanding:** read-only runtime verification of forwarding configuration; Unbound remote control is not disabled and the distribution-managed `remote-control.conf` is not modified. A host with `control-enable: yes` stays refused for upstream integration. C5 production qualification depends on OR-1.
6. **C7 reporting limitation:** `retained_packages` can list recorded dependencies that are no longer installed; retention is proven by the before/after inventory, not by the list alone (`...-c7.md` sec 22).
7. Package rollback depends on the archive still offering the old version and is never guaranteed. Standalone Unbound on a load balancer without a server record is deferred. Live runs used GitHub runner VMs, and C5-C7 ran the manager in-process rather than from the image (stand-ins per checkpoint).

## 2. Supported distribution matrix (what is claimed, from which evidence)

| Platform (amd64) | Fresh install (C2) | Config lifecycle, adoption (C3/C4) | Upstream, DoT, lifecycle (C5-C7) |
|---|---|---|---|
| Ubuntu 26.04 | supported: QEMU VM + reboot; TEST-UNBOUND live | QEMU guests (C4 evidence) | not exercised live |
| Ubuntu 24.04 | supported: QEMU + runner VM with real AdGuard Home | covered | **exercised live** (runner VMs: C5 73 PASS, C6 79 PASS/2 FAIL, C7 as above) |
| Ubuntu 22.04 | supported: QEMU + runner VM (open observation on one runner job, `...-c2.md` sec 5) | covered | not exercised live |
| Debian 13 | supported: QEMU + reboot | QEMU guests | not exercised live |
| Debian 12 | supported: QEMU + reboot | QEMU guests | not exercised live |
| arm64 / armhf | **refused (unverified)** | - | - |
| any other | unsupported (`existing_unsupported`) | - | - |

Containers are informational and never qualify a platform. **Support for C5-C7 features is therefore evidenced live on Ubuntu 24.04 only**; the other rows rely on C0 package behaviour (exact-version downgrade simulated/performed on Ubuntu 24.04 and Debian 12/13) and on C2-C4 live suites. C8 states this rather than extending the claim.

## 3. Acceptance checklists (concise; each item names the existing evidence, `GAP` marks what is not covered)

### 3.1 Fresh install (new VM, provisioned from the manager)
| # | Requirement | Evidence | Status |
|---|---|---|---|
| F1 | Unbound off by default; plan shows hash/ports; nothing installed before approval | C2 runbook steps 1-2; C7 run 3 setup | covered |
| F2 | Approval installs packages (incl. `unbound-anchor`, `dns-root-data`), start suppressed, loopback only, port 53 and resolver files untouched | C2 live (TEST-UNBOUND, QEMU matrix), C0 | covered |
| F3 | Ready only after verification: checkconf, process, recursion, DNSSEC `ad`/bogus SERVFAIL | C2 runbook step 4; C5-C7 run setups | covered |
| F4 | Agent restart/reconcile causes no reinstall or restart; reboot persistence | C2 steps 6-7 (QEMU reboot, TEST-UNBOUND) | covered |
| F5 | Config change, no-op, stale rejection, explicit rollback, injected bad option | C4 live (12 changes + rollback, 4,034 queries) | covered |
| F6 | AdGuard upstream add/replace/restore, lost-answer handling, loop refusal | C5 run `50529333699` | covered (Ubuntu 24.04 runner) |
| F7 | Local DoT, renewal, withdrawal, expiry (synthetic certificates, TEST grant) | C6 run `50555111744` | covered with the C6 limits |
| F8 | Update with exact versions, release, remove-config, withdraw, uninstall keeping dependencies | C7 runs (update 45 PASS; uninstall 29 PASS/1 exception) | covered with the C7 exception |
| F9 | Plain-DNS chain F1-F5 and F8 from the **deployed manager image** with its background reconcile loop and one reboot (DoT F7 and upstream F6 excluded, C5/C6 evidence retained) | prepared: `c8-image/ACCEPTANCE-PLAN.md` | **GAP-1: closed 2026-12-21** on the earlier candidate image (run `50682861431`, section 8) |
| F10 | Negative cases: existing Unbound, load balancer, old agent, viewer role | C2 runbook step 8; unit/e2e | covered |

### 3.2 Existing install (TEST-DNS class host with an operator-owned Unbound)
| # | Requirement | Evidence | Status |
|---|---|---|---|
| E1 | Discovery changes nothing (hashes, `MainPID`, `ActiveEnterTimestamp`) | C1 live TEST-DNS (operator-supplied) | covered |
| E2 | Preview, hash-bound approval, stale refusal, backup, observe | C3 live TEST-DNS (operator-supplied) | covered |
| E3 | Fragment adoption leaves operator files byte-identical; release; rollback record | C3 live + disposable; record accepted | covered |
| E4 | Managed configuration of the adopted fragment | C4 `cfg-adopted` phases | covered (disposable) |
| E5 | Upstream integration refused on a non-managed Unbound; refused with remote control enabled | C5 design and run 1 finding; unit tests | covered by tests; OR-1 open |
| E6 | Lifecycle actions (update/uninstall/release) refused on an adopted, non-managed Unbound, with the C3 adoption/release workflow intact | unit and e2e tests only (`...-c7.md` sec 2 rule 7); live procedure prepared | **GAP-2: closed 2026-12-21** on the C8-R2 candidate (run `50781053854`, section 8) |
| E7 | Final candidate over data and agent of an earlier release | additive-migration unit tests; local run of two real backend versions on one database (procedure validation, not acceptance); live procedure prepared | **GAP-3: closed 2026-12-21** on the earlier candidate image (run `50682861431`, section 8) |

## 4. Upgrade and rollback procedures (consolidated from the checkpoint records)
**Upgrade (nothing is automatic):** pull the manager image by digest; start it (all new columns are nullable and added additively, no data rewritten); update agents through the existing agent update path; every Unbound feature stays off per host until an administrator enables it; older agents keep working and show *agent lacks capability*. Agent identity: the stamped `release/AGENT_COMMIT` must equal the `agent/` tree built.
**Software rollback:** redeploy the previous manager image digest and previous agent version; added columns are ignored by older code; rolling the agent back removes the capability and the manager reports *agent lacks capability* without error.
**Host-level rollback, by feature:** configuration (C4): restore the previous revision from the Management tab (preview, approve); on drift the agent refuses all writes and the operator restores the verified file by hand (`...-c4.md` sec 11). Adoption (C3): release restores via the hash-only rollback record. Upstream (C5): withdraw/restore reads back and keeps later operator edits. DoT (C6): coordinated withdrawal (restore previewed first, then DoT off). Updates (C7): the preview states whether the previous version can be installed again (a simulation, not a guarantee); a failed update ends `config_restored_package_kept` when the old package is not available; backups of text configuration sit in `/var/lib/adguard-admin-agent/unbound/backups/<operation>/`. Uninstall removes only recorded Unbound-family packages (`remove`, never purge or autoremove) and keeps dependencies and configuration (`rc`).

## 5. Final release-readiness checklist (as written before the closure; the maintained, prioritized version is `encrypted-dns-r63-release-readiness.md`)
- [ ] The ten production blockers (section 1.2) closed one by one with their own live evidence.
- [ ] CVE-2026-154739 and CVE-2026-154740 reviewed by the operator (accept or fix); CVE-2026-91094 and CVE-2026-119586 resolved before 2027-01-15; release-security gate passes.
- [ ] OR-1 designed, tested and live-verified.
- [ ] Certificate activation decision (role lock, key exposure to the `unbound` group, production wildcard handling) taken by the operator; R-CERT checkpoint if wanted.
- [x] GAP-1 to GAP-3 (section 6) closed with live evidence (section 8, two images).
- [x] Platform claims limited to Ubuntu 24.04 for C5-C7 (operator decision 2026-12-20).
- [x] Development qualification C0-C7 with disclosed exceptions (this document).
- [x] Development qualification C8 (section 8), two-image scope, with the failures and findings of every attempt disclosed.
- [ ] Operator review of `docs/unbound.md`, then release notes; merge/deployment only on separate operator authorization.

## 6. Genuinely uncovered requirements and the combined acceptance (procedure prepared; **nothing is run**)
**Platform decision (operator, 2026-12-20 16:49):** Ubuntu 24.04 is accepted as the only live-evidenced platform for C5-C7; no additional distribution qualification run is planned (the optional Debian 13 run is dropped).

Three requirements have no existing evidence and are covered by **one combined procedure on one disposable Ubuntu 24.04 QEMU guest**, specified in `docs/design/live-test/c8-image/ACCEPTANCE-PLAN.md` (exact pinned images, source, criteria and expected results):

**Harness correction (2026-12-20, operator review of `0edf925`).** Before any execution the combined harness was corrected without product, agent or release changes: one agent port end to end, every phase fail closed with a final all-mandatory-phases verdict, the qualified C7 package judges and C3 fixture reused, no `remote-control.conf` change (OR-1 stays outstanding), boot-ID/fresh-activation reboot checks with an exact cache size, both pinned images and agent identities verified, enrolment tokens redacted. See `ACCEPTANCE-PLAN.md` section 0.

| Gap | Scope as approved |
|---|---|
| GAP-3 upgrade over earlier data | pinned earlier manager image with synthetic data and a preserved database backup, then the pinned candidate image: integrity, preserved records, additive migration, agent compatibility, unchanged host configuration |
| GAP-1 chain from the deployed image | the pinned candidate image with its normal background reconciliation, **plain DNS lifecycle only**, with a real guest reboot. **Disclosed, not exercised through the image:** the DoT-enabled chain (C6 evidence retained) and AdGuard Home upstream integration (C5 evidence retained) |
| GAP-2 live refusal on a non-managed install | a separately prepared operator-owned Unbound: C7 update, uninstall and release are refused with the host unchanged, while the legitimate C3 adoption and adoption-release workflow keeps working |

Not planned: any C4-C7 repeat, DEV/TEST host runs, certificate activation or grants, OR-1 work, blocker closure. The procedure was validated locally only as far as the sandbox allows (see the plan, section 7); its first complete execution is the live run, after your review.

## 7. Explicit statements
No live test, deployment, merge, push to `origin`, fork change, firewall change, existing TEST host change, security waiver, grant, protected-branch change or product change occurred in C8. `main` is at `f73bfe5`. Protected branches are unchanged.

## 8. Closure of C8 (2026-12-21, documentation only)

Approved by the operator on 2026-12-21 11:51 ("C8 development qualification is approved"). Nothing here changes a product, agent, backend, frontend or release file, adds or runs a test, restamps, runs CI, deploys, merges or waives anything. `main` stays at `f73bfe5`; all protected branches are unchanged. Every number below is copied from the run logs kept under `docs/design/live-test/c8-image/evidence/`, from `ACCEPTANCE-PLAN.md` or from the operator's verification; the only figures I computed are marked.

### 8.1 What was qualified, and on which image
| Part | Result | Candidate image | Agent | Evidence |
|---|---|---|---|---|
| GAP-3 upgrade of an earlier release over synthetic data | passed | `ghcr.io/westridaz/aa@sha256:02bcc4f5e57ac620e466c2d2c087d8dcc2cb9aef9c92d27e30b2a18595788457` (earlier candidate) | `0.6.0-rc1-dev.b3858d757802` (commit `41ca794f`) over the earlier `0.6.0-rc1-dev.cbd53f1c3fc1` | run `50682861431` |
| GAP-1 plain-DNS chain from the deployed image, incl. reboot and uninstall | passed | the same earlier candidate | the same | run `50682861431` |
| GAP-2 operator-owned Unbound: adoption works, C7 lifecycle refused, release works | **passed** | `ghcr.io/westridaz/aa@sha256:1cc655038db6983f5ea8216776b90fba4d3a033761ac7e4ac12a07ce7d40f2a7` (C8-R2 candidate) | `0.6.0-rc1-dev.ef5c1b606bfb` (commit `4ddd2995ff9dff68e5bd0414b42c382a7d3de44b`, tree `ef5c1b606bfb44c48fd310891f70dfdae50fd790`) | run `50781053854` |

**Two-image scope (preserved, not merged into one claim).** GAP-1 and GAP-3 were executed on the earlier candidate and were not repeated on the C8-R2 candidate; GAP-2 was executed on the C8-R2 candidate only. The C8-R2 candidate differs from the earlier one by two corrective agent/manager changes (C8-R1: the adoption state directory is created before staging; C8-R2: approved adoption actions no longer depend on the HTTP client connection, with a separate bounded rollback context and a manager that recovers the durable terminal outcome by attempt identifier). The earlier image has not been re-qualified for GAP-2, and the C8-R2 image has not been re-run through GAP-1/GAP-3; that gap is accepted by this closure, not closed by evidence.

**GAP-2, run `50781053854` (success, 2026-12-21 10:31:45Z to 10:36:03Z, fresh disposable Ubuntu 24.04 guest that had never held Unbound):** all 72 checks passed, 0 failed: verify-images 2, gap2-seed 2, gap2-provision 11, gap2-fixture 34, gap2 23 (2+2+11+34+23 = 72, my sum of the log's phase lines). The 23 gap2 checks are the original acceptance criteria, unweakened: discovery and untouched host; prefetch conflict refused without an override; exact fragment shown and nothing written by the preview; real adoption with a reload (HTTP 200, `adopted_fragment`) with PID, start time, operator files, DoT certificate, listeners and resolver unchanged; the daemon's effective msg-cache-size is the approved one; manager state `adopted_fragment`, managed false; the C7 lifecycle view unavailable and every update, uninstall, release, remove-config, apply, check-updates and withdraw request refused (409) with the host unchanged and the fragment still present; the C3 release with removal HTTP 200, fragment gone, host snapshot equal to before; the operator's Unbound still answering on 5335. The bounded release re-request added for the earlier 429 was not used. Harness: the 34 fixture checks include the qualified C3 IPv6 preparation applied inside the guest only, a blocking successful-reload prerequisite, and 24 timed DNSSEC probes (genuine validation and genuine SERVFAIL, TCP and UDP, both loopbacks, cold and warm; the slowest answer of those probes in the preceding run `50698107281` was 367 ms, the latencies of run `50781053854` were not separately tabulated here).

**GAP-1 and GAP-3, run `50682861431` (earlier image, 2026-12-20):** the eleven phases belonging to GAP-1 and GAP-3 passed: verify-images 4, gap3-seed 1, wait-provisioned 9, gap3-backup 3, gap3-verify 6, gap3-live 19, chain-install 16, chain-config-and-stability 7, mark-reboot 2, chain-after-reboot 10, chain-uninstall 24 (sum 101, my sum). The run's twelfth passing phase, gap2-fixture 4/4, and its gap2 phase (17 PASS, 5 FAIL) belong to the GAP-2 attempt that is superseded by run `50781053854` and are kept as history, not counted.

**Normal CI of the final candidate:** run `50694365977`, head `8bec38d4129bf58f48e6e0bad66e7c446093ae30`, first and only attempt, success on all eight jobs; accepted by the operator, who independently verified the regression total of **2,933 events** = 1,609 backend + 1,042 Go + 105 frontend unit + 146 browser E2E + 31 acceptance self-tests, with all 1,035 previous Go PASS labels preserved (earlier baselines: 2,909 at C7, 2,914 at C8-R1). Candidate identity built by that run: agent `0.6.0-rc1-dev.ef5c1b606bfb`, image digest as above. No later commit changed `agent/`, `backend/`, `frontend/` or `release/` files; all later commits are documentation and harness files under `docs/`, marked `[skip ci]`, and the live-once heads of every run had their incidental CI and image runs cancelled. The C8 harness self-test suites under `docs/design/live-test/c8-image/` (106 tests when last run, all passing, run again in each workflow's preflight) are reported separately; I did not verify whether any of them are inside the 31 acceptance self-tests of the inventory.

### 8.2 Every attempt, retained (nothing relabelled)
| Run / change | Result | What it established |
|---|---|---|
| first to fifth combined runs `50650340014`, `50658196995`, `50678077750`, `50679131054` (12 of 13 phases), `50681473622` (9 of 13 phases before a harness race) | not accepted | results, causes and the harness corrections made after each are recorded in `ACCEPTANCE-PLAN.md` sections 0c to 0h; run `50682861431` is the sixth |
| `50682861431` | 12 of 13 phases passed; gap2 17 PASS/5 FAIL | GAP-1 and GAP-3 evidence; adoption apply returned 409 after about 10 minutes (cause then unestablished) |
| `50685620173`, `50686381643`, `50687235486` | failed | self-test environment isolation (`C8_MODE`); missing preview diagnostics; the preview refused because the agent state directory did not exist (product defect C8-R1, fixed in `de67365`) |
| CI `50688031742` (C8-R1 head `08f90ba`) | browser E2E failed twice (attempt 1 `provisioning advances by itself`, attempt 2 `dialogs, unsaved edits and scroll position survive refreshes`; the latter identical to C7 run `50640931497`) | retained as outstanding, unclassified browser findings; the CI run is **not** qualified; no further browser retries |
| `50691442463` | adoption apply ended with an ambiguous outcome (409) | root cause investigated: the manager's 300 s read timeout cancelled the agent's request context, the healthy adoption was judged failed, the rollback could not reload, and the manager discarded `rolled_back`/`drifted` outcomes (C8-R2, `FINDINGS.md`); fixed in `4ddd299` |
| `50695859508` | adoption failed verification: all four `dnssec-failed.org` probes timed out, before and after rollback | the harness had omitted the qualified C3 `hermetic_v6()` IPv6 preparation; the omission is consistent with the timeouts but causation was not proven |
| `50698107281` | fixture preflight failed one check | my IPv6 judge required the words "Network is unreachable"; the kernel answers `No route to host` for an `unreachable` route (judge corrected); all 24 DNSSEC probes passed |
| `50778976630` | 22 of 23 gap2 checks; the release was refused by the agent with HTTP 429 | the agent's Unbound lock was held by something unobserved; a 429 on release provably means it never started (code review); the manager classifies it as a refusal; harness gained one bounded re-request, unused in the passing run |
| `50781053854` | **success, 72 of 72** | GAP-2 |
The same disposable-guest runs also disclose: the rollback-reporting finding of run `50695859508` (the agent says "ROLLBACK FAILED, remove the fragment by hand" when post-rollback probes time out even though the file removal and reload apparently succeeded; the running configuration was not read back), and that each failed run's guest was destroyed.

### 8.3 Disclosed exceptions carried forward (unchanged from section 1.1, plus C8)
C7 stale `dns-root-data` assertion (29 PASS/1 FAIL, `50644486169`); C6 two failed harness assertions and modified tests; CI retries with unknown cause (not called flaky); operator-supplied (not independently captured) C1, C2, C3 and KMS evidence. New in C8: the historical test assertion `adoption apply body key set` was modified to include `attempt_id`; two browser E2E failures in run `50688031742` remain unclassified; the harness-only changes after each failed run (IPv6 preparation, DNSSEC preflight, reload prerequisite, IPv6 judge, bounded release re-request) are disclosed in `ACCEPTANCE-PLAN.md` sections 0j to 0ae and no assertion of the original criteria was weakened.

### 8.4 New limitations recorded by C8 (none production-qualified)
1. **`attempt_id` compatibility.** The manager sends an `attempt_id` with every adoption apply and accepts a recovered outcome only if the agent's record carries it. An older agent does NOT ignore the field: its apply endpoint decodes the body with `DisallowUnknownFields`, so it answers HTTP 400 `bad request: ...` before `Apply` runs and nothing on the host changes. The manager treats a 400 as a refusal (history entry "refused", the operator sees "The agent refused: ..."). The capability gate does not prevent this, because the older agent lists the same `resolver.unbound.adopt.v1` capability. A mixed pair therefore cannot adopt at all (the safe direction: refused, not mutated); it does not fall back to the pre-C8-R2 behaviour. Manager and agent must be upgraded together. (Corrected 2026-12-21: the first version of this item said the older agent ignores the field.)
2. **Release/rollback failure reporting.** The existing limitation of the release path (a failed put-back reload is reported without the full cause) is unchanged and unreviewed; the apply path can say "ROLLBACK FAILED" when only the post-rollback verification probes timed out.
3. **Bare refusal under a background hold.** An explicit operator release can be refused by the agent with 429 while a short background hold of the Unbound lock is active (role convergence every 30 s, discovery, configuration or lifecycle actions). The manager reports it as a refusal ("The agent refused: another Unbound action is already running"), nothing is changed and the operator can ask again; the cause of the one observed occurrence in two releases is not established.
4. **Two images.** See 8.1: the GAP-1/GAP-3 evidence is for the earlier image.
5. **Test-guest network.** The IPv6 preparation belongs to the disposable test guests; it is not evidence about hosts with working IPv6, and the omitted-preparation explanation of the DNSSEC timeouts is a consistent comparison between two guests, not a proven cause.
6. All limitations of section 1.2 remain open (ten production blockers, 49 TEST-only acceptances, the 2027-01-15 expiries, the unreviewed SQLite CVEs, the certificate activation restrictions, OR-1, the C7 `retained_packages` limitation, the rollback and archive caveats). Ubuntu 24.04 stays the only live-evidenced platform for C5 to C8.

### 8.5 Branches and hygiene
Branches `testing/c6-live-once`, `testing/c7-live-once`, `testing/c8-live-once` and `testing/c8-gap2-live-once` still exist on `aa` (the sandbox is refused branch deletion); the operator deletes them with `git push aa --delete <branch>`. `fork` was not touched and `origin` was not pushed.
