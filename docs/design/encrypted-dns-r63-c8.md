# R6.3 C8: qualification consolidation of the managed Unbound role (documentation checkpoint)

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
| F9 | Plain-DNS chain F1-F5 and F8 from the **deployed manager image** with its background reconcile loop and one reboot (DoT F7 and upstream F6 excluded, C5/C6 evidence retained) | prepared: `c8-image/ACCEPTANCE-PLAN.md` | **GAP-1** (not yet run) |
| F10 | Negative cases: existing Unbound, load balancer, old agent, viewer role | C2 runbook step 8; unit/e2e | covered |

### 3.2 Existing install (TEST-DNS class host with an operator-owned Unbound)
| # | Requirement | Evidence | Status |
|---|---|---|---|
| E1 | Discovery changes nothing (hashes, `MainPID`, `ActiveEnterTimestamp`) | C1 live TEST-DNS (operator-supplied) | covered |
| E2 | Preview, hash-bound approval, stale refusal, backup, observe | C3 live TEST-DNS (operator-supplied) | covered |
| E3 | Fragment adoption leaves operator files byte-identical; release; rollback record | C3 live + disposable; record accepted | covered |
| E4 | Managed configuration of the adopted fragment | C4 `cfg-adopted` phases | covered (disposable) |
| E5 | Upstream integration refused on a non-managed Unbound; refused with remote control enabled | C5 design and run 1 finding; unit tests | covered by tests; OR-1 open |
| E6 | Lifecycle actions (update/uninstall/release) refused on an adopted, non-managed Unbound, with the C3 adoption/release workflow intact | unit and e2e tests only (`...-c7.md` sec 2 rule 7); live procedure prepared | **GAP-2** (not yet run) |
| E7 | Final candidate over data and agent of an earlier release | additive-migration unit tests; local run of two real backend versions on one database (procedure validation, not acceptance); live procedure prepared | **GAP-3** (not yet run) |

## 4. Upgrade and rollback procedures (consolidated from the checkpoint records)
**Upgrade (nothing is automatic):** pull the manager image by digest; start it (all new columns are nullable and added additively, no data rewritten); update agents through the existing agent update path; every Unbound feature stays off per host until an administrator enables it; older agents keep working and show *agent lacks capability*. Agent identity: the stamped `release/AGENT_COMMIT` must equal the `agent/` tree built.
**Software rollback:** redeploy the previous manager image digest and previous agent version; added columns are ignored by older code; rolling the agent back removes the capability and the manager reports *agent lacks capability* without error.
**Host-level rollback, by feature:** configuration (C4): restore the previous revision from the Management tab (preview, approve); on drift the agent refuses all writes and the operator restores the verified file by hand (`...-c4.md` sec 11). Adoption (C3): release restores via the hash-only rollback record. Upstream (C5): withdraw/restore reads back and keeps later operator edits. DoT (C6): coordinated withdrawal (restore previewed first, then DoT off). Updates (C7): the preview states whether the previous version can be installed again (a simulation, not a guarantee); a failed update ends `config_restored_package_kept` when the old package is not available; backups of text configuration sit in `/var/lib/adguard-admin-agent/unbound/backups/<operation>/`. Uninstall removes only recorded Unbound-family packages (`remove`, never purge or autoremove) and keeps dependencies and configuration (`rc`).

## 5. Final release-readiness checklist (everything below is OPEN unless marked)
- [ ] The ten production blockers (section 1.2) closed one by one with their own live evidence.
- [ ] CVE-2026-154739 and CVE-2026-154740 reviewed by the operator (accept or fix); CVE-2026-91094 and CVE-2026-119586 resolved before 2027-01-15; release-security gate passes.
- [ ] OR-1 designed, tested and live-verified.
- [ ] Certificate activation decision (role lock, key exposure to the `unbound` group, production wildcard handling) taken by the operator; R-CERT checkpoint if wanted.
- [ ] GAP-1 to GAP-3 (section 6) closed by the combined run, or explicitly accepted.
- [x] Platform claims limited to Ubuntu 24.04 for C5-C7 (operator decision 2026-12-20).
- [x] Development qualification C0-C7 with disclosed exceptions (this document).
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
