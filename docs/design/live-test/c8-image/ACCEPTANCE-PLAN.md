# C8 combined acceptance procedure (GAP-1, GAP-2, GAP-3): PREPARED, NOT RUN

Approved scope (operator, 2026-12-20 16:49): one disposable Ubuntu 24.04 VM; pinned manager images; plain DNS lifecycle; no DoT or AdGuard upstream chain through the image; no distribution matrix runs; no grants, certificates, firewall changes, TEST/production hosts, waivers or protected-branch changes. **No live execution until you approve.** No automatic retry: a failed phase is recorded, dependent phases are skipped loudly (counted as a failure), the run still prints a `RESULT:` line.

## 1. What is pinned
| Item | Value |
|---|---|
| Earlier manager image (GAP-3 start) | `ghcr.io/westridaz/aa@sha256:beee9a1bce9eca56765fb4523c9f9a6fb61fee0894cf5c844ac4a6a2682eb24f` = the C4-R1-S1 candidate `9d7be7e8f612a51c57684079abf8b3c4f95f7a2c` (digest from `encrypted-dns-r63-c5.md` sec 11) |
| Candidate manager image | `ghcr.io/westridaz/aa@sha256:02bcc4f5e57ac620e466c2d2c087d8dcc2cb9aef9c92d27e30b2a18595788457` = tag `sha-029a413`, built from `029a413d89d4c6ce08e8422f8514afe1ff994a31` by image run `50638960984` (CI `50638960948` 8/8; digest read from that run's log; its agent stamp is the CI-qualified `41ca794`/`ed26095`) |
| Source commit run by the workflow | the head of `testing/c8` after this checkpoint (the SHA is stated in the review message and written into the one-time workflow); its `agent/`, `release/`, `backend/`, `frontend/` and `Dockerfile` are byte-identical to `029a413` (`git diff 029a413 HEAD` over them is empty); only documents and `docs/design/live-test/` differ |
| Guest | Ubuntu 24.04 (noble) amd64 cloud image booted by QEMU/KVM on a GitHub-hosted `ubuntu-24.04` runner: own kernel, own systemd, a real `systemctl reboot` |
| Workflow | `c8-image-live-once.workflow.yml.txt` (push-triggered one-time guard as in C7: approval sentence `I approve one C8 combined acceptance run on a disposable runner VM.`, one `C8-LIVE-ONCE-MARKER: <32 hex>`, parent = the source commit, only the workflow file changed, attempt 1, no earlier use of the marker). The two images are verified to be pulled by digest (the script refuses a tag) and need `packages: read` |
| Evidence | every value is printed in the job log; images' ids and agent manifests are printed first |

## 2. Order and why
One guest, linear: **GAP-3 part 1** (earlier manager + real provisioning of the guest + synthetic data) → backup → **GAP-3 part 2** (candidate on the same data) → **GAP-1** (plain DNS chain, reboot, uninstall) → **GAP-2** (operator fixture on the same guest, after the managed Unbound is gone). The earlier manager enrols the guest through its own one-line install command, so the guest runs the **earlier agent**; the candidate then proves compatibility with it and updates it through the normal agent update path.

## 3. Acceptance criteria and expected results (all must pass)
**GAP-3: upgrade over earlier data (phases `gap3-seed`, `wait-provisioned`, `gap3-backup`, `gap3-verify`, `gap3-live`)**
| # | Criterion | Expected |
|---|---|---|
| 3.1 | Earlier image starts; synthetic data created through its API: 2 zones, 3 DNS records (+1 that reconciles into the real AdGuard Home), 2 users, 1 upstream, 1 forward zone, 2 local list entries, 1 disabled server; the guest enrols and AdGuard Home is installed by the earlier agent | seed minimum met (row counts judged), agent row present, server online, real DNS answers |
| 3.2 | Database backup preserved | made with SQLite's backup API after the earlier container stops (**a plain file copy is wrong: the manager runs in WAL mode**, found in local validation); SHA-256 and schema/row fingerprints recorded |
| 3.3 | Backup untouched by the upgrade | SHA-256 identical after the candidate ran |
| 3.4 | Integrity | `integrity_check = ok`, no foreign-key violations after migration |
| 3.5 | Additive migration | no table or column removed or retyped; every new column nullable or defaulted; new `unboundconfig` columns include `upstream`, `dot`, `life` (local run: also `upstream_rev`, `life_rev`) |
| 3.6 | Preserved records | every earlier table's rows identical over stable columns (volatile columns such as status/last-seen/timestamps excluded; journals and samples excluded) |
| 3.7 | Data usable | zones, records, users served; the earlier synthetic user signs in with the earlier password |
| 3.8 | Agent compatibility | candidate reaches the **earlier agent** over the existing enrolment (no re-enrolment); the Unbound view answers; lifecycle reports unavailable; nothing Unbound-related reaches the guest (no package, no apt transaction); the normal agent update succeeds and the agent version changes |
| 3.9 | Unchanged existing configuration | AdGuard Home upstreams, rewrites and `resolv.conf` identical before the upgrade, after the manager upgrade and after the agent update; DNS still answers |

**GAP-1: plain DNS lifecycle from the pinned candidate image (phases `chain-install`, `chain-config-and-stability`, reboot, `chain-after-reboot`, `chain-uninstall`)**: manager `SYNC_INTERVAL_SECONDS=30`, background reconciliation only (no manual drive).
| # | Criterion | Expected |
|---|---|---|
| 1.1 | Intent, plan, approval | `awaiting_approval` with a plan hash, nothing installed; approval bound to the hash |
| 1.2 | Install by background reconciliation | phases reach `ready` by themselves; Active operations show then clear; ownership from verified evidence |
| 1.3 | Host facts | Unbound active and enabled; 5335 only on 127.0.0.1 and ::1; no Unbound on 53; a real answer; DNSSEC `ad` for cloudflare.com and SERVFAIL for dnssec-failed.org; AdGuard Home still answers |
| 1.4 | Configuration lifecycle | `msg-cache-size` 48m: preview with no refusals, 202 start, `committed`/`passed`, effective value changed, **same Unbound MainPID** (reload only) |
| 1.5 | Read-only check for updates | HTTP 200, apt history checksum unchanged |
| 1.6 | Stability | 100 s (about three loops) later: same MainPID, same packages, no apt transaction |
| 1.7 | Reboot persistence | new boot id; Unbound active again by itself as a **new** process; 5335 loopback; Unbound and AdGuard Home answer; the manager shows Ready and managed; packages and apt history unchanged; no new install operation |
| 1.8 | Uninstall (C7) | withdraw confirmed; **plan gate**: removal list exactly the recorded, installed Unbound-family packages that were not pre-existing (expected `dns-root-data`, `libunbound8`, `unbound`, `unbound-anchor`), every recorded non-family dependency listed as retained and installed now (expected `libevent-2.1-7t64`, `libhiredis1.1.0`), no overlap; nothing is applied otherwise |
| 1.9 | Uninstall result | outcome `done`; removed packages `rc` (not purged); dependencies still installed at the same versions; configuration files unchanged; **this operation's** backup directory holds the original configuration checksums; one apt `remove`, no purge/autoremove since the start; service inactive; nothing on 5335; ownership ended; AdGuard Home answers and its upstream list is the original. The corrected `dns-root-data` ownership assertion is not part of this run (it belongs to the C7 harness) but the same record fact is checked here as the plan gate |

**GAP-2: operator-owned Unbound (phases `gap2-fixture`, `gap2`)**
| # | Criterion | Expected |
|---|---|---|
| 2.1 | Separately prepared fixture | installed with apt and configured by hand (`10-operator.conf`, port 5335) by the script, never by the product; running and answering; tree checksum, MainPID/ActiveEnterTimestamp, listeners, packages, apt history and `resolv.conf` recorded |
| 2.2 | Discovery | *Discovered, unmanaged*; host unchanged |
| 2.3 | Legitimate C3 workflow | fragment preview accepted, adoption applied (`adopted_fragment`), operator files byte-identical |
| 2.4 | C7 refusals | lifecycle view `available:false`, refusal `not_managed`; preview of `update`, `uninstall`, `release`, `remove_config`, an apply with a made-up hash and the typed phrase, a check-for-updates and a withdraw are **each HTTP 409 with the manager's refusal text, and the host snapshot is identical before and after each request** |
| 2.5 | C3 release still works | `adopt/release` with fragment removal returns `discovered_unmanaged`; the managed fragment is gone; operator files byte-identical to 2.1; no package, apt or `resolv.conf` change; Unbound still running and answering on 5335 |

Overall: every check passes, at least the minimum number of checks ran per phase, and `RESULT: ALL MANDATORY PHASES PASSED` is printed by the final `finalize` step, which passes only when all thirteen mandatory phases (`verify-images`, `gap3-seed`, `wait-provisioned`, `gap3-backup`, `gap3-verify`, `gap3-live`, `chain-install`, `chain-config-and-stability`, `mark-reboot`, `chain-after-reboot`, `chain-uninstall`, `gap2-fixture`, `gap2`) have recorded a pass; a phase that did not run is missing, and missing is a failure. Anything else is a recorded failure of that acceptance, to be reported as it is (no relabelling, no retry).

## 4. What is explicitly not exercised
The DoT-enabled chain and AdGuard Home upstream integration through the image (C5 run `50529333699` and C6 run `50555111744` stay the evidence; no grant, no certificate, no remote-control change is made); update/rollback of packages (C7 evidence); other distributions; arm; reconcile of real TEST hosts. The earlier agent comes from the earlier image, so the guest's pre-upgrade agent is a real earlier build, not a stub.

## 5. Stand-ins and risks (disclosed in advance)
GitHub runner VM with a nested QEMU guest (the C2 recipe); guest reaches the manager at `10.0.2.2:8000`, the manager (host network) reaches the agent through the forward `127.0.0.1:18443`; the manager's `PUBLIC_BASE_URL` is plain HTTP on the runner's private network (enrolment over HTTP, as the agent warns; throwaway token); AdGuard Home is installed by the agent from the internet; images are private, so the pull depends on `packages: read`; the cloud image is `current`, not a pinned digest (its version is printed, and the run is judged on behaviour, not on a guest checksum); a **first execution of the container orchestration (`c8-image.sh`) has never been run**, so a script defect there is possible and will be reported as such, not as a product failure.

## 6. Cleanup and records
The guest and the throwaway databases disappear with the runner. After the run: the one-time branch `testing/c8-live-once` needs deleting by you (the proxy refuses ref deletion); the results go into `encrypted-dns-r63-c8.md` as a new section with the verbatim PASS/FAIL list; nothing else changes.

## 0. Harness-only correction from `0edf925` (operator review, 2026-12-20 17:14)
1. **One agent port.** `AGENT_PORT = 18443` is the token's `agent_port`, therefore the port the generated install script makes the agent listen on, and the guest side of the QEMU forward (`hostfwd=tcp::18443-:18443`; it was `-:8443`). The enrolled agent's port and its real listener are checked (`wait-provisioned`).
2. **Fail closed.** A phase passes only with no failed check and at least its mandatory number of checks (`MIN_CHECKS`; zero checks fail); each phase refuses to run, and changes nothing, unless its predecessor passed (state in `state.json`); the shell gates every container, guest-enrolment and reboot step the same way and no longer chains phases with `&&`; `finalize` passes only when every mandatory phase passed (a missing phase fails). A failed `gap3-verify` therefore blocks `gap3-live`, the chain and GAP-2.
3. **C7 evidence reused.** The uninstall uses `c7_helpers` (inventory with dpkg state abbreviations, `judge_update`, installation-record parser, `judge_backup`, apt history parser): removed states `rc`/`un`/absent are accepted, pre-existing packages and recorded dependencies must be unchanged, and the removal list and the retained list (names and versions) are hard-gated before `apply`. The apt history must hold exactly one `remove` naming exactly the recorded Unbound packages, no `autoremove`/`purge`.
4. **No `remote-control.conf` change.** The `sed` on `control-enable` is gone. OR-1 stays outstanding.
5. **Reboot.** A `mark-reboot` phase records boot ID and the unit's systemd invocation ID; after the reboot the boot ID differs, the unit was activated in this boot (monotonic activation stamp within the uptime), the invocation ID is new, and the agent's `last_seen` and the install `verification.checked_at` are newer than the guest boot instant. No numeric PID comparison. The cache size is `unbound-checkconf -o msg-cache-size` equal to exactly `50331648` (48m).
6. **C3 fixture and payloads.** GAP-2 reads `OPCONF` and `FRAG` from `reconcile/recon_live.py` (by AST), repeats its fixture commands and `asnap()`, and uses its payloads and responses: fragment preview with `msg-cache-size 64m / hide-version / prefetch`, the prefetch conflict refused until `{"prefetch": true}`, apply gives `adopted_fragment` with an effective `67108864`, database state `("adopted_fragment", 0)`, then the C7 refusals with an identical host, then `release {"remove_fragment": true}` back to the starting snapshot.
7. **Images and identity.** `verify-images` judges, for both images, that the pinned digest is among the pulled image's RepoDigests and that the agent manifest read from the image carries exactly the expected stamped commit and version (earlier `063a294b…`/`0.6.0-rc1-dev.cbd53f1c3fc1`; candidate `41ca794f…`/`0.6.0-rc1-dev.b3858d757802`); the agent versions the manager reports are compared with the same values before and after the normal update. The enrolment token and the install command are never printed (workflow mask, redaction of every printed line and of `docker logs`; the token lives only in the mode-0600 `state.json`).
8. **Tests** for each of these, including failed prerequisites and missing phases: `test_c8_correction.py` and `test_c8_flows.py`.

## 7. Local validation done (sandbox: no Docker, no QEMU, no systemd)
- `test_c8_lib.py` (schema/rows/WAL/refusal/loopback judges), `test_c8_correction.py` (port, fail-closed phases and finalize, C7 package judges, no remote-control change, reboot and cache judges, C3 fixture identity, image identity, token hygiene) and `test_c8_flows.py` (GAP-2 and the uninstall against a fake manager and guest: correct behaviour passes; an accepted lifecycle request, a broken C3 release, a host change, an unexpected removal list, a missing or wrongly versioned retained dependency, an extra or lost package, an autoremove and a missing outcome each fail, and the gated ones stop **before** any apply). All run in `c8-image.sh` before anything else.
- `test_c8_gap3_real.py` (7 tests): the real earlier-release backend (`9d7be7e`) seeds synthetic data over HTTP, the real candidate backend upgrades a copy; backup untouched, integrity, additive migration (including `upstream`, `dot`, `life`), preserved rows, served data, and the judges catch damage.
- `test_c8_phases_real.py` (2 tests): the actual `gap3-seed`, `gap3-backup` and `gap3-verify` phases through the command line against the same two real backends (a damaged upgrade is a recorded failure with exit 1).
- Findings of the local validation (fixed): the WAL-mode backup defect; JSON key sorting that changed the fingerprint column order; a wrong helper signature in the uninstall phase; a sleep-patched wait loop.
- `bash -n c8-image.sh`, `py_compile`, ruff `E4,E9,F` clean, the workflow template parses as YAML.
**Not validated locally and therefore first exercised live:** Docker pull/run of the images, the QEMU guest and its reboot, the real provisioning of AdGuard Home on the guest, and every guest-side command in `chain-*`, `gap3-live`, `gap2-*`.
