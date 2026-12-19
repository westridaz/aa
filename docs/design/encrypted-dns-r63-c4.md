# R6.3 C4: managed Unbound configuration lifecycle

Status: **IMPLEMENTED; disposable-host qualification in progress (operator authorization of 2026-12-17 16:29).** Only C4 is authorized. C5 to C8 and R-CERT are not started. No live host (TEST-DNS, TEST-UNBOUND, TEST-LB, CLEAN-DNS, CLEAN-LB, NPMplus) is touched by Claude; qualification runs on disposable runner VMs and QEMU guests only.

## 0. Closure of C3

The operator approved proceeding with C4. The corrective manager UI was deployed in DEV and reviewed on TEST-DNS. After a browser refresh the operator verified **visually**: the corrected release notification, the unmanaged state, the existing-installation guidance, the radio-button layout, the configuration-option layout and the known effective values; the reported effective values matched the actual TEST-DNS configuration. No further live check is claimed. The functional C3 acceptance stays bound to the candidate it was run on (image `7da1c7d9…`, agent `0.6.0-rc1-dev.a185588ef537`, head `a0404616`); the corrective UI evidence is bound to the corrective manager (head `c2ca0e4b`, image `31d9c5e5…`). The five evidence limitations of C3 section 9 stand unchanged. The C3 functional lifecycle is not repeated. Verified regression baseline entering C4: **2,398 events** (backend 1,352, Go 840, frontend unit 80, browser e2e 95, acceptance self-tests 31).

## 1. Two ownership boundaries, never merged

| | C2 managed installation | C3 adopted installation |
|---|---|---|
| Who installed Unbound | AdGuard Admin | the operator |
| Agent-owned file | `/etc/unbound/unbound.conf.d/90-adguard-admin.conf` (the whole file) | `/etc/unbound/unbound.conf.d/zz-adguard-admin-adopted.conf` (only the options the operator authorized) |
| What C4 may edit | the values of catalog options in that file | the values of options already in the fragment; **adding an option is an ownership expansion that needs its own explicit approval**; removing one hands it back to the operator's value |
| Operator files | none expected; any found are untouched | never touched, byte-identical |
| Observe-only, discovered unmanaged, released, rolled back | **never writable**: C4 refuses | same |

The target is decided by the agent from its own records (install record with phase ready and the file's marker; adoption record at the fragment level in state `adopted_fragment`), never by the manager and never from the request. A request names options and values only: no path, no command, no raw text.

## 2. Option catalog (the only editable options)

Every option is single-valued, typed and bounded, and every one is **reload-class**. The classification is not assumed from `unbound-checkconf`: the live test (section 7) changes each option on a real Unbound under real systemd and asserts that the main PID and the unit's start timestamp are unchanged and that `unbound-control get_option` reports the new value. An option that fails that test is moved to read-only before release.

Groups: Performance and cache (msg-cache-size, rrset-cache-size, prefetch, prefetch-key, cache-min-ttl, cache-max-ttl, serve-expired); Resolver behaviour (qname-minimisation, harden-below-nxdomain); DNS security and privacy (harden-glue, harden-dnssec-stripped, hide-identity, hide-version); Logging (verbosity, log-queries, log-replies, log-servfail). Read-only, shown with the reason: port, interface, tls-port, TLS certificate and key paths, access-control, num-threads, so-reuseport, do-ip4/do-ip6, trust anchors, root hints, module-config, forward and stub zones, chroot, username. Anything else the host sets is listed as "not managed here".

Safety rules enforced by the agent, not by the page: `harden-dnssec-stripped: no` is refused (it weakens DNSSEC validation; nothing in C4 weakens validation, implicitly or explicitly); `log-queries: yes` and `log-replies: yes` are allowed but flagged as a privacy change in the preview; no value may contain a newline, quote or comment character; loopback-only constraints are re-checked after every change (the effective interfaces and ports must equal the ones observed before).

## 3. What the page can show per option (agent `config` document)

For each catalog option: human name and Unbound option; **effective on-disk value** (`unbound-checkconf -o`); **runtime value** (`unbound-control get_option`, only when the control channel answers; otherwise "not available", never guessed); **desired managed value** (from the agent's applied revision); **source**; whether editing is allowed and why not; validation constraints; reload class.

Source is established, never inferred: `agent-managed` when the winning setting is in the agent-owned file; `operator-defined` when it is in a file the agent did not write and that is not a package file; `distribution` when it is in a file owned by a package and unmodified (`dpkg-query` conffile MD5); `default` only when the whole include tree was read completely and the option appears nowhere; `unknown` when the tree could not be read completely (an include issue, a truncated scan) or the package database could not be asked. A discovery for the five options C3 could not report (harden-glue, harden-dnssec-stripped, hide-identity, hide-version, verbosity) is added to the bounded discovery option list.

## 4. Transaction (the twelve steps, as implemented)

1. **Fresh discovery** at the start of every preview and again inside apply.
2. **Draft**: the manager stores the operator's draft (`set` and `unset` of catalog options) as a revision candidate. Nothing reaches the host.
3. **Strict typed validation** in the manager (for early feedback) and again in the agent (authoritative).
4. **Exact before/after preview**: target file before and after, per-option action, effective values before and after as `unbound-checkconf -o` prints them from a staged copy of the whole tree.
5. **Ownership and conflict analysis**: operator-defined setting that would win over the file (conflict, needs per-option override approval, operator file untouched), ownership expansion (adopted target, needs `expand` acknowledgement naming the options), operator files changed since the adoption (needs `ack_operator_change`).
6. **Approval** bound to: base revision, discovery hash, operator-file hash, preview hash, target. Any difference at apply time returns 409 (stale) and nothing changes. A change whose every option already has the requested value is refused (no-op), never "applied".
7. **Rollback record**: the C3 hash-only record (operator file hashes, never contents or keys) plus the agent-owned file's previous bytes. Verified by reading it back before anything is written.
8. **Staged candidate validation**: `unbound-checkconf` on a staged copy of the tree.
9. **Atomic write** of the one agent-owned file (temp file, fsync, rename), mode 0644 root:root.
10. **Reload** (`systemctl reload unbound`) only. A catalog option never needs a restart; there is no restart path in C4.
11. **Runtime verification**: service active with the **same main PID and start timestamp**, the validated configuration, listeners and certificates unchanged, effective values equal to the approved ones, runtime values equal where the control channel answers, loopback-only unchanged, DNS and DNSSEC probes (valid answer with AD, SERVFAIL for the known-bad name) no worse than before.
12. **Commit** the new applied revision (agent record, then manager) only after step 11 passed; otherwise the file is restored from the rollback record, reloaded and re-verified, and the outcome is `rolled_back`.

Approval, application, verification and outcome are separate states in the operation record. An HTTP response that only acknowledges a request is never a result: the manager polls the operation with GET until it is terminal.

## 5. Operations are durable and reconciled by reading

The agent writes an operation record (`<state>/cfg-op-<id>.json`) before the first change and after every phase: `planned, approved, recorded, staged, written, reloaded, verified, committed` or the terminal `rolled_back, refused, failed`. The id is chosen by the manager, so a repeated request with the same id returns the existing record and **never re-runs** (idempotency). If the agent is interrupted, the next start (and every status call) finds a non-terminal record, compares the target file with the recorded before/after hashes and either completes the verification or restores the file from the rollback record; it never re-sends a mutation. If the manager restarts or a request times out, it does not replay: it reads `GET /v1/unbound/config/operations/<id>` until terminal, and records `unknown` only when the agent cannot be asked.

## 6. Recovery matrix (what the tests cover)

Last-known-good restore; candidate rejected by checkconf (nothing written); reload failure; runtime verification failure; target file changed or missing (status reports, never repairs; a change is refused until the operator resolves it or rolls back); operator drift (reported, restore only touches the agent's file); timeout and ambiguous completion; agent interruption between each pair of phases; manager restart; reboot persistence (the record and the file survive; first status after boot re-verifies); corrupt or missing rollback record (the operation is refused before any write; recovery uses the independent last-known-good copy and says so); explicit operator rollback to the previous revision. Recovery never writes an operator file. "In sync" is reported only when the file hash equals the applied revision **and** the runtime matches it.

What the rollback record can restore: the agent-owned file as it was. What it cannot: any operator file, a package, a certificate or a key (it holds none), the runtime state of a restart.

## 7. Qualification plan

Unit and contract tests (agent and backend) with scripted commands; real-binary reload classification, C2 and C3 targets, interruption and recovery on disposable hosts: Ubuntu 22.04 and 24.04 on runner VMs, Ubuntu 26.04 and Debian 12 and 13 in QEMU guests with a real reboot, driven by the real manager over mutual TLS to the real agent binary (the C3 harness extended, scenarios `cfg-managed` and `cfg-adopted`). Continuous DNS probing runs during the live operations and is reported as continuous evidence, separate from before/after checks.

## 8. Not in C4

Restart-requiring options (stay read-only); listeners, ports, TLS certificates, system resolver, AdGuard Home upstreams, package updates, service enable/disable; Statistics and Logs tabs (roadmap, no placeholders); C5 to C8 and R-CERT.

## 9. Implementation notes and disclosures

- The operation record layout is `<state>/cfgops/<id>.json` plus `<id>.before` (the agent-owned file's previous bytes); the revision record is `cfg.json` with the independent copy `cfg-lkg.conf`. Section 5 describes the phases; the names `approved, recorded, staged, written, reloaded, verified, done` are the ones in the code. After a commit the adoption or install record is updated so that the C2/C3 drift checks stay truthful.
- Apply is asynchronous: the agent answers 202 and the manager polls `GET`. The manager records its own operation row before sending and sends exactly once; after an ambiguous timeout it only reads.
- Bug found by the new tests (not by a live run): `sameValue("msg-cache-size","64m","67108864")` was false, which would have broken no-op protection and the in-sync comparison. Fixed by a loose canonical form for size values.
- Historical assertions modified (disclosed, each a consequence of the new capability or tab layout, none weakened): `agent/internal/server/server_test.go` (capability list 7 to 8), `backend/tests/test_c1_unbound.py` (route allow-list), `frontend/e2e/unbound-adopt.e2e.mjs` and `unbound-install.e2e.mjs` (the install and adoption panels now live in the Management tab, so the URL opens that section).
- Statistics and Logs remain roadmap; the page has no placeholder for either.
- Limitations: the live phases `cfg-adopted` and `cfg-managed` (and the Go test `TestLiveConfigEveryCatalogOptionIsReloadClassOnARealUnbound`) cannot run in the authoring sandbox (no Unbound, no root); they are run only by the CI live workflows. DNS timeouts during operations are measured and reported, not asserted to be zero. Screenshots are synthetic (seeded database, closed-port agent) and labelled as such.

## 10. Operator runbooks (operator-run; Claude does not run these)

Record every "before" value first (PID and ActiveEnterTimestamp of unbound, `ss -lntup`, sha256 of every file under /etc/unbound, DNS and DNSSEC probes over IPv4 and IPv6, AdGuard Home upstreams) and compare after each step. No step requests a restart.

**TEST-UNBOUND (10.0.1.200): fresh managed install first.** Test host only.
1. Install Unbound through the C2 flow (if not already Ready). Expect the header: Managed, In sync.
2. Configuration tab: change `msg-cache-size` to 64m. Read the preview (before/after file, effective values, "reload"). Approve. Expect Approval, Application, Verification and Outcome shown separately, outcome Committed, same PID and start time, `unbound-control get_option msg-cache-size` = 64m.
3. Try `harden-dnssec-stripped: no`: expect refusal. Repeat step 2's value: expect no-op refusal.
4. Edit a file under /etc/unbound/unbound.conf.d by hand after previewing, then approve: expect 409 stale and no change.
5. Management tab: roll back to the previous revision (a new revision); values return.
6. Reboot (separate approval): status as left, resolver healthy.

**TEST-DNS (10.0.1.175): existing FourNine installation.** Ports 5335 (DNS) and 8535 (DoT). Read-only and observe-only work as in the C3 runbook. Any ownership change (a C3 fragment, then expanding it with a new option) needs a **separate operator approval** before it is run; do not run Configuration changes on TEST-DNS until then. If approved: preview a fragment with one option the operator files do not set, confirm operator hashes unchanged after apply and after rollback.

## 11. Rollback instructions

- Normal: Management tab, restore the previous revision (preview, approve). The agent-owned file is restored from the rollback record and verified. Cancelling the preview invalidates its exact hash on the manager and never contacts the agent.
- Drift or missing ownership proof: the agent refuses every revision write, including rollback. Preserve the current file first; identify the exact last verified managed-file bytes and expected checksum from the trusted record/backup. Restore only that verified file with its recorded ownership and permissions, run `unbound-checkconf`, then check again from Configuration or Management. Do not delete the file, overwrite operator files, release ownership or blindly reload merely to clear the warning. If the verified bytes cannot be established or runtime still diverges, stop and investigate before any approved change.
- Agent unavailable: recover connectivity and check again; do not assume the runtime or ownership state. No automatic repair is performed.

## 12. Test counts (reconciled against the C3 baseline of 2,398)

| Suite | C3 baseline | C4 | Added |
|---|---|---|---|
| Backend (pytest) | 1,352 | 1,386 | +34 |
| Go agent (`--- PASS` events, same method on both sides) | 840 | 877 | +37 (33 option-lifecycle tests, 1 contract-golden test, 3 server tests) |
| Frontend unit | 80 | 86 | +6 |
| Browser e2e (full run, fresh database) | 95 | 110 | +15 |
| Acceptance self-tests | 31 | 31 | 0 |
| **Total** (after the two live-run fixes of section 13: Go 879, total 2,492, +94) | **2,398** | **2,490** at first count | **+92** |

The Go live test `TestLiveConfigEveryCatalogOptionIsReloadClassOnARealUnbound` and the harness phases are not in these counts (they need a real Unbound and run only in the live workflows). Failures during development, disclosed: the first full browser run had 3 failing historical assertions (B, G of the adoption file and the unmanaged-host test); all three assert text or locations that moved with the new tab layout and were updated, not removed (the final run is 110 of 110, no retries). The Go count baseline was re-measured at the commit before C4 with the same script (704 on the non-dnsprobe packages, 741 now, +37).

## 13. Finding from the first live run (disclosed)

The first live run of the new C4 phases on the managed target (workflow run `50110540564`, runner VM) completed all twelve real configuration changes, an explicit rollback and 4,034 continuous DNS queries (0 wrong, 0 timeouts, 0 errors), then failed two end checks. Causes: (1) a harness bug: the stale-edit test left an empty operator file behind (fixed in the harness); (2) **a product bug in the agent**: the C2 background installation check does not take the agent's host lock, so it could run while a configuration change was in flight, report drift on a half-committed file, and save its older in-memory record over C4's update. Fix: that background pass now skips (no error, nothing read or saved) while the host lock is held (`Role.Guard`, `Server.TryHoldUnbound`, test `TestConvergeSkipsWhileTheHostIsHeld`). This changed `agent/`, so the agent identity moved again and the candidate pinned before this fix (`0.6.0-rc1-dev.23fa6d5d45ae`, image `8b3fbac3…`, head `715a1a38`) is **withdrawn**. An earlier attempt of the harness also failed at its first read (a fresh manager process has no stored document until a refresh); fixed in the harness. Go tests: +1.

Second live finding (same kind): after about fifteen configuration changes the adoption record's `history` list passed the 20 entries the manager accepts, so the next C3 release was rejected by the manager ("record, history", HTTP 409). Fix in the agent: the record keeps only the newest 20 entries (`TestHistoryIsBoundedToTheNewestEntries`). The agent identity moved a second time (the candidate `0.6.0-rc1-dev.ccac968562c3`, head `2fda97d7`/`e1b11060`, is withdrawn too). Go tests: +2 in total since the baseline of section 12 (879 events).

Live evidence on emulated guests: superseded by section 15 (the cause was measured and is not QEMU speed).

## 14. First candidate `627f3dd9` and live evidence (superseded by section 15; kept as the record of what was not accepted)

Candidate head `627f3dd925a9caab17a60b0e3370fe7d70942285` (stamp commit; agent implementation commit `71800c4ebbdecd4c5d84f2fe5ecac5b6a296dc7e` per `release/AGENT_COMMIT`), agent `0.6.0-rc1-dev.e870fd8c84ab`. CI `50149558017` 8/8; image `50149558148` success; release-security success (FIXABLE 0, UNREVIEWED 0, BLOCKERS 0, 49 TEST-only; earlier same-tree run reported the same). Image digest and per-arch agent checksums are in the image job logs of that run and in the agent manifest; they are not repeated here because they were not re-extracted after the last rebuild.

| Workflow run on that head | Result |
|---|---|
| C2 live (install scenario, includes `cfg-managed`): `50151127214` | **27 of 27 jobs green**, including the managed-target configuration lifecycle with a real reboot on Ubuntu 22.04/24.04/26.04 and Debian 12/13 guests |
| C3 live (adopt scenario, includes `cfg-adopted`): `50151121937` | 11 of 15 green at the time of writing; 3 QEMU reconcile jobs red |
| C3 reconcile re-run with diagnostics, run `50160890300` (harness-only commit `eb0b75ad`, same agent) | runner VMs Ubuntu 22.04 and 24.04 green; Ubuntu 26.04 QEMU green; Ubuntu 24.04, Debian 12, Debian 13 and Ubuntu 22.04 QEMU red |

Causes of the red jobs, with evidence: (a) Ubuntu 24.04, Debian 13 (and in other runs Debian 12/Ubuntu 22.04) QEMU: the final C3 "release with removal" after the real reboot was rolled back by its own verification with `dnssec-failed.org ... no answer after the change` (history tail printed by the harness); (b) Debian 12 once: the C3 fragment apply exceeded the manager's request wait on the emulated guest (`409 ... outcome could not be confirmed`), so the C4 phase that follows started on an unadopted host. Both are the "known-bad DNSSEC name" probe or the apply taking too long on emulated guests; the engine behaved safely (file restored, state reported, nothing claimed). It is NOT proven that this is only guest slowness, and these runs are not green. Earlier, the original C3 qualification (run `50056638505`, before C4) passed all five QEMU guests, so C4's longer discovery list may add time; this is an open question for the operator review, not a concluded fact.

What is established by green jobs: real manager, real agent over mTLS and real Unbound passed the managed lifecycle (12 changes, no-op and refusals, stale rejection, explicit rollback, reload without restart, continuous DNS probing with zero wrong answers, reboot persistence) on all guests of the C2 workflow; the adopted lifecycle on both runner VMs and on Ubuntu 26.04 (QEMU) in this last run, and on Ubuntu 24.04/Debian 12 earlier. Not established: green on all five QEMU guests in the adopt scenario in a single run.

Disclosed findings fixed during live runs: harness refresh before first read; harness operator-file leftover; harness missing apt history on Debian; harness waits; agent: background installation check yielding to a configuration change; agent: adoption record history cap. Retries: the C3 and C2 workflows were each dispatched five and four times on successive heads; earlier heads are withdrawn.

## 15. Corrective qualification checkpoint (supersedes the status claims of section 14)

The operator accepted the successful managed lifecycle results as evidence and did not accept C4 as qualified. This section records what was measured, what changed and what is still limited.

**Root causes (measured, not assumed).** The failed jobs of workflow `50151121937` all trace to one fact: after a reload the invalid-DNSSEC probe name (`dnssec-failed.org`) got no answer inside the verification window while valid names answered. Measurement runs (`dnssec-diag`, `dnssec-trace`, `dnssec-variants` phases of the harness; runs `50240071801`, `50242315642`, `50243656147`, `50245020463`, `50252190615`) showed:

1. It is **not QEMU speed**. The same hang occurred on plain runner VMs; guests run with KVM; the public upstreams answered the same name in 10 to 280 ms; valid names answered in under 1 s.
2. It is **not the validator**. A query for the name with checking disabled (CD bit) hung identically; DNSKEY and DS answered at once.
3. The disposable hosts have IPv6 addresses and a router advertisement but **no IPv6 route to the internet**. The zone has five IPv6 and five IPv4 authoritative addresses. Per-target counts from Unbound's own log: every IPv6 target had 0 replies after 150 to 300 sends each; every IPv4 target answered. With `do-ip6: yes` (the operator fixture, and the default on a real host) the resolver spent its time on the dead IPv6 targets. After the harness made the missing IPv6 egress explicit (immediate unreachable instead of a silent black hole) the same query answered in 0.6 to 1.1 s on Ubuntu 24.04/26.04 and Debian 12/13 guests and the Ubuntu 24.04 runner VM (before: 150 s timeouts).
4. **Unbound 1.13.1 (Ubuntu 22.04)** additionally never finished the cold lookup (runner VM and guest) even with immediate IPv6 failures; any of `qname-minimisation: no`, `prefer-ip4: yes` or `do-ip6: no` made it answer in 0.4 to 1.4 s (variant run `50252190615`; the first two attempts of that experiment had script bugs and were discarded: a syntax error and a malformed query packet). The root cause inside 1.13.1 is not analysed further; it is recorded as an Unbound-version limitation.
5. Cascades: on Ubuntu 26.04 the explicit rollback was the primary failure (same probe), the failed `msg-cache-size` restoration, the wrong value after the reboot and the failed release were consequences. On the other guests the only failure was the C3 release after the reboot (same probe).

**Verification was not weakened.** Valid names must still answer NOERROR with AD; the invalid name must still be SERVFAIL; an unanswered query is never counted as DNSSEC rejection; bounded waits and the manager/agent outcome reconciliation are unchanged. Changes in `agent/`:
- Every probe records why it did not answer: `timeout after N ms`, `connection refused`, `connection closed without an answer`, `transport error: <text>`, or `not asked` (the resolver had stopped answering). Only timeouts and closed connections are waited out and re-asked; a refusal or other transport error is not. A changed rcode or lost AD bit is never retried.
- First attempt at this classification treated a connection the resolver closed as a non-retryable transport fault; the Ubuntu 22.04 native live job showed that made verification and rollback less robust (disclosed: `ROLLBACK FAILED` reported honestly by the engine); it was corrected before the final candidate.
- Modified historical test (disclosed): `adopt_test.go` fake query errors changed from `errors.New("i/o timeout")` to `os.ErrDeadlineExceeded`, because a plain string error is now (correctly) a transport error, not a timeout.

**Harness and fixture changes (outside `agent/`):** the harness removes the IPv6 default route and disables router-advertisement acceptance on the disposable host before every phase (`RECON_KEEP_V6=1` disables this); the same step is in `docs/design/live-test/c3/run-live.sh` for the in-guest Go tests, whose per-test timeout was raised from 15 to 45 minutes; the adopted-scenario operator fixture gains `prefer-ip4: yes`. Measurement phases `dnssec-diag`, `dnssec-trace`, `dnssec-variants` are kept. **Not done:** a local authoritative server with signed and deliberately broken zones as a deterministic DNSSEC fixture. The agent's probes use the public names by design and the public-network verification stays; a controlled zone would need a trust-anchor override in the operator's Unbound and was not built in this checkpoint. This is a limitation.

**Failure-path proofs on a real Unbound** (new live tests, run in the native and in-guest live jobs): `TestLiveConfigFailedVerificationRestoresThePreviousVerifiedConfiguration` (verification fails after a real write and reload: the outcome is rolled_back, the fragment hash, operator tree, service PID and start time, runtime value, revision and in-sync flag are identical to before, and a retry commits); `TestLiveConfigAValueUnboundRejectsLeavesEverythingUntouched`; and `TestLiveConfigEveryCatalogOptionIsReloadClassOnARealUnbound` is now part of the live list (it had never been run live before; its first live run exposed a test assumption about a version-dependent default, `harden-below-nxdomain`, fixed to always ask for the non-default value). The injected failure in the first test is a fake query returning SERVFAIL for the valid probe name, not a broken DNS path; it is labelled so in the test.

**UI acceptance.** 17 states x Light/Dark x desktop/mobile = 68 PNGs, each with a red banner "SYNTHETIC FIXTURE: not a real host": adopted and managed editor, previews, conflict, expansion, operator-changed, running, applied, rolled back after failed verification, failed, history, rollback preview (managed variants: editor, preview, rolled back, failed, history, rollback preview). One alignment defect found in the conflict acknowledgement checkbox and fixed (`UnboundConfig.vue`).

**Counts** (same methods as section 12; C3 baseline 2,398 preserved; the C4 inventory of 2,492 preserved and extended): backend 1,386; Go 882 (+3 pass events over the 879 in the CI log of `627f3dd9`: the 3 new probe-classification tests); frontend unit 86; browser e2e 111 (+1 acceptance screenshot test); self-tests 31. **Total 2,496** (+98 over C3). *Corrected in C4-R1:* this paragraph first said Go 883 and total 2,497. The 883 was my arithmetic, 879 plus a +4 taken from a local count script that does not match the CI log basis; the CI logs of `627f3dd9`, `f99f8fc7` and `606d4160` show 879, 882 and 882 PASS events (0 FAIL, 2 SKIP, 884 RUN at the last two). The live-tagged tests and harness phases are not in these counts.

**Final candidate and evidence (recorded after the runs; this evidence-only commit changes no code, so the tested head is unchanged).** Candidate head `f99f8fc789ade4331ffc4777a42038342da18119`; agent implementation commit `063a294b3bb1bf2c0ee97ffb609e00cd3621d763` (`release/AGENT_COMMIT`; its `agent/` tree equals the head's: `cbd53f1c3fc1b2a2c8783817fb40cc84e643f348`); agent `0.6.0-rc1-dev.cbd53f1c3fc1`. CI `50266544995` 8/8; image `50266544988` success, digest `sha256:959bfb8e066c962b9a8c2aa8e95641b0da6b07be366e684d8753969d900e38d6`; release-security `50268214238` success (FIXABLE 0, UNREVIEWED 0, BLOCKERS 0). Agent checksums verified against the embedded manifest: linux/amd64 `64815110a56b46f8240410f1540a363ac480213e2f45aaa11751a8a298bf094b`, linux/arm `77a389c36fab2c37fce3db258c95ac22d665e1edb71c3ce6dc55b28f4f4f6c31`, linux/arm64 `4169325d42618821617b977b04d3ac2896f2c10ae4f85843d2975bacc5a1f288`. C2 live (managed) `50268090692`: 27 of 27 green. C3 live (adopted) `50268086352`: 15 of 15 green (native x2, QEMU Go live tests x5 with real reboot, reconcile native x2, reconcile QEMU x5). Retries and withdrawn heads in this checkpoint: runs `50253871496`/`50253876058` (cancelled, earlier agent build), `50255433626` (two in-guest Go live jobs failed on the IPv6 black hole; fixed in a script, not in `agent/`), `50264186959` (QEMU re-run, all green), measurement runs listed above. Every one of those is disclosed; none is called flaky.


## 16. C4-R1 correction scope (pending CI qualification)

The live DEV findings are addressed without changing the agent source tree, bypassing ownership, or starting C5:
1. Drift blocks both change and rollback, with current/last-verified checksum evidence where present and manual verified-file recovery guidance.
2. Installation phase identifies an ownership-only verification failure separately from syntax validity and other failures; it never grants readiness.
3. Narrow layouts shrink and wrap, including long checksums and the side-by-side file preview.
4. The site footer stays in normal document flow.
5. The three cache-value columns and option preview display comparable binary units while preserving raw agent values.
6. Both previews show line additions/removals; rollback shows the proposed values, new revision, approval and durable cancellation.
7. The discovery and configuration verification times are separately labelled; current manager facts are read again after config changes and while the panel is open.
8. The audit action distinguishes a rollback from a regular apply.
9. Raw discovery classification is explicitly distinguished from recorded ownership.

No production deployment, merge or C5 implementation. Browser fixtures are synthetic and the existing disposable-host live qualification is not a new live proof of C4-R1.

### 16.1 Count reconciliation and CI follow-up (C4-R1)

Expected and measured counts at the C4-R1 head: backend 1,391 (+5 over 1,386), Go 882 (unchanged; `agent/` is byte-identical to `f99f8fc7`), frontend unit 88 (+2), browser e2e 113 (+2), self-tests 31. **Total 2,505.** The Go figure is the number of `--- PASS` events in the `agent tests` CI log (882, with 2 skipped tests and 884 started, 0 failed); the earlier 883 was a documentation error, corrected in section 15.

CI #105 (run `50489548088`, head `606d4160`) found one failure: the historical route allow-list in `backend/tests/test_c1_unbound.py` did not contain the new `POST /config/preview/cancel`. The route is authenticated, manager-only (`RequireAdmin`), audited and never contacts the agent. The assertion is still an exact set comparison and everything after it is unchanged; only that route was added, with a comment (modified historical assertion, disclosed). Browser e2e of that run: 113 of 113.

Release security (run `50489548089`, head `606d4160`) fails its gate on two unreviewed HIGH findings in the image's base layer, `libsqlite3-0 3.46.1-7+deb13u2`: CVE-2026-154739 and CVE-2026-154740 (SQLite heap buffer overflow in FTS5 NEAR queries; status affected, no fixed version, FIXABLE 0, RELEASE BLOCKERS 0). They are **not** accepted, not registered and not waived; the gate stays failed until the operator decides. The existing acceptances (49) and the two 2027-01-15 expiries are untouched.


## 17. C4-R1-S1: SQLite backup-restore hardening

Scope: `backend/app/backup.py`, its tests, and one read-only evidence step in `release-security.yml`. No change under `agent/`, none to `docs/release/finding-register.json`, no vulnerability accepted.

### 17.1 What was wrong

`_check_sqlite` refused a virtual table with `SELECT name FROM sqlite_master WHERE sql LIKE 'CREATE VIRTUAL TABLE%'`. SQLite loads a stored declaration that has a double space, a tab, a newline or an inline `/**/` comment between `CREATE` and `VIRTUAL` as a live virtual table, and the `LIKE` pattern did not match any of them (measured with a benign FTS5 table whose stored text was rewritten; a leading space is rejected by the library as a malformed schema). Run against the previous guard, the four new variant tests fail; against the new guard they pass.

### 17.2 Source review (SQLite 3.46.1)

`PRAGMA table_list` (`src/pragma.c`, `PragTyp_TABLE_LIST`) prepares `SELECT*FROM "<name>"` for every table with no columns, i.e. every virtual table. That goes through `sqlite3ViewGetColumnNames` (`build.c`) to `sqlite3VtabCallConnect` (`vtab.c`), which calls the module's `xConnect`. So `table_list` starts the module's code and is not used as a preflight. Reading a stored schema (`db->init.busy`) only registers a virtual table; it does not connect it. `integrity_check` and any statement naming the table do connect it.

### 17.3 Preflight

Order in `_check_sqlite`: magic header, read-only open, `PRAGMA trusted_schema=OFF`, an authorizer limited to `SELECT` and `READ` of `sqlite_master`, one `SELECT type, name, tbl_name, rootpage, sql FROM sqlite_master`, authorizer removed, validation of the rows in Python, and only then `PRAGMA integrity_check`. Validation is fail-closed: only `table` and `index` entries; exact `CREATE TABLE ` / `CREATE INDEX ` / `CREATE UNIQUE INDEX ` prefixes (SQLite normalises these when it writes the schema); no `;`, NUL, or `VIRTUAL`/`USING` word; tables need `rootpage > 0` and `name == tbl_name` and must be unique; `sqlite_*` names limited to `sqlite_sequence` and `sqlite_stat1-4`; indexes must belong to a known table; at most 500 objects and 64 KiB of schema text. Views and triggers are refused. Anything unexpected is refused, not skipped.

### 17.4 Restore paths

`restore_from` is called by the saved-backup route and the upload route (both `RequireAdmin`); `create_backup` checks its own snapshot with the same function. Offsite backup is upload-only: `backup_offsite.py` has no restore or download code, so that path is not applicable (a test pins this). A refused file is shown not to reach `integrity_check`, `table_list`, a query on the table, the pre-restore safety copy, or the replacement.

### 17.5 Counts

Backend 1,410 (1,391 plus 19 new); Go 882, unit 88, browser e2e 113, self-tests 31 are unchanged. Regression total **2,524** (2,505 baseline plus 19 S1 tests). Measured on the candidate: CI run `50493475428` (8 of 8 jobs, backend 1,410 passed), image run `50493475434`, release-security run `50493475478`.

### 17.6 Qualification checkpoint (documentation only; no code changed after the candidate)

Candidate commit: `9d7be7e8f612a51c57684079abf8b3c4f95f7a2c`. Image: `ghcr.io/westridaz/aa@sha256:beee9a1bce9eca56765fb4523c9f9a6fb61fee0894cf5c844ac4a6a2682eb24f`. SQLite in the image: 3.46.1 (`libsqlite3-0 3.46.1-7+deb13u2`, `ENABLE_FTS5`; CI evidence step of run `50493475478`). The qualification documentation commit that carries this section changes only files under `docs/`; it is not a new candidate and the agent tree and `release/AGENT_COMMIT` are untouched.

**B1, live reconcile workflows on disposable machines (measured from the downloaded job logs).** Dispatched by hand with `jobs=reconcile` on `testing/c4-r1-s1`; every job fetched `9d7be7e8` exactly; nothing retried, no test edited.

| Workflow | Run | Result | `PASS:` assertions | `FAIL` lines |
|---|---|---|---|---|
| C3 live adoption | `50501954238` | success, 7 of 7 reconcile jobs | 1,405 | 0 |
| C2 live installation | `50501955961` | success, 7 of 7 reconcile jobs | 1,423 | 0 |
| Total | | 14 of 14 jobs | **2,828** | 0 |

Hosts: ubuntu 22.04 and 24.04 runner VMs; QEMU guests ubuntu 22.04, 24.04, 26.04, debian 12, debian 13 with a real reboot. These 2,828 live assertions are separate from, and not added to, the 2,524 regression events. The logs do not print the agent version string, so the agent build was not confirmed from them.

**Part A, isolated manager on KMS (operator-run; the numbers below are the operator's report; the raw `partA-result.txt` was not given to the author of this section and is not reproduced here).** Exact candidate image digest above, `docker-compose.none.yml` (no network device), fresh volume and credentials, fresh synthetic data, SQLite 3.46.1.
- Isolation: 12 of 12 checks passed.
- Backup acceptance (`partA_accept.py`): 22 of 22 checks passed. All five virtual-table spellings (exact, double space, tab, newline, inline comment) were refused; a checksum differing by one valid hex digit was refused as changed since it was made; a backup re-encrypted under another Fernet key was refused with the key message; the virtual-table refusal came before the Fernet check; the database marker and the safety-copy count were unchanged after every refusal; an uploaded backup without a checksum file restored.
- Before this run the same script was validated only against the same backend code on a local manager (SQLite 3.53.1).

**Which operator scripts produced the Part A result.** The successful KMS acceptance used the ChatGPT-corrected Part A operator bundle, not the original operator scripts committed under `docs/design/live-test/c4-r1-s1-test/` (commit `701248275f50`). The committed scripts were therefore not themselves the run that passed; the corrected bundle is the evidence for the Part A numbers above, and the corrections are not reproduced in this repository. The corrected bundle and the raw `partA-result.txt` were not given to the author of this section.

**What this does not establish.** It does not close any production blocker, does not change CVE-2026-154739 or CVE-2026-154740 (unreviewed, not accepted, not waived; release-security still fails its gate), and does not change the register. Part A tested the restore path, not the C4-R1 interface findings.

### 17.7 Deferred B2 and remaining real-agent evidence gaps

B2 (one disposable QEMU guest holding manager, agent and Unbound, with the interface reached on a real agent) is deferred and not written. A text search of `docs/design/live-test/reconcile/recon_live.py` (not a line-by-line audit) found no mention of "cancel", "audit" or "ownership-only" and none of the verification-time labels. Therefore the following C4-R1 findings have **no live evidence on a real agent**; their evidence is the backend tests and the browser e2e (synthetic fixtures, 113 passed) already counted in section 17.5:

| Finding | Live evidence on a real agent | Remaining gap |
|---|---|---|
| 1 drift blocks change and rollback, checksum evidence and guidance | B1 shows drift detection and explicit rollback on real hosts | the interface evidence and recovery text on a real agent |
| 2 ownership-only verification failure labelled | none | all |
| 3, 4 narrow layout and footer | none | never viewed on a real screen at this stage (no browser runner was used) |
| 5 binary units for cache columns | real configuration changes exercised | unit display on a real agent |
| 6 previews, rollback preview, durable cancel | previews and explicit rollback exercised | cancel |
| 7 verification-time labels | none | all |
| 8 rollback vs apply in the audit log | none | all |
| 9 raw classification vs recorded ownership | none | all |

Also not done: the CA-fingerprint comparison with the DEV manager (it needs a DEV value and DEV was deliberately not touched), and the isolated-gateway Compose file (`docker-compose.yml` in `docs/design/live-test/c4-r1-s1-test/`) was never run; only the `none` mode was.

### 17.8 Status

C4-R1-S1 qualification checkpoint documented. Production remains blocked (ten blockers open); the finding register is unchanged; `main`, `testing/encrypted-dns` and DEV are untouched; the closure review has since approved this checkpoint, and C5 is documented in `encrypted-dns-r63-c5.md`.
