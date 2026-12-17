# R6.3 C3 — adoption of an existing Unbound

Status: **QUALIFIED C3 CANDIDATE, second revision plus corrective UI checkpoint (section 11); the agent is unchanged.** It answers the review of the first candidate: hash-only rollback record (section 8), real manager → real agent → real Unbound adoption tests (section 3), TEST-DNS runbook with ports 5335/8535 (section 5). Operator testing on TEST-DNS is limited to Part A of the runbook (read-only discovery and observe-only adoption) until the operator accepts section 8. All ten formal release blockers stay open.

## 1. What C3 does

Two levels only, never a full takeover:

- **observe** — writes nothing on the host; the agent keeps one record.
- **fragment** — the agent owns exactly one file, `/etc/unbound/unbound.conf.d/zz-adguard-admin-adopted.conf` (mode 0644, marker header). It may hold only allow-listed, reload-safe, single-valued options: msg-cache-size, rrset-cache-size, prefetch, prefetch-key, qname-minimisation, harden-glue, harden-dnssec-stripped, hide-identity, hide-version, cache-min-ttl, cache-max-ttl, verbosity.

Flow: read-only discovery → preview (exact option table and diff, nothing written outside a throwaway stage dir) → approval bound to the preview hash (which covers level, observed-config hash, operator-file hash, options, refusals) → fresh re-plan at apply; any host change gives 409 (stale) → verified backup → atomic fragment write → `unbound-checkconf` → `systemctl reload unbound` (never restart) → counted verification window (PID and ActiveEnter unchanged, listeners, DoT certificate, effective options, DNSSEC probes no worse) → automatic restore of last-known-good on any failure. Status never repairs; it reports `drifted`, `host_changed`, `unavailable`. Rollback restores last-known-good; release stops managing (optionally removing the fragment).

Refused before any write: invalid config, load balancer, C2-managed host, foreign fragment, fragment path not covered by an include, restart-needing/listener/cert/access-control/multi-valued options, and any option where a later setting would win over the fragment (proved with `unbound-checkconf -o`). A conflicting value needs an explicit per-option override.

Not touched: operator files (byte-for-byte), IPv4/IPv6 listeners, DNSSEC, recursion, the local DoT config and certificates, AdGuard upstreams. Adoption and a C2 install intent are mutually exclusive.

Interfaces: agent `GET /v1/unbound/adopt`, `POST /v1/unbound/adopt/{preview,apply,rollback,release}` (mTLS, capability `resolver.unbound.adopt.v1`); manager routes under `/api/servers/{id}/unbound/adopt` (admin-only POSTs, audited without config text); UI panel `UnboundAdopt.vue` with Dutch strings.

## 2. Test evidence and counts

Reconciled baseline of the second revision: **2,381 regression events** (run `50063581281`: backend 1,352, Go 840, frontend unit 71, browser e2e 87, acceptance self-tests 31). The previous baseline of 2,372 (backend 1,349, Go 834) grew by nine measured events: backend +3 (`test_c3_unbound_adopt.py`, now 45 tests: timeout reconciliation, unconfirmed outcome, refused connection) and Go +6 in `unboundadopt` (key never copied, recovery from the record alone, own-fragment rollback with differences reported, change-induced operator edit caught, daemon state not an operator file, cold resolver in the before picture). **Correction:** an earlier note of this document said Go +8; that was wrong, because the transient `reloading` and probe-retry tests were already in the 2,372 baseline. Counting method: backend and frontend by the test runner's own totals, Go by the `--- PASS` lines of the CI log (my local count of 840 matches it), browser e2e by the runner's test count, acceptance self-tests by their runner. No test was removed. Modified historical tests: in `unbound.test.js` two assertions were widened in C3 (adoption states are labelled, `managed` stays reserved), and the backend C3 file's backup assertions changed from archive to record in the second revision; none was weakened or deleted.

Backend tests use the real `AgentClient` over `httpx.MockTransport` and agent-generated goldens, and **in addition** the real-stack harness of section 3.

## 3. Real-daemon tests

**Live agent tests** (build-tagged `unboundlive`; runs `50056638505`): real package-installed Unbound configured as an operator would, real discovery, adoption, rollback, injected-fault rollback, conflict refusal and QEMU reboot persistence, on ubuntu 22.04 and 24.04 runner VMs and ubuntu 22.04, 24.04, 26.04, debian 12 and 13 guests. The live test also scans the agent's state directory for key material (the fixture has real private keys).

**Real manager → real agent → real Unbound** (`docs/design/live-test/reconcile/recon_live.py`, scenario `adopt`, job `reconcile` of `c3-unbound-adopt-live.yml`): the manager's real FastAPI app, database and PKI, driven in-process, talks over real mutual TLS to the real agent binary under systemd, which adopts an Unbound the operator installed by hand (plain DNS 5335, DoT 8535, real certificate and key). It covers discovery, observe-only adoption and release, conflict refusal, a stale approval rejected on the real wire (HTTP 409), fragment adoption with a real reload, the operator's PID, start time, files, DoT certificate serial and listeners unchanged, no key material in the agent state, drift reported and not repaired by the manager's reconcile hook, rollback, release with removal, re-adoption, and (QEMU) a real reboot with the new manager process recovering the adoption from its database. All 15 jobs of run `50056638505` passed (build, 2 native, 5 QEMU, 2 reconcile-native, 5 reconcile-QEMU; the GitHub jobs API returns `total_count` 15). **Correction:** an earlier version of this document said 17, which was a miscount of mine.

The harness found three defects that mocks and goldens had not shown (each fixed, each with a regression test): (1) an apply on a slow host outlived the manager's request, so the manager recorded a refusal while the host had adopted; the manager now waits longer, and after a timeout asks the agent's status for the real outcome (never guessing, and never waiting on a refused connection); (2) Unbound's own `/var/lib/unbound/root.key` was counted as an operator file; (3) verification probes were too impatient on a cold, slow resolver (and a concurrent-probe attempt made it worse, so probes run one after another, stop asking after three misses in a row, and re-ask only unanswered probes within 90 s). Earlier failures of runs `50024265590` to `50052877411` were these defects, runner `apt upgrade` hangs (the adoption scenario now skips the full upgrade) and fixture bugs.

## 4. Disclosures

Modified historical tests (no weakening): in this revision `verifyBackupFile` and `TestACorruptBackupIsNotAccepted` (the record is a manifest, not a tar.gz), the backend `test_an_unreachable_agent_changes_nothing` (the agent now answers a status saying nothing is adopted) and a hard-coded backup file count replaced by the golden's. From the first candidate, all for the new capability/routes: `agent/internal/server/server_test.go` capability list (now 7 entries); `backend/tests/test_c1_unbound.py::test_no_route_can_change_unbound_configuration` (five adopt routes allowed, `/adopt` removed from POST-tail check); `frontend/src/utils/unbound.test.js` (state-label keys, reserved-states comment).

Limitations and deviations:
- The rollback record is hash-only (section 8); the proposal's encrypted full backup is replaced by this design, which needs operator acceptance.
- The live failed-verification test uses an injected fault (a failing query), not a real daemon fault; rollback is real, the trigger is injected.
- QEMU guests are amd64 on GitHub runners; reboot persistence is proven for the adopted state and fragment, not for TEST-DNS itself.
- amd64 only; DNSSEC probes need outbound DNS; the option set is reload-only by design.
- The reconcile harness (real manager → real agent → real Unbound) has **no adoption phases**; the workflow has no `reconcile` job.
- All ten encrypted-DNS release blockers remain open; all 49 TEST-only acceptances and both 2027-01-15 expiries are unchanged; no new acceptances. `aa/main` is still `7f965a56…`.

## 5. Live acceptance runbook for TEST-DNS

Operator-run; Claude does not touch TEST-DNS. **Ports on TEST-DNS: plain Unbound DNS is 127.0.0.1 and ::1 port 5335; Unbound DoT is port 8535.** (Port 8853 and the `local-dot` names belong only to the disposable test fixtures in CI; never use them against TEST-DNS.) Record every "before" value first and keep them; "unchanged" always means equal to these.

**Part A — authorized now: read-only discovery and observe-only adoption.** Nothing in Part A writes to the host except the agent's own record under its state directory.

1. **Before**: `systemctl show unbound -p MainPID -p ActiveEnterTimestamp`; `ss -lntup | grep unbound`; `find /etc/unbound /var/lib/unbound -type f | sort | xargs sha256sum > before.sha256` (keep it); DoT certificate serial via `echo | openssl s_client -connect 127.0.0.1:8535 -servername <name> 2>/dev/null | openssl x509 -noout -serial -fingerprint -sha256`; `dig +dnssec cloudflare.com @127.0.0.1 -p 5335` (expect NOERROR and `ad`) and the same over `@::1`; `dig dnssec-failed.org @127.0.0.1 -p 5335` (expect SERVFAIL); export the AdGuard Home upstream list.
2. **Discovery** (read-only): run Discover from the Resolver page. Expect state `discovered_unmanaged`, the listeners and the DoT certificate as in step 1. Re-run the hash list: identical.
3. **Observe adoption**: Preview (level observe), read it, approve. Expect state `observed_only`, `managed` false, no rollback record created, no fragment file, and every "before" value identical (PID, ActiveEnterTimestamp, hashes, listeners, certificate serial, probes, AdGuard upstreams).
4. **Release** the observe-only adoption; the host is back to `discovered_unmanaged`; values identical again.

**Part B — NOT authorized yet: managed fragment.** Do not run until the operator has accepted the rollback-record design (section 8) and says so. Same "before" values as above.

5. **Preview fragment**: choose one harmless option that the operator file does not set (for example `msg-cache-size: 64m`). Read the exact fragment and the option table; confirm conflicting, restart-needing, listener and certificate options are refused; confirm nothing was written.
6. **Stale approval**: after previewing, add one comment to an operator file, then approve. Expect HTTP 409 and no fragment. Remove the comment (verify with the hash list), preview again.
7. **Fragment adoption**: approve. Expect `adopted_fragment`; fragment `/etc/unbound/unbound.conf.d/zz-adguard-admin-adopted.conf` mode 0644 with the marker; reload only, so MainPID and ActiveEnterTimestamp are unchanged; listeners (5335 and 8535, both address families), DoT certificate serial, probes and operator-file hashes unchanged; `unbound-checkconf -o msg-cache-size /etc/unbound/unbound.conf` shows the new value. The rollback record under the agent's state directory (`adopt-backups/<id>/manifest.json`, root-only) lists paths and hashes; verify with `grep -c 'PRIVATE KEY'` that it contains no key material.
8. **Drift**: change the fragment by hand; Status must say `drifted` and repair nothing. Restore it.
9. **Rollback**: roll back; the fragment is gone, everything equals the "before" values.
10. **Release** with and without fragment removal; AdGuard upstreams unchanged throughout. No restart is ever requested.
11. **Reboot** (separate operator approval): after a reboot status is as left, resolver healthy, hashes and certificate unchanged.

Report each step's before/after values; keep operator-supplied and independently captured evidence separate.

## 6. Qualified candidate pins (second revision)

- Qualification head (stamp commit): `a040461692d580582f2c4c6766a1e0787abd340d`; agent implementation commit `4eaecf4763111e0e3b1bf50376a9d198ae3b3f76` (agent tree `a185588e…`, identical to the tree the live run `50056638505` exercised).
- Agent `0.6.0-rc1-dev.a185588ef537`; SHA-256 linux/amd64 `b0fa9b3851c90d28c7b685dfbd09dcc007abb4d2cf77833ca1ac2ecf9f924116`, linux/arm `05ff4d2ffba318d56305550f31e9ddc3996a212d7789d63dc8cbd36c7dda1145`, linux/arm64 `efa93a0e7ae4d9023d949cfa3ddcf4dafc002af193561053fc0f4f3231fada92`.
- Image `ghcr.io/westridaz/aa@sha256:7da1c7d92ed2fb33ddaaacbc3a014ad042cc2bfd85495cd46398a5dfed12c9a8`.
- Runs: CI `50063581281` (8/8), image `50063581283`, release-security `50063581314` (FIXABLE 0, UNREVIEWED 0, BLOCKERS 0, ACCEPTED FOR TEST ONLY 49; CVE expiries unchanged at 2027-01-15), live `50056638505`.
- `aa/main` unchanged at `7f965a56673b7b967e66d7383a2ede9c54f8d722`. The first candidate (`9970ee4a`) is superseded.

## 7. Not done

The manager's browser UI is not part of the real-stack harness (it is covered by the browser e2e against a seeded database). No TEST-DNS, TEST-LB, CLEAN-*, TEST-UNBOUND or NPMplus access occurred.

## 8. Rollback record design (replaces the encrypted full backup; needs operator acceptance)

Adoption changes exactly one file, the agent's own fragment. The previous design copied `/etc/unbound` and `/var/lib/unbound` (including `local-ca.key` and `unbound.key`) into a tar.gz. That duplicated private keys for no recovery benefit, because the agent never changes those files. The rollback record (`<state>/adopt-backups/<id>/`, 0700, files 0600) holds only: `manifest.json` (path, type, mode, SHA-256 of every operator file under `/etc/unbound`, `/etc/systemd/system/unbound.service.d` and `/etc/default/unbound`; never contents) and `fragment.before` when a fragment existed (agent-written allow-listed options, never secret). `/var/lib/unbound` is excluded because Unbound rewrites its own state there.

Uses: (1) verified at creation (read back, hash compared); (2) after a change, the operator files are re-hashed against it and any difference triggers rollback; (3) rollback and automatic recovery restore the fragment from it (tested with the separate last-known-good copy deleted), and report, but do not hide, an operator file that differs, because removing the agent's own fragment is safe regardless; (4) a corrupt record is refused. Consequence to accept: the record cannot restore an operator file, so it never claims to; an operator who wants their own backup of `/etc/unbound` makes it themselves. If you prefer an encrypted full backup anyway, say so and it will be designed separately (key management is the open problem).

## 9. Operator-supplied TEST-DNS live evidence (functional adoption lifecycle)

Everything in this section was supplied by the operator (terminal output and screenshots); none of it was captured independently by Claude. It was obtained against the exact qualified candidate: image `ghcr.io/westridaz/aa@sha256:7da1c7d92ed2fb33ddaaacbc3a014ad042cc2bfd85495cd46398a5dfed12c9a8`, agent `0.6.0-rc1-dev.a185588ef537` (linux/amd64 SHA-256 `b0fa9b3851c90d28c7b685dfbd09dcc007abb4d2cf77833ca1ac2ecf9f924116`), head `a040461692d580582f2c4c6766a1e0787abd340d`.

**Host.** test-dns, IPv4 10.0.1.175, IPv6 2a02:a469:614a:1001::175; Ubuntu 26.04.1 LTS amd64; Unbound 1.24.2 from the operator's existing FourNine installation; plain DNS on IPv4/IPv6 loopback TCP/UDP 5335; local DoT on IPv4/IPv6 loopback TCP 8535; the existing local CA and server certificates were preserved.

**Passed (operator-reported).** Agent update with checksum verification; read-only discovery; observe-only preview, adoption and release; refusal of a no-op request for an already-effective `cache-min-ttl: 0`; detection of a stale preview after a harmless comment was added to fournine.conf, with the original operator file restored under identical checksums; managed-fragment adoption with `cache-min-ttl: 1` (effective and runtime value both 1); fragment `/etc/unbound/unbound.conf.d/zz-adguard-admin-adopted.conf`, root:root 0644; adoption without restarting Unbound, AdGuard Home or systemd-resolved; operator configuration files, public certificates, private-key metadata, listeners, system resolver and package inventory preserved; manual drift (a comment added to the fragment) detected, not repaired, and "In sync" recovered once the approved fragment was restored; rollback removed the fragment and returned effective and runtime TTL to 0; release keeping the fragment retained identical bytes and runtime TTL 1 (an explicit operator cleanup later restored 0); re-adoption; a real VM reboot with manager ownership and "In sync" recovered; release and removal after the reboot removed only the fragment and restored TTL 0; final DNS regression on both address families.

**Recorded values.** Approved fragment SHA-256 `fd2b0b8c0f8758caad755bc9e8a3973365bddc22cb70532ba4abfe78e9d7343e`; deliberately drifted fragment SHA-256 `854d39b58df6f9ea0797293d05374849f3f124a7d36e7d1c3568d928a321d9f9`. Before the reboot: Unbound PID 4064, AdGuard Home PID 479916, systemd-resolved PID 1696, boot ID `1ef9e54d-4127-46ad-9f68-b1e70301e766`. Reboot at 15:23:00 CET. After: Unbound PID 1172, AdGuard Home PID 1266, systemd-resolved PID 606, boot ID `7329066b-f16c-42e0-a800-17551896d4ce`; all four services active and enabled; fragment and operator config hashes unchanged; manager showed "Adopted — one fragment file, In sync"; effective and runtime TTL 1. Release-and-remove at about 15:25 CET: post-reboot processes unchanged and the snapshot difference was only the fragment's removal. Final DNS tests at 15:26:37 CET: IPv4/IPv6 UDP and TCP resolution, DNSSEC AD flags, SERVFAIL for dnssec-failed.org, authenticated local DoT over TLS 1.3, and AdGuard Home resolution.

**What this evidence does not establish (kept visible):**
1. A live stale-preview detection is not a live HTTP 409 rejection; the 409 was not captured live (it is captured only in the real-stack reconcile harness on disposable hosts).
2. Successful DNS resolution and preserved host snapshots are not a direct before/after comparison of the AdGuard Home upstream configuration; none was supplied.
3. Host-side verification of release-and-keep is not an explicit confirmation of ownership in the UI.
4. Before/after DNS availability is not a continuous zero-outage measurement.
5. Preserved private-key metadata is not an independent before/after hash of the private-key contents.

The operator's evidence also exposed the UI defects corrected in section 10. It is **not** evidence of those corrections: it predates them.

## 10. Hash-only rollback record: accepted, with the disclosures it requires

The operator inspected `/var/lib/adguard-admin-agent/unbound/adopt-backups` on TEST-DNS: three records, directories root:root 0700, manifests root:root 0600, format `adopt-rollback-record/1`, 12 entries, `fragment_existed: false`, and a private-key scan found no matching files. The minimal hash-only record is accepted for the corrective C3 design. Disclosures that stay in this document and in the UI copy:

- **Adoption reads private-key files to compute their SHA-256**, unlike C1 discovery, which records only owner, mode and size. It stores only the hash, never the content, and this document never claims that adoption does not open private keys. (The discovery page text "The private key is never opened or hashed" describes discovery only.)
- On rollback, an operator file that differs from the record is **reported**; recovery restores only the agent-owned fragment, subject to configuration validation and verification.
- The record is not a disaster-recovery backup and cannot restore operator files.
- No private-key fingerprint or other secret material from the operator's host is committed to this repository.

## 11. Corrective C3 UI checkpoint (operator testing defects A to G)

Interface-only change; the agent tree is unchanged (`a185588ef537d32644f1811ec12895fe40dbf410`), so the agent identity and checksums in section 6 stand and nothing was restamped.

| Defect | Cause | Correction |
|---|---|---|
| A. Red "did not finish" after a successful release | the result box treated any result of a non-adopted host as a failure | `lastOutcome()` maps the manager's last history entry to released, rolled back, undone, refused, stale, failed, pending or unknown; success is green and never says "failed" |
| B. "Not observed" and "nothing is managed" while adopted | no help text existed for `observed_only` / `adopted_fragment`, and the ownership text ignored adoption | per-state text (adopted, observe-only, drifted, files changed, agent unavailable, released); header pill shows drift and unavailability; ownership names the one fragment file |
| C. Fresh-install guidance on an adopted host | any state other than discovered/unsupported fell through to "Run discovery first" | `installGuidance()`: adopted and existing hosts say installation is unavailable; unobserved hosts get a different message |
| D. Observe-only offered "keep the fragment file" | one release button for both levels | observe-only shows "Release adoption" and no fragment wording |
| E. Retained fragment unexplained | no text | the outcome and a standing hint say the file is left byte for byte, still in effect, not reloaded, now the operator's and no longer checked or repaired, whatever its marker says |
| F. Layout | radios and checkboxes on separate lines, controls far from settings | grid rows (control, label, current value, value to write), single column on mobile; current values from the last discovery, "not reported by discovery" where discovery does not report an option, and the preview states whether a value is set in the operator's files or is a default; conflicts name the file and line and need explicit override approval; a no-op is explained; approval semantics unchanged |
| G. Discovery vs active verification | wording blurred them | the evidence card says it comes from read-only discovery and that sockets, TLS handshake, DNS resolution and DNSSEC are separate facts |

Honest limit on F: discovery does not say whether a value was set explicitly, so "explicit versus default" is shown only in the preview (which reads the operator's files), not before the operator selects an option.

Tests added: frontend unit +9 (80 in total), browser e2e +8 (95 in total). Screenshots are of **synthetic fixtures** (each carries a "SYNTHETIC FIXTURE: not a real host" banner), not of a real host.

## 12. Roadmap preserved (not started)

C4 safe managed Unbound configuration lifecycle; C5 operator-approved AdGuard upstream integration with local Unbound; C6 local Unbound DoT certificate management and trust validation; C7 controlled package updates with conditional rollback; C8 final live qualification. Future Resolver sections: Overview, Configuration, DNSSEC & TLS, Statistics, Logs, Management, with a visible health summary and clear ownership boundaries.

NPMplus (10.0.30.123) remains the ACME renewal owner for `*.fournine.cloud`. Required design work: review the existing FourNine certificate synchronization and receiver scripts; a single secure certificate-import path from NPMplus into AdGuard Admin; distribution only to authorized, assigned DNS agents; certificate versions, assignments, expiry monitoring, certificate/key/SAN validation, staged activation, served-certificate verification and rollback; no needless private-key distribution to load balancers; local Unbound CA certificates kept separate from the public wildcard lifecycle. Objective: replace the operational scripts of `FourNine-DNS-Deployment-V1.0.0.zip` with manager-driven provisioning; CLEAN-DNS and CLEAN-LB are retained for the final isolated clean-provisioning acceptance.

## 13. Pins of the corrective checkpoint (agent unchanged)

- Qualification head `c2ca0e4b0d9442b8a02b5318505834266efa3651` (the earlier head `cf1c0c79` failed one browser-e2e test, a timing race in my new test, fixed in this head). The commit that adds only this section is a documentation commit marked `[skip ci]`.
- Agent tree `a185588ef537d32644f1811ec12895fe40dbf410` is identical to the live-tested one: agent `0.6.0-rc1-dev.a185588ef537` and the SHA-256 values of section 6 stand; `release/AGENT_COMMIT` was not touched and nothing was restamped.
- Image `ghcr.io/westridaz/aa@sha256:31d9c5e5afa834131ef15e7eba63d10a96b082bf7a523cb8d84d2d2b7d92f4b2` (run `50082125564`). The image digest differs from section 6 because the interface changed; the live-tested image `7da1c7d9…` is not replaced in the evidence of section 9.
- Runs: CI `50082125809` (8/8 jobs; the first attempt had one failure in `dialogs, unsaved edits and scroll position survive refreshes`, a scroll-position test this change does not touch, which passed when only the failed job was rerun; recorded here, not hidden), image `50082125564`, release security `50082125601` (FIXABLE 0, UNREVIEWED 0, RELEASE BLOCKERS 0, ACCEPTED FOR TEST ONLY 49; both CVE expiries still 2027-01-15; no acceptance added).
- Counts: frontend unit 71 → 80 (+9), browser e2e 87 → 95 (+8); backend 1,352 and Go 840 unchanged by this change. The total is **2,398 events** (2,381 + 17), measured by the runners' totals. All 2,381 earlier events are preserved.
- The live reconcile workflow was not re-run: no backend or agent behaviour changed (the diff touches only the interface, e2e fixtures and documents), so the real-manager-to-agent path is the one already proven in run `50056638505`.
- `aa/main` unchanged at `7f965a56673b7b967e66d7383a2ede9c54f8d722`; ten production blockers open; 49 TEST-only acceptances.
