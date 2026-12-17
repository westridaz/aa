# R6.3 C3 — adoption of an existing Unbound

Status: **QUALIFIED C3 CANDIDATE, second revision (disposable-host qualification only).** It answers the review of the first candidate: hash-only rollback record (section 8), real manager → real agent → real Unbound adoption tests (section 3), TEST-DNS runbook with ports 5335/8535 (section 5). Operator testing on TEST-DNS is limited to Part A of the runbook (read-only discovery and observe-only adoption) until the operator accepts section 8. All ten formal release blockers stay open.

## 1. What C3 does

Two levels only, never a full takeover:

- **observe** — writes nothing on the host; the agent keeps one record.
- **fragment** — the agent owns exactly one file, `/etc/unbound/unbound.conf.d/zz-adguard-admin-adopted.conf` (mode 0644, marker header). It may hold only allow-listed, reload-safe, single-valued options: msg-cache-size, rrset-cache-size, prefetch, prefetch-key, qname-minimisation, harden-glue, harden-dnssec-stripped, hide-identity, hide-version, cache-min-ttl, cache-max-ttl, verbosity.

Flow: read-only discovery → preview (exact option table and diff, nothing written outside a throwaway stage dir) → approval bound to the preview hash (which covers level, observed-config hash, operator-file hash, options, refusals) → fresh re-plan at apply; any host change gives 409 (stale) → verified backup → atomic fragment write → `unbound-checkconf` → `systemctl reload unbound` (never restart) → counted verification window (PID and ActiveEnter unchanged, listeners, DoT certificate, effective options, DNSSEC probes no worse) → automatic restore of last-known-good on any failure. Status never repairs; it reports `drifted`, `host_changed`, `unavailable`. Rollback restores last-known-good; release stops managing (optionally removing the fragment).

Refused before any write: invalid config, load balancer, C2-managed host, foreign fragment, fragment path not covered by an include, restart-needing/listener/cert/access-control/multi-valued options, and any option where a later setting would win over the fragment (proved with `unbound-checkconf -o`). A conflicting value needs an explicit per-option override.

Not touched: operator files (byte-for-byte), IPv4/IPv6 listeners, DNSSEC, recursion, the local DoT config and certificates, AdGuard upstreams. Adoption and a C2 install intent are mutually exclusive.

Interfaces: agent `GET /v1/unbound/adopt`, `POST /v1/unbound/adopt/{preview,apply,rollback,release}` (mTLS, capability `resolver.unbound.adopt.v1`); manager routes under `/api/servers/{id}/unbound/adopt` (admin-only POSTs, audited without config text); UI panel `UnboundAdopt.vue` with Dutch strings.

## 2. Test evidence and counts

Baseline 2,372 events (operator count from CI logs: 1,349 backend, 834 Go, 71 frontend unit, 87 browser e2e, 31 acceptance self-tests). No test was removed. Additions since: backend +3 (`test_c3_unbound_adopt.py` now 45: timeout reconciliation, unconfirmed outcome, refused connection); Go +8 in `unboundadopt` (key never copied, recovery from the record alone, own-fragment rollback with differences reported, change-induced operator edit caught, daemon state not an operator file, transient `reloading`, probe retry, cold resolver); frontend and e2e counts unchanged. CI's agent test job shows 840 `--- PASS` lines for the Go suite by my count; my method may differ from yours, so please reconcile the exact total from the CI logs of run `50063581281`.

Backend tests use the real `AgentClient` over `httpx.MockTransport` and agent-generated goldens, and **in addition** the real-stack harness of section 3.

## 3. Real-daemon tests

**Live agent tests** (build-tagged `unboundlive`; runs `50056638505`): real package-installed Unbound configured as an operator would, real discovery, adoption, rollback, injected-fault rollback, conflict refusal and QEMU reboot persistence, on ubuntu 22.04 and 24.04 runner VMs and ubuntu 22.04, 24.04, 26.04, debian 12 and 13 guests. The live test also scans the agent's state directory for key material (the fixture has real private keys).

**Real manager → real agent → real Unbound** (`docs/design/live-test/reconcile/recon_live.py`, scenario `adopt`, job `reconcile` of `c3-unbound-adopt-live.yml`): the manager's real FastAPI app, database and PKI, driven in-process, talks over real mutual TLS to the real agent binary under systemd, which adopts an Unbound the operator installed by hand (plain DNS 5335, DoT 8535, real certificate and key). It covers discovery, observe-only adoption and release, conflict refusal, a stale approval rejected on the real wire (HTTP 409), fragment adoption with a real reload, the operator's PID, start time, files, DoT certificate serial and listeners unchanged, no key material in the agent state, drift reported and not repaired by the manager's reconcile hook, rollback, release with removal, re-adoption, and (QEMU) a real reboot with the new manager process recovering the adoption from its database. All 17 jobs of run `50056638505` passed (2 + 5 live, 2 + 5 reconcile, plus build).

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
