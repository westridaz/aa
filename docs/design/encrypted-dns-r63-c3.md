# R6.3 C3 — adoption of an existing Unbound

Status: **QUALIFIED C3 CANDIDATE (disposable-host qualification only).** C3 is not live-accepted on TEST-DNS and is not production qualification; all ten formal release blockers stay open. Section 5 is the live acceptance runbook for the operator.

## 1. What C3 does

Two levels only, never a full takeover:

- **observe** — writes nothing on the host; the agent keeps one record.
- **fragment** — the agent owns exactly one file, `/etc/unbound/unbound.conf.d/zz-adguard-admin-adopted.conf` (mode 0644, marker header). It may hold only allow-listed, reload-safe, single-valued options: msg-cache-size, rrset-cache-size, prefetch, prefetch-key, qname-minimisation, harden-glue, harden-dnssec-stripped, hide-identity, hide-version, cache-min-ttl, cache-max-ttl, verbosity.

Flow: read-only discovery → preview (exact option table and diff, nothing written outside a throwaway stage dir) → approval bound to the preview hash (which covers level, observed-config hash, operator-file hash, options, refusals) → fresh re-plan at apply; any host change gives 409 (stale) → verified backup → atomic fragment write → `unbound-checkconf` → `systemctl reload unbound` (never restart) → counted verification window (PID and ActiveEnter unchanged, listeners, DoT certificate, effective options, DNSSEC probes no worse) → automatic restore of last-known-good on any failure. Status never repairs; it reports `drifted`, `host_changed`, `unavailable`. Rollback restores last-known-good; release stops managing (optionally removing the fragment).

Refused before any write: invalid config, load balancer, C2-managed host, foreign fragment, fragment path not covered by an include, restart-needing/listener/cert/access-control/multi-valued options, and any option where a later setting would win over the fragment (proved with `unbound-checkconf -o`). A conflicting value needs an explicit per-option override.

Not touched: operator files (byte-for-byte), IPv4/IPv6 listeners, DNSSEC, recursion, the local DoT config and certificates, AdGuard upstreams. Adoption and a C2 install intent are mutually exclusive.

Interfaces: agent `GET /v1/unbound/adopt`, `POST /v1/unbound/adopt/{preview,apply,rollback,release}` (mTLS, capability `resolver.unbound.adopt.v1`); manager routes under `/api/servers/{id}/unbound/adopt` (admin-only POSTs, audited without config text); UI panel `UnboundAdopt.vue` with Dutch strings.

## 2. Test evidence and counts

Baseline 2,286 preserved; no test removed.

| Suite | Before | Now |
|---|---|---|
| Backend | 1,307 | 1,349 (+42 in `test_c3_unbound_adopt.py`) |
| Frontend unit | 67 | 71 |
| Local e2e | 79 | 87 (+8) |
| Go (`unboundadopt` / `server`, `go test -json`, before the two live-found fixes) | — | 27 / 22 passing; the two fixes add 2 unit tests to `unboundadopt` (29) |
| Acceptance self-test | 31 | 31 |

Backend tests use the real `AgentClient` over `httpx.MockTransport` and load agent-generated golden JSON (`agent/internal/unboundadopt/testdata`), to avoid a repeat of the C2 fake-contract bug.

## 3. Real-daemon live tests (run `49993325433`, agent tree of `d42be9ca`)

Build-tagged `unboundlive` tests with a real package-installed Unbound configured as an operator would (own listeners, DoT on 8853 with a real certificate, DNSSEC), real discovery, real adoption, `openssl s_client` for the DoT serial. **All 7 jobs passed:** ubuntu-22.04 and 24.04 runner VMs (real systemd), and QEMU guests (own kernel and systemd) for ubuntu 22.04, 24.04, 26.04, debian 12 and 13, each with a real reboot (`TestLiveAdoptForReboot` then `TestLiveAdoptAfterReboot`). The tests prove: operator files byte-identical, PID/ActiveEnter unchanged across the reload, listeners and DoT certificate serial unchanged, DNSSEC probes unchanged, refusal of a conflicting later setting before any write, and rollback after a failed verification.

Defects the real daemons found (fixed, each with a unit test): (1) systemd 249 reports `reloading` briefly after `systemctl reload`; verification treated it as a service change and rolled back a good adoption. (2) One probe could time out on a cold cache on slow guests; unanswered probes are now asked again up to three times (changed rcode or lost AD bit is never retried). Earlier failed runs (49964112611, 49965077073, 49965607478, 49990448468) were fixture defects or these two defects; a run stopped for the Actions budget (49966213752, 49966437866) was re-run once the budget returned.

## 4. Disclosures

Modified historical tests (all for the new capability/routes, no weakening): `agent/internal/server/server_test.go` capability list (now 7 entries); `backend/tests/test_c1_unbound.py::test_no_route_can_change_unbound_configuration` (five adopt routes allowed, `/adopt` removed from POST-tail check); `frontend/src/utils/unbound.test.js` (state-label keys, reserved-states comment).

Limitations and deviations:
- Backups are root-only (0600 in a 0700 dir) tar.gz with manifest, **not encrypted** (the proposal said encrypted).
- The live failed-verification test uses an injected fault (a failing query), not a real daemon fault; rollback is real, the trigger is injected.
- QEMU guests are amd64 on GitHub runners; reboot persistence is proven for the adopted state and fragment, not for TEST-DNS itself.
- amd64 only; DNSSEC probes need outbound DNS; the option set is reload-only by design.
- The reconcile harness (real manager → real agent → real Unbound) has **no adoption phases**; the workflow has no `reconcile` job.
- All ten encrypted-DNS release blockers remain open; all 49 TEST-only acceptances and both 2027-01-15 expiries are unchanged; no new acceptances. `aa/main` is still `7f965a56…`.

## 5. Live acceptance runbook for TEST-DNS (to run only after qualification)

Operator-run; Claude does not touch TEST-DNS. Record every "before" value first.

1. **Before**: `systemctl show unbound -p MainPID -p ActiveEnterTimestamp`; `ss -lntup | grep unbound`; `sha256sum` of every file under `/etc/unbound/` (keep the list); DoT cert serial/fingerprint via `openssl s_client -connect 127.0.0.1:8853`; `dig +dnssec cloudflare.com @127.0.0.1` (expect `ad`) and `dig dnssec-failed.org @127.0.0.1` (expect SERVFAIL); AdGuard upstream list screenshot/export.
2. **Discovery** (read-only): confirm state `discovered_unmanaged`, listeners and DoT match step 1. Re-hash `/etc/unbound`: identical.
3. **Observe adoption** (level observe): apply; confirm nothing changed in step 1 values or file hashes; status shows `observed_only`.
4. **Preview fragment**: pick a harmless option (e.g. `prefetch: yes`). Read the diff; confirm conflicting or restart-needing options are refused; confirm nothing was written.
5. **Stale approval test**: after previewing, change the operator config by one comment on the host, then approve. Expect 409 stale and no write. Revert the comment, preview again.
6. **Fragment adoption**: approve; confirm backup exists (0600, root), fragment present with marker, `unbound-checkconf` OK, reload only: MainPID and ActiveEnterTimestamp unchanged, listeners, DoT cert and probes identical, operator-file hashes unchanged (fragment excluded).
7. **Drift**: edit the fragment by hand; status must say `drifted` and repair nothing. Restore it.
8. **Rollback**: roll back; fragment equals last-known-good, same safeguards pass.
9. **Release** (with and without fragment removal); AdGuard upstreams unchanged throughout. No restart is ever requested.
10. **Reboot** (separate operator approval): after a reboot, status still `adopted_fragment` or `observed_only` as left, resolver healthy.

Report each step's before/after values; keep operator-supplied and independently captured evidence separate.

## 6. Qualified candidate pins

- Qualification head (stamp commit): `9970ee4a84e022258954846a16ebf9580aa3ff93`; agent implementation commit `d42be9ca793e47a76dce9bf8b590644ac6fe3ef0`.
- Agent version `0.6.0-rc1-dev.7c13af2b6283`; SHA-256 linux/amd64 `d57683e7296ccdd7750fcc7935550aa32f07562b7ec163c0b7b469ff5b5e358d`, linux/arm `ba3668e9c469f44f472641fd2815978a708c3c73c5e3dc5375fef522427e9c8a`, linux/arm64 `557127379f648f88afd5c902377ac92a5ce1b25f813e9daf48b6efa8469a08b4`.
- Image `ghcr.io/westridaz/aa@sha256:2276f2e3f77c7d28b2f2d37e52698c1d3ea8c6de66939ee26fcd79be20cefc05`.
- Runs: CI `49996488537` (8/8 jobs), image `49996488559`, release-security `49996488482` (FIXABLE 0, UNREVIEWED 0, RELEASE BLOCKERS 0, ACCEPTED FOR TEST ONLY 49; expiries of CVE-2026-91094 and CVE-2026-119586 unchanged at 2027-01-15), live `49993325433`.
- `aa/main` unchanged at `7f965a56673b7b967e66d7383a2ede9c54f8d722`.

## 7. Not done

Reconcile-harness adoption phases (real manager → real agent binary → operator-installed Unbound) were not implemented; the manager↔agent contract is covered by agent-generated goldens plus the e2e suite, and the agent by the live tests. No TEST-DNS, TEST-LB, CLEAN-*, TEST-UNBOUND or NPMplus access occurred.
