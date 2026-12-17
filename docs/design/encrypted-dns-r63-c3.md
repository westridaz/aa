# R6.3 C3 — adoption of an existing Unbound

Status: **IMPLEMENTED, NOT QUALIFIED.** The code and its unit/integration/e2e tests are complete and passing locally and in the last full CI (run 49964112503, head 9164c5d3: 8/8 jobs green). The qualification steps below could not be completed because the GitHub Actions budget is exhausted ("The job was not started because an Actions budget is preventing further use", runs 49966213752 and 49966437866). Nothing was worked around. C3 must not be treated as a qualified candidate until the open items in section 6 are closed.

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
| Go (`unboundadopt` / `server`, `go test -json`) | — | 27 / 22 passing (15 adoption unit tests + golden contract test + 3 new server tests are the C3 additions) |
| Acceptance self-test | 31 | 31 |

Backend tests use the real `AgentClient` over `httpx.MockTransport` and load agent-generated golden JSON (`agent/internal/unboundadopt/testdata`), to avoid a repeat of the C2 fake-contract bug.

## 3. Real-daemon live tests

Build-tagged `unboundlive` tests (`agent/internal/unboundadopt/live_test.go`), workflow `c3-unbound-adopt-live.yml` (`native` on ubuntu-22.04/24.04; `qemu` with five guests and a real reboot). **Result: not obtained.** Runs 49964112611, 49965077073, 49965607478 failed on fixture defects (trust anchor, DoT `interface@port`), both since fixed. The run after the last fix never started (budget). So: real discovery on a real Unbound was observed working (state `discovered_unmanaged`, 4 listeners); adoption, rollback, reboot persistence on real daemons are **unproven**.

## 4. Disclosures

Modified historical tests (all for the new capability/routes, no weakening): `agent/internal/server/server_test.go` capability list (now 7 entries); `backend/tests/test_c1_unbound.py::test_no_route_can_change_unbound_configuration` (five adopt routes allowed, `/adopt` removed from POST-tail check); `frontend/src/utils/unbound.test.js` (state-label keys, reserved-states comment).

Limitations and deviations:
- Backups are root-only (0600 in a 0700 dir) tar.gz with manifest, **not encrypted** (the proposal said encrypted).
- The live failed-verification test uses an injected fault, not a real one.
- amd64 only; DNSSEC probes need outbound DNS; the option set is reload-only by design.
- The reconcile harness (real manager → real agent → real Unbound) has **no adoption phases**; the workflow has no `reconcile` job.
- `release/AGENT_COMMIT` still points at `9ca0b3b8…`; the image build fails until an agent impl commit + stamp commit are made. Expected, not fixed.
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

## 6. Open items before C3 can be called qualified

1. Actions budget must be raised or reset (operator decision) — everything below needs CI minutes.
2. Re-dispatch `native`, then `qemu`; fix whatever real Unbound shows.
3. Optionally add reconcile adoption phases.
4. Agent impl commit + `release/AGENT_COMMIT` stamp commit; non-skip qualification head; full CI, image build, release-security (expect FIXABLE 0, UNREVIEWED 0, BLOCKERS 0, ACCEPTED FOR TEST ONLY 49).
5. Record head, agent version, SHA-256s, image digest and run ids here.
