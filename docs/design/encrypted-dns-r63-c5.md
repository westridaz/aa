# R6.3 C5: AdGuard Home upstream integration

Status: implemented on the manager only. Qualified by the automated suites and CI (section 9). **Not** accepted live against a real AdGuard Home and a real Unbound; that step has not been run.

## 1. Scope (from the approved roadmap)

C5 is "Upstream integration (AdGuard Home to Unbound)" in `r63-consolidated-roadmap.md`. There is no separate C5 acceptance-criteria document. The scope comes from `r63-managed-unbound-proposal.md` sections 9, 15 and 19, and the acceptance criteria below are **derived** from them; they are not a pre-approved checklist.

Derived criteria:

| # | Criterion | Where met |
|---|---|---|
| 1 | Mode `off` (default), `add`, `replace`; nothing changes unless the operator asks | `unbound_upstream.py`; tests "default is off", "view writes nothing" |
| 2 | `add` appends `127.0.0.1:PORT` (and `[::1]:PORT` only where seen) after a preview | tests "add appends one tagged entry", "ipv6 only where seen" |
| 3 | `replace` only with an explicit confirmation, shows full before/after, records the previous list | tests "replace needs confirmation", "replace then restore" |
| 4 | The managed entry is identifiable and removed exactly; operator entries are never edited or taken over | tests "operator entry equal to the target is not taken over", "restore removes only our entry" |
| 5 | Withdrawal restores the previous list and keeps later operator edits | tests "restore keeps edits ..." (after add and after replace) |
| 6 | Configure the upstream only after Unbound is verified ready; re-proved at apply | tests "unverified managed Unbound is never ready", "readiness is proved again at apply time" |
| 7 | If Unbound later fails, report it; never change AdGuard's upstreams silently; failover is not implied | test "when Unbound fails later ... changes nothing" |
| 8 | Configuration validity, process, DNS resolution and DNSSEC reported separately | view `readiness`, UI rows |
| 9 | AdGuard to Unbound to AdGuard loops detected | section 4 (partial, see limits) |
| 10 | Loopback only; plain DNS on 5335 does not depend on C6 | targets are loopback plain UDP and TCP only |
| 11 | TEST-DNS adoption stays `off` unless the operator chooses | default `off`; nothing runs automatically |

## 2. Design

- State lives in a new nullable `UnboundConfig.upstream` JSON column (added to older databases by the existing migration dict). Nothing is stored until a preview is requested.
- Routes under `/api/servers/{id}/unbound/upstream`: `GET`, `POST /preview`, `POST /preview/cancel`, `POST /apply`. Writes are admin-only and audited (`unbound.upstream.*`). Refusals map to HTTP 409.
- A preview is hash-bound (sha256 of the canonical request, AdGuard's list at that moment, entries, confirmations). Apply needs that hash, a preview under 30 minutes old, readiness proved again now, and AdGuard's list unchanged since the preview.
- Before writing, AdGuard Home is asked to test the new upstream (`/control/test_upstream_dns`); anything but "OK" refuses with no write. The write sends only `upstream_dns`. The list is read back; on a mismatch the previous list is written back and the failure reported.
- Refused outright: load balancers, disabled servers, servers where the manager already owns the whole upstream list (`manage_upstreams`; a sync would overwrite the change), servers with no usable Unbound.
- No agent change. The agent tree and `release/AGENT_COMMIT` are untouched, so no agent requalification applies.
- UI: a card on the Resolver tab, Management section (`UnboundUpstream.vue`), with readiness facts shown separately, the current AdGuard list, the preview as before/after, the two acknowledgements, apply, discard and history. English and Dutch.

## 3. Readiness gate

- Managed (C2-installed) Unbound: install phase `ready`, and a verification that is fresh (at most 300 s), `ready`, `dns_checked` and not unsafe.
- Non-managed Unbound: all five discovery checks must be `pass` and fresh. Discovery sends no DNS queries, so `dns_resolution` and `dnssec_validation` are always `not_checked`. **In practice, adopted, observed and discovered-unmanaged hosts are refused**, with the reason shown. C5 effectively supports managed Unbound. This is a deliberate fail-closed result, not a bug.

## 4. Limits stated plainly

- **Loops are only partly detectable.** The manager sees AdGuard's own listener and any visible `forward*` keys in Unbound's effective configuration, and refuses on either. It cannot see Unbound's forward-zones. The operator must therefore confirm that Unbound does not forward back to AdGuard Home; that confirmation is part of the hashed preview. It is an attestation, not a proof.
- **No failover.** If Unbound fails after integration, the view reports it; nothing is changed. A DNS outage in that state is possible and is the operator's to resolve (restore, or fix Unbound).
- Per-domain rules in AdGuard's list are plain strings to the manager; `replace` removes them (with a warning) and `restore` returns them.
- AdGuard's own upstream test proves that AdGuard Home could resolve through the entry at that moment. It does not prove DNSSEC validation through that path.
- Bootstrap, private-upstream and other AdGuard DNS settings are never read for change and never written.

## 5. Tests

`backend/tests/test_c5_unbound_upstream.py`: 40 tests with a fake AdGuard Home (in memory, recording every write) against the real module, routes and database. Mutation check performed locally: with the apply-time readiness re-check and the list-changed-since-preview check disabled, exactly the two tests that target them fail; the code was then restored.

Modified historical assertion (disclosed): `test_no_route_can_change_unbound_configuration` in `test_c1_unbound.py` asserts an exact route set. The four C5 routes were added to that set, as was done for C2, C3, C4 and C4-R1, with a comment. The assertion remains an exact-set check.

Frontend: 2 new unit tests (88 to 90) for the pure helpers.

## 6. What C5 does not prove

- No real AdGuard Home was driven. `test_upstream_dns`'s response format and `set_dns_config` behaviour against a real AdGuard Home are assumptions taken from the existing client and AdGuard's API, not observed here.
- No real Unbound was queried through AdGuard Home.
- No browser e2e covers the new card; it is verified by unit tests of its helpers and a production build only (section 9 states the e2e baseline result).
- Nothing was run on TEST-DNS, TEST-LB, TEST-UNBOUND, CLEAN-DNS, CLEAN-LB or NPMplus.

## 7. Evidence retained from C4 (unchanged)

- C4-R1-S1 candidate `9d7be7e8f612a51c57684079abf8b3c4f95f7a2c`, image `ghcr.io/westridaz/aa@sha256:beee9a1bce9eca56765fb4523c9f9a6fb61fee0894cf5c844ac4a6a2682eb24f`.
- B1: 14 of 14 reconcile jobs (C3 run `50501954238`, C2 run `50501955961`), 2,828 live assertions, separate from the 2,524 regression events.
- KMS Part A (operator-reported): 12/12 isolation, 22/22 backup acceptance, all five virtual-table spellings refused, checksum mismatch refused, wrong Fernet key refused, virtual-table refusal before the Fernet check, marker and safety-copy count preserved.
- **The successful KMS Part A acceptance used the ChatGPT-corrected Part A operator bundle, not the original operator scripts committed under `docs/design/live-test/c4-r1-s1-test/`.**
- Deferred B2: real-agent evidence is missing for findings 2, 6 (cancel), 7, 8 and 9; findings 3 and 4 were never viewed on a real screen; only the `none`-mode Compose file ran on KMS. No further C4 testing cycle was run for C5.

## 8. Security and release status (unchanged)

All ten production blockers remain open. `docs/release/finding-register.json` is not modified; the 49 TEST-only acceptances stand; CVE-2026-91094 and CVE-2026-119586 still expire 2027-01-15; CVE-2026-154739 and CVE-2026-154740 are unreviewed, not accepted, not waived; the release-security gate still fails. Production stays blocked; nothing is merged to `main`, deployed or activated. C6 to C8 are not started.

## 9. Qualification results

Implementation commits on `aa` branch `testing/c5-upstream`: `028ecef` (backend), `c2e9b0e` (frontend), `655b05feb55040882fcda1b073c53fb8146c46a1` (documentation; the head CI ran on). Parent: `701248275f507dc443fe5fe76081838e6d5c5bc4`.

Local before push: backend 1,450 passed, ruff clean, unit 90, browser e2e 113 of 113 (run against this worktree's build).

| Run | Workflow | Result |
|---|---|---|
| `50507606103` | CI | success, 8 of 8 jobs (frontend build, agent build amd64/arm64/arm, backend tests, real AdGuard Home integration, browser e2e, agent tests) |
| `50507606142` | Build and publish image | success; image `ghcr.io/westridaz/aa@sha256:a972d9e92cce0277afeb2dea24a6b93b39ab17165892c4d3568893a61782e893` |
| `50507606092` | Release security assessment | **failure, as expected**: FIXABLE 0, UNREVIEWED 2 (CVE-2026-154739, CVE-2026-154740, libsqlite3-0 3.46.1-7+deb13u2, no fix), RELEASE BLOCKERS 0 |

Counts read from the CI logs: backend 1,450 passed, unit 90, browser e2e 113, Go 882 (`--- PASS` lines in the agent tests job, 0 `--- FAIL`). The "real AdGuard Home integration" CI job is an existing job; it was not extended for C5, so the upstream flow has not run against a real AdGuard Home there either.

Regression accounting: the 2,524 baseline events (1,410 backend, 882 Go, 88 unit, 113 e2e, 31 self-tests) all still pass; the 31 self-tests were not re-counted in this run's logs. Added by C5: 40 backend and 2 unit tests, so 1,450 backend and 90 unit. The earlier 2,505-plus-19 reconciliation is unchanged.

The C2 and C3 live reconcile workflows were not re-dispatched: C5 changes no agent code, no installation, adoption or configuration path.

Release-security is not green, the register is unchanged, and no gate was bypassed.
