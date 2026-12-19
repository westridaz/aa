# R6.3 C5: AdGuard Home upstream integration

Status: implemented (manager and a read-only agent endpoint), corrected once in C5-R1. Qualified by the automated suites and CI (section 10). **Not** accepted live against a real AdGuard Home, a real agent and a real Unbound; the plan for that single focused run is `live-test/c5-upstream/ACCEPTANCE-PLAN.md`, and it has not been executed.

## 1. Scope (from the approved roadmap)

C5 is "Upstream integration (AdGuard Home to Unbound)" in `r63-consolidated-roadmap.md`. There is no separate C5 acceptance-criteria document. The scope comes from `r63-managed-unbound-proposal.md` sections 9, 15 and 19, and the criteria below are **derived** from them; they are not a pre-approved checklist.

| # | Criterion | Where met |
|---|---|---|
| 1 | Mode `off` (default), `add`, `replace`; nothing changes unless the operator asks | `unbound_upstream.py` |
| 2 | `add` appends `127.0.0.1:PORT` (and `[::1]:PORT` only where the host lists that socket) after a preview | preview, `evaluate_proof` |
| 3 | `replace` only with an explicit confirmation, shows full before/after, records the previous list | preview body, `previous_after` |
| 4 | The managed entry is identifiable and removed exactly; operator entries are never edited or taken over | clash refusal, `_build_restore` |
| 5 | Withdrawal restores the previous list and keeps later operator edits, across add, replace and restore | `_build_restore`, `previous_after` |
| 6 | Configure the upstream only after Unbound is proved ready, proved again at apply | `fetch_proof`, `evaluate_proof` (section 3) |
| 7 | If Unbound later fails, report it; never change AdGuard's upstreams silently; failover is not implied | `view` observations |
| 8 | Configuration validity, process, DNS resolution and DNSSEC reported separately and never merged | the agent's per-check report, judged check by check |
| 9 | AdGuard to Unbound to AdGuard loops detected | forward-zone evidence (section 4) |
| 10 | Loopback only; plain DNS on 5335 does not depend on C6 | targets are loopback; no certificate is involved |
| 11 | TEST-DNS adoption stays `off` unless the operator chooses | default `off`; a non-managed Unbound is refused outright |

## 2. Design

- State lives in the nullable `UnboundConfig.upstream` JSON column. Nothing is stored until a preview is requested.
- Routes under `/api/servers/{id}/unbound/upstream`: `GET`, `POST /preview`, `POST /preview/cancel`, `POST /apply`. Writes are admin-only and audited (`unbound.upstream.*`). Refusals map to HTTP 409.
- A preview is hash-bound (sha256 of the canonical request, AdGuard's list at that moment, the entries, the confirmation, the previous list that a later restore would use, and the SHA-256 of the Unbound configuration the proof was made from).
- The whole document is changed only by **compare-and-set** on the row's `updated_at`. Preview, cancel and apply that race cannot both win; the loser changes nothing.
- An apply first takes the preview (the claim also records the operation), so a cancel or a second apply that arrives later finds nothing to act on.
- Refused outright: load balancers, disabled servers, servers where the manager already owns the upstream list (`manage_upstreams`), servers with no Unbound, **an Unbound the manager did not install** (it cannot be proved fresh from the host), and an agent that does not list `resolver.unbound.upstream_proof.v1`.
- No change is ever made on a cached report. The page shows the host's last report for orientation only.

## 3. Readiness is proved fresh (C5-R1 finding 1)

The previous version judged a cached report. It now asks the host, at preview and again at apply, through a new read-only agent endpoint `GET /v1/unbound/upstream-proof` (capability `resolver.unbound.upstream_proof.v1`; no input, no query string, one Unbound action at a time, 429 otherwise, 409 when there is no ready managed installation). The agent runs the installation's own `Verify` with the network checks **on, now**: package, `unbound-checkconf` validity, the service state, the sockets actually bound (`ss`), no port 53, no non-loopback listener, trust anchor, a real recursive answer, a DNSSEC-signed name that must validate and a bogus name that must fail. It also lists Unbound's actual listeners.

The manager requires, by name, that `config_valid`, `process_running`, `sockets_expected`, `no_port53`, `no_external_listener`, `trust_anchor`, `resolution`, `dnssec_valid` and `dnssec_bogus` all `passed`, that no other non-advisory check failed, that `ready` and `dns_checked` are true, that nothing is reported unsafe, that the proof's clock is within five minutes of the manager's, and that the chosen port is a **tcp and udp socket on 127.0.0.1** (and `[::1]` if asked) in the sockets list the host just reported. A missing, malformed or failing answer refuses; there is no fallback to a cached report. At apply the proof must also describe the **same configuration** (its SHA-256) as the preview, or the apply is Stale.

## 4. Loop prevention rests on evidence (C5-R1 finding 2)

The previous version could not see Unbound's forward-zones and relied on an operator acknowledgement. That acknowledgement is **removed**. The same agent endpoint reads every file of Unbound's include graph (bounded, inside `/etc/unbound`, no key material) with discovery's existing reader and lists each `forward-zone` and `stub-zone` with its addresses and host names, and counts `auth-zone` and `view` clauses. The manager refuses when:

- the evidence is not complete (a file listed but not read, an include that was not followed or does not exist, a relative include, a file too large or with key material, an invalid configuration, no answer);
- a zone target is **a host name** (where it leads cannot be proved) or an address that cannot be read;
- a target is loopback or unspecified on AdGuard Home's own DNS port, or equals the (address, DNS port) of **any server of the fleet** (the host of its URL or its agent address);
- the configuration uses `view:` clauses.

A forward to an ordinary resolver is allowed and shown in the preview (kind, zone, targets, verdict).

Limits that remain, stated plainly: a target that reaches an AdGuard Home through an address the manager does not know (a VIP, NAT, a name behind DNS, another site) is not recognised; `auth-zone` clauses are counted but not interpreted; the files are read once per proof, so a configuration changed in the seconds between the proof and the write is covered only by the configuration hash comparison at apply, not by anything at the moment of the write.

## 5. Operation record and failure handling (C5-R1 findings 3 and 4)

Before AdGuard Home is touched, the apply commits an operation record (`started`) that holds the id, action, before and after lists and entries. Immediately before the write it commits `writing`. The write is sent **once**.

- A timeout, a lost answer or any error from the write makes the operation `ambiguous` and the manager **reads** AdGuard Home: the list equal to the intended one is `applied`; equal to the previous one is `failed` (the write did not take effect); anything else is `diverged` and is left as it is. Nothing is sent again.
- If AdGuard Home cannot be read, the operation stays open, new changes wait, and the periodic pass after each agent reconcile (and every view, preview and apply) settles it by reading. A manager restart in the middle is the same case; an operation younger than 120 s is treated as possibly still running and is not touched.
- The read-back is classified the same way. **There is no automatic rollback**: the previous list is never written back over whatever is there now. A list that keeps our entries but is not exactly the intended list is `applied_unverified` and shown as such.
- The list is read again immediately before the write; a change since the preview is Stale. AdGuard Home has no compare-and-set API, so an edit that lands in the few milliseconds between that read and the write, or between the write and the read-back, cannot be prevented or detected beforehand; the read-back shows it afterwards.
- AdGuard Home must answer `OK` **by name for every endpoint that is added** (a missing key, an empty answer, a non-object or any other value refuses); `upstream_dns_file` makes every action, including a restore, refuse because the list would not be the one AdGuard Home uses.

## 6. Withdrawal and edits (C5-R1 finding 5)

A restore needs neither a ready Unbound nor an Unbound nor an enabled server and never asks the host. It is refused only when the manager now owns the whole upstream list (`manage_upstreams`), because the next sync would replace it. It keeps edits made since: after an add the operator's later entries stay; after a replace the removed entries come back around whatever was added since; edits made between an add and a later replace are folded into the kept list, so a restore after that returns them too. When the operator already removed our entry, a restore only clears the record and writes nothing.

## 7. The agent change

`agent/` changed, so the agent tree changed: implementation commit `170cc688aec2200f494bb1888de9f80bf985300f`, stamped by `release/AGENT_COMMIT` in `efdff25`. Added: `roles/unbound/probe.go` (`Role.Probe`), `unbounddisc/zones.go` (`Zones`; discovery's reader gains an optional file callback and a `light` mode, discovery's own output is unchanged), the route, the capability constant and listing. Modified historical assertion: `server_test.go` lists nine capabilities instead of eight. The agent endpoint takes the Unbound lock, so it cannot run beside a configuration change.

## 8. Tests

- Backend `tests/test_c5_unbound_upstream.py`: 90 test events (the module was rewritten; see the accounting in section 10).
- Agent: 7 zone-parser tests (clauses, comments, `#name` inside a value, every "not read" cause making evidence incomplete, invalid configuration, hash change with no write), 3 probe tests (fresh run with network checks and no mutating command, refusal without an installation, sees a failure newer than the last cached report), 2 route tests.
- Frontend unit: helpers for modes, request, action gating and operation states.
- Browser e2e `unbound-upstream.e2e.mjs`: 16 tests against a synthetic AdGuard Home and a synthetic mutual-TLS agent signed by the manager's own CA (so the manager really calls them): permissions (a viewer has no control and the API answers 403), preview, confirmation, cancel, apply, restore, five preview refusals, an approval-time refusal, a failing upstream test, a lost answer that landed, a write that did not land, an unsettled outcome that blocks changes and is settled by a later read, Unbound failing then withdrawal, an operator edit kept, the two refusals without a form, language and phone width in both themes.
- Mutation checks performed locally: with the apply-time configuration-hash comparison, the pre-write re-read, the `writing` record, the completeness requirement and the own-listener rule each disabled in turn, exactly the tests aimed at them failed; the code was restored after each.

Modified historical assertions (disclosed): `test_no_route_can_change_unbound_configuration` (C1) lists the four C5 routes (unchanged since C5); agent `server_test.go` capability list (C5-R1).

## 9. What C5 does not prove

- No real AdGuard Home was driven; `test_upstream_dns` and `dns_config` behaviour, and whether a real AdGuard Home normalises or reorders a written list, are assumptions until the live run.
- No real agent served the proof and no real Unbound was queried. The Go tests use scripted hosts. In particular `unbound-checkconf` and the real `ss` output were not exercised by the new endpoint.
- The browser test uses synthetic hosts; its screenshots are labelled synthetic.
- The comment rule of the zone parser (a `#` starts a comment only at the start of a word) follows the documented `forward-addr` syntax and the discovery reader, and has not been checked against Unbound's lexer here.
- Nothing was run on TEST-DNS, TEST-LB, TEST-UNBOUND, CLEAN-DNS, CLEAN-LB or NPMplus.

## 10. Qualification

See section 11 for the run records. Accounting of the regression events: the previous checkpoint's 2,566 events were backend 1,450, unit 90, browser e2e 113, Go 882 and 31 acceptance self-tests. Of the backend 1,450, 1,410 are not C5 tests and all still pass. The 40 events of the first C5 test module were **replaced** by the 90 of the rewritten module because their premises changed (an operator acknowledgement, readiness from a cached or discovery report, the acceptance of a non-managed Unbound, rolling back by writing the previous list over AdGuard Home); the intents that survive are covered under new names. The 2 unit tests of C5 were replaced by 4. The 113 browser tests all still pass. Totals are in section 11.

## 11. Retained evidence, security status

- C4-R1-S1 candidate `9d7be7e8f612a51c57684079abf8b3c4f95f7a2c`, image `ghcr.io/westridaz/aa@sha256:beee9a1bce9eca56765fb4523c9f9a6fb61fee0894cf5c844ac4a6a2682eb24f`; B1: 14 of 14 reconcile jobs (C3 run `50501954238`, C2 run `50501955961`), 2,828 live assertions; KMS Part A (operator-reported) 12/12 isolation and 22/22 backup acceptance. **The successful KMS Part A acceptance used the ChatGPT-corrected Part A operator bundle, not the original operator scripts committed under `docs/design/live-test/c4-r1-s1-test/`.** Deferred B2 gaps are unchanged. No further C4 testing cycle was run.
- First C5 checkpoint: head `655b05feb55040882fcda1b073c53fb8146c46a1`, CI run `50507606103` 8 of 8, image run `50507606142`, release-security run `50507606092` failed on CVE-2026-154739 and CVE-2026-154740 as expected. Documentation commit `73f38c6186eb64b23cd3bb29fae4f6551ce9f56b`.
- All ten production blockers remain open. `docs/release/finding-register.json` is not modified. The 49 TEST-only acceptances stand; CVE-2026-91094 and CVE-2026-119586 still expire 2027-01-15; CVE-2026-154739 and CVE-2026-154740 are unreviewed, not accepted, not waived; the release-security gate fails. Production stays blocked; nothing is merged to `main`, deployed or activated. C6 to C8 are not started.

### C5-R1 run records

Branch `aa/testing/c5-r1`, head `94cb8e57873d6693cd6c8a3ea71aae0d5a6872e5` (commits: agent `170cc688aec2200f494bb1888de9f80bf985300f` and its stamp `efdff25`, both `[skip ci]`; manager `873e105`; frontend and e2e `5020cb8`; documentation `94cb8e5`, the head that ran CI). Counts are read from the job logs.

| Run | Id | Result |
|---|---|---|
| CI | `50515924217` | success, 8 of 8 jobs |
| Build and publish image | `50515924192` | success; image `ghcr.io/westridaz/aa@sha256:1473552496c94ef31eb30096d660e7f513feecb737ae610ef2a097420a773c34`; the build stamp read from `release/AGENT_COMMIT` was `170cc688aec2200f494bb1888de9f80bf985300f` and the workflow accepted it |
| Release security assessment | `50515924211` | failure, as expected: FIXABLE 0, UNREVIEWED 2 (CVE-2026-154739, CVE-2026-154740), RELEASE BLOCKERS 0 |

CI job counts: backend 1,500 passed; frontend unit 92 pass, 0 fail; browser e2e 129 pass, 0 fail; Go 898 `--- PASS` lines and 0 `--- FAIL` (the earlier 882 was counted from the same kind of log); real AdGuard Home integration job success; the three agent builds (amd64, arm64, arm) success. Acceptance self-tests (31) were not changed and were not re-counted separately in this run. Regression events: 2,566 before, minus the 40 replaced C5 events and the 2 replaced C5 unit tests, plus the 90, 4 and 16 new e2e events and the new Go tests; the unchanged part (backend 1,410, unit 88, e2e 113, Go 882, self-tests 31) all passes.

Disclosures about the work: the local browser e2e needed four runs. The first two failures were wrong expectations in the new tests (the IPv6 case and a locator that matched more than the preview), the next two were wrong proof counts that assumed a refused preview does not ask the host (it does, once), and the last two were reading the card before its first answer had arrived. All were fixed in the tests; the card was not changed to make them pass. One earlier single local run of a Go server test failed with HTTP 429 and passed on three reruns; the cause was not investigated, the CI Go run shows no failure.
