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

Limits that remain, stated plainly: a target that reaches an AdGuard Home through an address the manager does not know (a VIP, NAT, a name behind DNS, another site) is not recognised; `auth-zone` clauses are counted but not interpreted; the files are read once per proof, so a configuration changed in the seconds between the proof and the write is covered only by the configuration hash comparison at apply, not by anything at the moment of the write. (C5-R2 adds three further refusals; see section 12.)

## 5. Operation record and failure handling (C5-R1 findings 3 and 4)

Before AdGuard Home is touched, the apply commits an operation record (`started`) that holds the id, action, before and after lists and entries. Immediately before the write it commits `writing`. The write is sent **once**.

- A timeout, a lost answer or any error from the write makes the operation `ambiguous` and the manager **reads** AdGuard Home: the list equal to the intended one is `applied`; anything else that is neither the previous nor the intended list is `diverged` and is left as it is. A list that is still the previous one is **not** proof that the write failed (C5-R2, section 12): the operation stays open. Nothing is sent again.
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


## 12. C5-R2: four narrowly scoped corrections

Starting point: the C5-R1 qualification head `f7494d05b3c755dc81d0816adf873af0141c766b` (CI 8 of 8; the independent review counts 2,650 regression events including the 31 acceptance self-tests).

### 12.1 Forwarding evidence fails closed (agent)

The agent endpoint `GET /v1/unbound/upstream-proof` now makes the evidence incomplete, never empty, in these cases. Agent implementation commit `4ea130d4ae5dd34c4002e043b820437bc0a9b18f`, stamped in `release/AGENT_COMMIT`.

- **Unsupported syntax.** The configuration is read as Unbound reads it, as a stream of tokens (a clause on one line, or a value on the line after its keyword, is valid and now parsed), not line by line. Refused: an option inside a `forward-zone`/`stub-zone` clause that is not understood, an option with no value, a stub option in a forward clause (and the reverse), a clause header with a value, an `include` inside a clause, text that is not part of any option, an unterminated quote, a clause without a name, a header spelled in another case. Also refused because they can route queries in ways no file shows: `control-enable: yes` (zones can be changed at run time and the managed install turns it off) and `module-config` naming `python` or `dynlib`.
- **Silently truncated lists.** More than 64 addresses or host names in one clause, a value longer than the kept length, more than 64 files, an include deeper than the limit, an unreadable file, and more issues than are listed each make the evidence incomplete. Before, the extra entries were dropped without a word.
- **On-disk versus active configuration.** A managed Unbound has its control channel off, so the active forward zones cannot be asked for. What the agent can read is when the running process started (`systemctl show unbound --timestamp=unix`, `ExecMainStartTimestamp`) and when each configuration file and each include directory last changed (the later of modification and status-change time, so `cp -p`, `rsync -t` and `touch -d` do not hide an edit). A file, or an include directory (a file added or removed), that changed after the process started makes the evidence incomplete: the active configuration may not be the one on disk. If the start time cannot be read the evidence is incomplete too. Limits, stated plainly: a reload that did load the change is indistinguishable from none and is refused until Unbound is restarted; the resolution is one second; this proves that the files are not newer than the process, not what the process actually holds.

The command allow-list gained exactly one property (`ExecMainStartTimestamp`) and one flag (`--timestamp=unix`) for `systemctl show unbound`.

### 12.2 Reconciliation (manager)

- **An unchanged list after an ambiguous write is not proof of failure.** A write whose answer was lost may still arrive. The operation stays `ambiguous` and keeps blocking new changes until the list has been read unchanged at least twice, the first and the last read at least 60 s apart, and at least 300 s after the attempt. It is then recorded as `failed` with `late_write_possible`, and a recovery record is kept. If the write arrives afterwards the next view notices that AdGuard Home has exactly the intended list and brings the record in line (`applied_unverified`; read-only). Only `started` (nothing was ever sent) fails at once. An operation found in `writing` after a restart is treated as possibly sent. An answered write whose read-back still shows the old list is a refusal by AdGuard Home, not a lost answer, and fails at once.
- **Recovery records** (`state.recovery`, up to 10, shown on the card): kept for `diverged` outcomes, incomplete restores and `late_write_possible`. Each holds the list before, the intended list, the list last seen, our entries and the list a withdrawal would bring back. Later operations do not remove them; a completed withdrawal marks them resolved; only the oldest resolved ones are dropped when there are too many. A restore is now **incomplete** (outcome `diverged`, the integration stays recorded so it can be tried again) when some of our entries remain or some of the list that was to come back did not.
- **File-based upstreams are rechecked in reconciliation and in the read-back.** If AdGuard Home now takes its upstreams from a file, its list says nothing about the outcome; the operation stays open with a note, nothing is counted towards "unchanged", and it is settled by reading once that setting is removed.

### 12.3 Compare-and-set at the original revision (manager)

The document is now read into a `Doc` that carries the revision it was read at, taken before the request's first await. Every save is a compare-and-set against that revision on a **dedicated column** `unboundconfig.upstream_rev`, moved only by this document (the migration list in `database.py` adds it). The previous design compared `updated_at`, which every discovery and every other Unbound feature also moves, so it could lose to unrelated writers and, worse, was re-read at the time of the save. Consequences: a preview that waited for AdGuard Home or the agent cannot be saved over a cancel, another preview or an apply that happened meanwhile; an apply that waited for the proof loses its claim to a concurrent cancel or a second apply and sends nothing; a cancel cannot write back a copy that lacks an operation record. The re-read of the document after the proof (C5-R1) is gone: the claim is against the revision the preview was validated at. The select of the document uses `populate_existing`, so a long-lived session cannot return a stale row.

Tests use two real sessions on the same database, the second in its own thread with its own event loop and acting while the first is inside an await (a status read of AdGuard Home, the agent proof) or between a read and a save: delayed preview against preview, delayed preview against apply, delayed apply against cancel, two concurrent applies, delayed cancel against apply, an unrelated `updated_at` write that must not conflict, and the revision moving by exactly one per save.

### 12.4 The replaced C5 tests mapped to their surviving safety requirements

The first C5 module had 37 test functions (40 events). C5-R1 replaced it by 90 events; C5-R2 holds 105. Nothing in the first module was dropped without a successor for its safety requirement; where the premise itself was removed the requirement it served is named. Names are in `backend/tests/test_c5_unbound_upstream.py`.

| First C5 test (73f38c61) | Safety requirement | Now |
|---|---|---|
| `the_default_is_off_and_reading_writes_nothing` | off by default; reading changes nothing | same name |
| `view_reports_every_readiness_fact_apart` | readiness facts are never merged into one verdict | `every_required_check_must_have_passed_now` (each check judged by name), `the_view_labels_its_readiness_as_the_last_report_not_a_proof` |
| `refused_on_a_load_balancer_a_disabled_server_and_when_the_manager_owns_the_list` | no change where it cannot be right | same name |
| `refused_when_there_is_no_unbound` | no Unbound, no integration | `refused_without_unbound_for_a_non_managed_unbound_and_without_the_agent_capability` |
| `an_unverified_managed_unbound_is_never_ready_for_integration` (parametrized) | only a verified Unbound is connected | `every_required_check_must_have_passed_now`, `a_proof_that_is_not_all_clear_refuses` (parametrized) |
| `discovery_alone_cannot_prove_readiness_so_an_adopted_unbound_is_refused_with_the_reason` | no readiness from discovery | same requirement, stronger: a non-managed Unbound is refused outright (above) and a cached report is never consulted (`the_cached_report_is_never_consulted_the_host_is_asked_at_preview_and_again_at_apply`) |
| `a_discovery_that_did_pass_every_check_and_is_fresh_is_accepted_for_a_non_managed_unbound` | **removed: the premise was reversed in C5-R1** (a non-managed Unbound is now refused). The requirement "never accept readiness that was not proved now" is covered by the two tests above | n/a |
| `the_port_must_have_been_seen_answering_on_loopback_udp_and_tcp` | the port is a real loopback socket | `the_port_must_be_a_socket_the_host_just_listed` |
| `ipv6_is_offered_only_where_a_discovery_saw_it` | `[::1]` only where the host listens on it | `the_port_must_be_a_socket_the_host_just_listed` (IPv6 case) and the browser e2e IPv6 step |
| `pointing_adguard_at_its_own_listener_is_refused` | no immediate loop | `pointing_adguard_at_its_own_listener_is_refused_before_the_host_is_asked` |
| `forwarding_shown_in_the_effective_configuration_is_refused` | no loop through Unbound's forwarding | `incomplete_evidence_is_no_evidence`, `a_forward_to_an_adguard_home_of_the_fleet_is_a_loop`, `stub_zones_count_too`, `what_cannot_be_read_or_resolved_is_refused`, `views_are_refused`, and the agent tests of 12.1 |
| `the_operator_must_acknowledge_that_forwarding_is_not_visible` | **removed: the acknowledgement no longer exists.** The requirement behind it (loop prevention must not rest on an operator's word) is `no_acknowledgement_exists_and_clean_evidence_is_what_allows_the_change` | n/a |
| `add_appends_one_tagged_entry_and_nothing_else_changes` | add changes one entry | `add_appends_one_entry_and_nothing_else_changes` |
| `an_operator_entry_equal_to_the_target_is_not_taken_over`, `add_twice_is_refused` | ownership of operator entries; no double add | merged: `an_operator_entry_equal_to_the_target_is_not_taken_over_and_add_twice_is_refused` |
| `replace_needs_an_explicit_confirmation_that_is_part_of_the_hash` | no replace without confirmation | `replace_needs_a_confirmation_that_is_part_of_the_hash` |
| `replace_then_restore_returns_the_exact_previous_list`, `restore_after_add_removes_only_our_entry`, `restore_keeps_edits_the_operator_made_after_a_replace`, `restore_keeps_edits_the_operator_made_after_an_add`, `add_then_replace_keeps_the_original_list_for_restore` | restore returns what it must and keeps operator edits | same names (`edits_made_between_an_add_and_a_replace_come_back_on_restore` for the last) |
| `restore_that_would_leave_no_upstream_is_refused`, `nothing_to_restore_when_never_integrated` | no empty list; nothing to withdraw | merged: `restore_that_would_leave_no_upstream_is_refused_and_nothing_to_restore_is_said` |
| `a_wrong_hash_or_a_second_preview_cannot_apply`, `an_old_preview_expires`, `a_tampered_stored_preview_is_refused` | approval is bound to one exact preview | `preview_cancel_and_a_new_preview_follow_the_current_one`, `a_wrong_hash_an_old_preview_and_a_tampered_one_cannot_apply`, and the concurrent tests of 12.3 |
| `a_changed_adguard_list_after_the_preview_is_stale_and_nothing_is_written` | stale preview writes nothing | same name, plus `the_list_is_read_again_immediately_before_the_write` |
| `readiness_is_proved_again_at_apply_time` | readiness at apply, not only at preview | `the_proof_must_still_hold_at_apply_time`, `a_configuration_that_changed_after_the_preview_is_stale` |
| `adguard_home_must_resolve_through_the_new_upstream_first` | the new upstream is tested first | `every_new_endpoint_needs_an_ok_by_name`, `one_failing_endpoint_of_two_refuses_the_whole_change` |
| `a_write_that_does_not_read_back_is_put_back_and_reported` | **removed: the premise (writing the previous list back) is gone.** The requirement it served (never leave AdGuard Home worse, never overwrite later edits) is `a_failed_read_back_never_writes_the_previous_list_over_what_is_there`, `an_operator_edit_that_lands_after_our_write_is_never_overwritten` | n/a |
| `an_unreadable_adguard_home_changes_nothing` | no write on a failed read | same name |
| `when_unbound_fails_later_the_manager_reports_and_changes_nothing` | no silent failover | same name |
| `an_entry_removed_by_the_operator_is_reported_not_repaired`, `later_edits_are_reported_as_such` | operator edits are reported, never repaired | merged: `an_entry_removed_by_the_operator_and_later_edits_are_reported_not_repaired` |
| `the_routes_are_admin_only_audited_and_map_refusals_to_409`, `validate_request_bounds` | authorization, audit, bounds | same names |
| `the_integration_never_touches_unbound_or_other_adguard_settings` | only the upstream list is written | `the_integration_never_sends_anything_but_the_upstream_list` |

Changes of C5-R2 to tests that existed at C5-R1 (disclosed): `a_lost_answer_for_a_write_that_did_not_land_is_reported_and_never_sent_again` now expects `ambiguous` and a blocked state where it expected `failed`; `after_a_manager_restart_an_open_operation_is_settled_by_reading_only` lost its `before` and `writing` combination (two events, an unchanged list is no longer settled at once) and `after_a_restart_a_never_written_operation_fails_at_once_but_a_possibly_written_one_waits` was added for it; `the_document_is_changed_only_by_compare_and_set` uses `Doc` and the revision instead of the removed `_save`; the agent fixture of the Unbound discovery tests gained the `ExecMainStartTimestamp` property (and a way to script it) and the zone tests write the managed installation's `control-enable: no`, because the default fixture is the adopted TEST-DNS whose control channel is on; the existing test that no command beyond `unbound-checkconf` runs now also allows the one read-only `systemctl show`.

### 12.5 Accounting

Backend 1,515 tests (1,500 at C5-R1, minus 2 and plus 17 in the C5 module: 105 events). Frontend unit 93 (92 plus 1). Browser e2e 131 (129 plus the two tests of 12.2). Agent: new zone tests (syntax, truncation, runtime change, kept modification time, no start time) in `unbounddisc`. Mutation checks done locally and restored: saving against the current revision instead of the one read first (5 tests failed), settling an unchanged list at once (6), ignoring a file-based list in reconciliation (1), no recovery record for a diverged outcome (3); in the agent, ignoring a change after the start, an unknown option in a clause, a silent truncation and `control-enable` each failed their tests.

### 12.6 Limits that remain

AdGuard Home still has no compare-and-set, so a change in the instant between the last read and the write cannot be prevented. The quiet period is a policy (300 s, two reads, 60 s apart), not a guarantee; a write delayed beyond it is noticed by a later view and recorded, but not prevented. An open operation on a host whose AdGuard Home is switched to a file stays open until that setting is removed; there is no route to abandon an operation. The runtime check cannot see a reload; it refuses instead.

### 12.7 Live acceptance run record (C5-R2)

Harness: `.github/workflows/c5-upstream-live.yml` + `docs/design/live-test/c5-upstream/` (real manager code in-process, the stamped agent built the way the image build stamps it, real systemd and the distribution's Unbound on a GitHub-hosted disposable runner VM, the pinned real AdGuard Home behind a logging proxy that can drop, swallow or delay the answer to one write). It is not a QEMU guest and the manager is not the container image; both are deviations from the plan's wording.

**Run 1 (head 2913e92, workflow run 50521263578): FAILED, and the failure was informative.** Setup and the real installation passed. Step 0 reported incomplete evidence with two real causes that the unit fixtures had hidden:
1. Defect in the C5-R2 parser: the managed file contains `access-control: 127.0.0.0/8 allow`, a server option with two values, and the parser called the second word stray text. Fixed in `3795f31` (a server-level option may take several values; clause options still may not) with a regression test using the real managed file's shape.
2. The distribution's `remote-control.conf` is `control-enable: yes` and is read after the managed file, so the effective setting is yes. The agent refuses, as designed: forward zones could be changed through unbound-control and no file shows that. This is a finding, not a defect we hid: on a stock Debian/Ubuntu host the managed Unbound is not ready for upstream forwarding until control is disabled. The run therefore performs an operator step on the disposable VM (set `control-enable: no`, restart Unbound) and prints before and after. Whether the managed role should do this itself, or the agent should ask the running Unbound with `unbound-control list_forwards`, is left to the closure review.
3. Harness defect: the throwaway AdGuard Home file stored the scoped upstream with literal quote characters; the scoped upstream is now set through AdGuard Home's API.
The other FAIL lines of run 1 (steps 1, 2, 13) were consequences of the refused proof (no preview, so no hold-apply).

**Run 2 (head d714988, workflow run 50522007401): FAILED, harness ordering only.** The parser fix worked (the server-option issue was gone and the only remaining issue was control-enable yes, as predicted; AdGuard Home's scoped upstream now read back correctly). The operator step ran before the installation phase had installed Unbound, so `/etc/unbound` did not exist yet and sed/restart did nothing. Moved after the install phase.

**Run 3 (head 19f27f6, workflow run 50523281144): FAILED at step 8, but steps 0 to 7b ran for real.** Real passes, from the job log: step 0 (nine required checks, listeners, forwarding evidence complete, 4 files, no issues once control was disabled and Unbound restarted); step 3 (apply read back, exactly one dns_config write reached AdGuard Home, the query log shows Unbound answered); steps 4 and 5 (Unbound stopped; restore without asking the host); step 6 (a file edited after the process started is refused until restart; the one-line `forward-zone: name: "." forward-addr: 127.0.0.1@53` is read in full after restart and refused as a loop); step 7b (`control-enable: yes` and a 65-address clause both make the evidence incomplete and the manager refuses). Failures, all in the harness or still unexplained: steps 1 and 2 compared against the quoted YAML text instead of the value (harness; fixed); step 7's preview of a DoT forwarder did not return 200 (reason was not printed; now printed, cause unknown); step 8 AdGuard Home did not answer within 5 s after a restart with a file-based setting (now waits up to 90 s and prints its journal), which stopped the steps phase, so steps 9 to 12b did not run in this run.

**Run 4 (head 44f20c5, workflow run 50525153768): FAILED at step 8 again; steps 1 to 7b as in run 3 (steps 1 and 2 now pass).** CI on the same head was green (run 50525153795). Step 7 (a forwarder to Quad9 over DNS-over-TLS on port 853) was refused with "resolution: failed, dnssec valid: failed, dnssec bogus: failed": Unbound could not resolve through that forwarder on the runner. The cause was not investigated (a blocked port 853, or the managed Unbound having no certificate bundle for TLS upstreams, are both possible); the manager's refusal was correct for what the host reported. Step 7 now uses a plain forwarder. Step 8: harness defect, AdGuard Home had rewritten its own file with `upstream_dns_file: ""` and my insertion made a duplicate key, so it refused to start (journal: `mapping key "upstream_dns_file" already defined`); the manager's message "AdGuard Home could not be read" was therefore also correct.

**Run 5 (head 7e95472, workflow run 50527200090): FAILED at step 11 (harness).** New real passes: step 7 (a plain forwarder `9.9.9.9:53` is allowed and listed, verdict ok), step 8 (a file-based AdGuard Home setting is refused with the file named), step 9 (stale approval after an operator edit: nothing written), step 10 (operator edits survive add, replace and restore), step 11's refusal with AdGuard Home down. Harness defects: step 7's "nothing was applied" counted every earlier write instead of the writes since the preview (now a before/after count), and step 11 stopped AdGuard Home's transient systemd unit, which systemd then removes, so `systemctl start` could not bring it back (it is now started again the way it was first started). Steps 12, 12b and the restart scenario therefore had not run yet.

**Run 6 (head 8398150, workflow run 50529333699): PASSED.** Job log counts: recon setup and install phases 0 failures; prepare 1 passed; steps 0 to 12b 48 passed, 0 failed; after-restart 9 passed, 0 failed (73 PASS lines in the whole job, 0 FAIL). Host: Ubuntu 24.04.5 LTS x86_64, kernel 7.0.0-1020-azure, systemd; agent `0.6.0-rc1-dev.08b541220a9e` sha256 `9780b81b36c8be0542d6c4fae4d1480d900f50d27c147ca4a19a830676e359f9` (built by the workflow with the release/AGENT_COMMIT stamp after verifying its agent/ tree); AdGuard Home `v1.0.2` sha256 `0efd9ef6ab5e87568ce9d52553cb827d83361a287e82b43376efdd84a81f1ab2`.

Lost-response scenarios, from the proxy log (11 dns_config writes in the whole run):
- Step 12 (answer dropped after the write reached AdGuard Home): one write, settled `applied` by reading, nothing sent again, then withdrawn to the original list.
- Step 12b (write swallowed, never reached AdGuard Home): the operation stayed `ambiguous` at 65, 130, 195 and 260 s (reads 3 to 6), new changes were blocked, and it became `failed` with `late_write_possible` at 325 s on read 7, with a recovery record (before, after, observed) and no resend.
- Step 13 (manager killed with SIGKILL while its write waited 90 s for AdGuard Home's answer): the dead manager's record said `writing`; the write reached AdGuard Home exactly once; a new manager found the operation held by its lease and did not touch it; new changes waited; after the lease (129 s) it settled `applied` by reading with still exactly one write; step 14 withdrew it and the list equalled the original.
- Steps 0 to 11 as listed in runs 3 to 5, plus 11: nothing written, no operation left open.

Deviations and what this run does not show: a GitHub-hosted disposable runner VM, not a QEMU guest; the manager ran from the candidate source in-process (TestClient, no background loop), not from the container image; AdGuard Home is the pinned `v1.0.2`; the DoT-forwarder variant of step 7 failed in run 4 (cause not investigated) and was replaced by a plain forwarder, so no DoT forwarder was exercised live; a reload of Unbound is not visible to the agent's runtime check; the late arrival of a swallowed write after the quiet period was shown by the fake-host browser e2e and manager tests, not live. The `control-enable: yes` of the distribution's `remote-control.conf` needed an operator step on the VM (above); that decision is left to the closure review.

CI on 8398150 (run 50529333730): 8/8 jobs success: backend 1,515 passed; frontend unit 93 pass, 0 fail; browser e2e 131 pass; Go tests 921 `--- PASS`, 0 `--- FAIL` in the agent job log; the image build run 50529333775 succeeded (its digest was not recorded here). Release-security (run 50522007411 on d714988, the last head it ran on) still fails as expected: BLOCKERS 0 with CVE-2026-154739 and CVE-2026-154740 UNREVIEWED; nothing was waived or accepted. The ten production blockers and 49 TEST-only acceptances are untouched; `docs/release/finding-register.json` was not modified.

## 13. C5-R2 development qualification (closure record)

Recorded at documentation head `b07b856bb03c93dee6840fadc4c2711c22870895`, based on the verified candidate `8398150f1ac4c0d8ea613cde54d6083e84946f29`. The figures below were independently verified by the reviewer and match section 12.7.

| Item | Result |
|---|---|
| CI run 50529333730 | 8/8 jobs passed |
| Regression events | 2,691 = 1,515 backend + 93 frontend unit + 131 browser E2E + 921 Go + 31 acceptance self-tests |
| Live run 50529333699 | 73 PASS, 0 FAIL |
| Image run 50529333775 | passed |
| Published image digest | `sha256:940a69ebf5c43d98f5d17ab6d3ac0ff494b903986eac5d36161e8518c81636de` (supplied by the reviewer; I had not recorded it from the log) |

**Development qualification is not production qualification.** C5-R2 is qualified for development: CI is green and the focused disposable-host live acceptance passed. It is not qualified for production. The ten production blockers and the 49 TEST-only acceptances stay open; CVE-2026-91094 and CVE-2026-119586 expire 2027-01-15; CVE-2026-154739 and CVE-2026-154740 stay unreviewed and the release-security gate stays failed; `finding-register.json` is unchanged. No merge, no DEV or production deployment, no waiver.

**Limitations that stand (section 12.6 and 12.7):** AdGuard Home has no compare-and-set, and the quiet period is policy, not a guarantee; an open operation on a file-based AdGuard Home stays open until the setting is removed; the agent's runtime check proves files are not newer than the process, not what the process holds, and cannot see a reload (it refuses instead); the live run used a GitHub runner VM, not a QEMU guest, the manager ran from source and not from the image, AdGuard Home was the pinned `v1.0.2`, and no DNS-over-TLS forwarder was exercised live; the late arrival after the quiet period was shown only in fake-host e2e and manager tests.

**Distribution-managed remote control (decision).** The stock `remote-control.conf` says `control-enable: yes`, and the agent safely refuses to call forwarding evidence complete. The product does not disable remote control and does not modify the distribution-managed file. The safe refusal is retained. The live run's operator step happened only on the disposable runner VM and is not a product behaviour.

**Outstanding requirement before production qualification (OR-1): read-only runtime configuration verification.** The agent must be able to verify the active runtime forwarding configuration without changing it (for example a read-only query of the running Unbound's forwards through its control channel, with a strict allow-list, no state change, and a refusal when the channel is unavailable), so that `control-enable: yes` hosts can be assessed from what the process holds instead of being refused. It needs its own design, tests and live evidence. Until then a host with remote control enabled stays refused for upstream integration. C5 production qualification depends on OR-1.

No C4 or C5 acceptance cycle was repeated for this closure.
