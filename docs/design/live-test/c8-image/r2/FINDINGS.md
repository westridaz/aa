# C8-R2 root-cause investigation (adoption apply, run 50691442463; no live run, no product change)

## Confirmed causes

**C1. The apply runs on the HTTP request's context (confirmed by code and by reproduction).** `server.go:808` `env.Apply(r.Context(), req)`; `Apply` passes that context to
`plan`, `capture`, `reload`, `verify` and `restoreFromBackup` (`adopt.go` 428-517). Go's `net/http` cancels the request context when the client closes the connection. The
manager's `AgentClient(timeout=300)` is a read timeout: after 300 s without a response it closes the connection (history entry: "connected, but the server sent no response in
time after 300s").

**C2. A client disconnect turns a possibly healthy adoption into a failed verification (reproduced).** After the cancel every `systemctl show` fails at once (`exec.CommandContext`
refuses to start), `service()` returns empty facts, and `verify` reports "the service changed during the reload (state , PID , started )". Discovery and the DNS probes fail the same way.
Reproduction `TestC8R2_ClientDisconnectDuringVerificationMustNotRollBackAHealthyAdoptionDefect` (healthy host, cancel after the first poll): result `drifted`, problems
"the service changed during the reload (state , PID , started ) ROLLBACK FAILED …: unbound-checkconf: context canceled".

**C3. The rollback cannot reload, so the host is left half-restored (reproduced).** `restoreFromBackup` → `restoreFragment` removes the fragment FILE (file operations do not use the
context), then `reload(ctx)` fails with "context canceled" and the function returns the error; `Apply` records `drifted` ("ROLLBACK FAILED, remove the fragment by hand").
`TestC8R2_RollbackAfterDisconnectMustReloadAfterRemovingTheFragmentDefect`: after the disconnect the state is `drifted`; the fragment file is gone while Unbound was reloaded only
once (with the fragment). In run 50691442463 this matches the guest: reload at 23:00:13 (+108 s), the manager gave up at 23:03:25 (+300 s), the fragment was removed at 23:03:34
(+309 s, nine seconds after the disconnect), and the final listing had no fragment. The running Unbound very probably still holds the fragment's options (hide-version, msg-cache-size,
prefetch) while the files say otherwise; this was not observed on the guest (no `systemctl show`/effective-config capture of the running daemon), so it is an inference from C3.

**C4. The terminal record is written, and Status reports it (characterised).** `saveRecord` is file based and does not depend on the context. `TestC8R2_TheTerminalRecordIsWrittenEvenWhenTheClientHasGone`
passes: after the disconnect `Status()` returns `drifted` with a record bound to the approved preview hash. For a normal rollback `Status()` returns `rolled_back` (early return for
`released`/`rolled_back`). So the manager COULD have learned the outcome.

**C5. The manager discards exactly the terminal outcomes the agent writes after a failed verification (reproduced).** `apply()` calls `_outcome(url, {"observed_only", "adopted_fragment"}, preview_hash)`.
`_outcome` already contains `rolled_back` handling (problems text, `rolled_back` flag) but apply never asks for it, and `drifted` has no handling at all. A matching `rolled_back` or
`drifted` record is therefore ignored for the whole `OUTCOME_WAIT` (300 s, polling every 5 s) and the call ends "could not be confirmed" / history `unknown` (the poll lines
in the log, every 5 s until 23:08:26). Reproduction (`r2/test_r2_outcome.py`): control `adopted_fragment` recovered (passes); `rolled_back` and `drifted` for the same preview hash
are recorded as `unknown` (both fail = defect); an unrelated preview hash is correctly never accepted (passes).
Why excluded: no reason is documented; it reads as an oversight (the success states were the case found live in C3; `rolled_back` is handled for the `rollback` action only).

## Cumulative timing budget (`r2/budget.py`, analytic; D = one discovery, P = plan/stage, both unmeasured)
capture/patientProbes with every probe missing: 49 s; verification after the reload with probes missing: 129 s + D (12 s of it the poll window; up to 3 retry rounds of 34 s because
the 90 s cap is checked at the start of a round); rollback verification: 129 s + D. Worst case when verification fails on missing answers: 49 + 129 + 129 = **307 s** + P + 3D + reload/checkconf runs,
i.e. MORE than the manager's 300 s read timeout. A healthy host fits easily; a host whose resolver misses probes after a reload (cold cache) does not. Observed: +108 s before the reload
(capture), and the verification was still running when the manager disconnected at +300 s.
What is NOT established: why the probes missed on the guest (cold cache after reload on an emulated single-thread guest without IPv6 is plausible, unproven) and whether the verification would have
passed without the disconnect. The budget explains why the disconnect lands in the middle of verification; it is not itself the defect. Timeouts must not simply be raised.

## Relation to earlier findings
Run 50682861431 (§0i) shows the same timeline (reload +111 s, conf.d changed again, no fragment, HTTP 409) on a host after a managed install/uninstall; run 50691442463 on a clean host. The
mechanism above (C1-C5) does not depend on prior managed install, which supersedes the "after managed uninstall" attribution. The stage-directory defect (C8-R1) is separate and fixed.

## Proposed minimal corrections (for review; nothing implemented)
1. **Agent, `adoptAction`**: for the mutating actions (`apply`, `rollback`, `release`) run on `context.WithoutCancel(r.Context())` (Go 1.21+) with the existing, bounded internal timeouts; keep `r.Context()` for `preview`. The HTTP response may then be lost, but the operation always runs to its own verified terminal state and record (fixes C1-C3). One function, no timeout increase, no weakened verification.
2. **Agent, Apply (defence in depth, optional)**: if the context is already cancelled before the fragment is written, refuse without changing anything. Not needed once (1) holds for the HTTP path.
3. **Manager, `apply()`**: ask `_outcome` for `{observed_only, adopted_fragment, rolled_back, drifted}` bound to the approved preview hash; return the real result (rolled_back: "the agent undid the change after its own verification failed; the host is as it was"; drifted: the record's problems, "needs the operator", never adopted). Unrelated or missing records still end as `unknown`. (fixes C5)
4. **Not proposed**: raising APPLY_TIMEOUT/OUTCOME_WAIT, disabling or loosening the DNSSEC probes, treating `unknown` as success.
5. **Evidence (harness only, for any later live run)**: capture the agent's `adopt.json`, the running daemon's effective options (`unbound-control get_option` is not allowed: OR-1; use `systemctl show` and the checkconf view only) and per-step timing after an adoption failure.
Tests for 1 and 3 would be the reproductions in this directory, moved into the suites with the corrections (agent change = impl + stamp commits, CI, new image).
