# R6.3 B5 diagnostic run: result, diagnosis status, proposed correction and path to release

Run `50820917707` (one attempt, source `5178351`, branch `acceptance/r63-diag-once`), pinned candidate `05167c1`, one fresh disposable Ubuntu 24.04 guest, no existing host, no firewall change, no product change, no normal CI. Preserved and unchanged: run `50815843563` evidence, the 3,012-event inventory (1,073 Go PASS labels), both browser e2e attempts.

## 1. Result
- `verify-images` 2/2, `gap2-seed` 2/2, `gap2-provision` 11/11 passed.
- **Capture (180 s, 1 Hz, 180 role samples, 180 proxy samples, 172 guest samples, 33 manager rows): no non-ready state at all.** Role state `ready` 180 of 180; proxy answered 401 (AdGuard reached, no login sent) 180 of 180, **no 503**; direct AdGuard 200 of 172; one desired hash, one applied hash, no `retry`, AdGuard `NRestarts=0`, one invocation id, one yaml hash, one listener-owner set; manager row `online`, in sync, empty `last_error` in all 33 reads. AdGuard Home was `v1.0.3` this time (the earlier run had `v1.0.2`).
- **`b5-fresh` (the unchanged eight checks) passed 8 of 8**, including the 100 s stability check that failed in the earlier run.
- **`b5-diag` is marked failed by the harness, for a reason that is mine:** its third completeness check required at least `180//5 - 2 = 34` manager-row reads and got 33 (a row is read when at least 5 s passed on a 1 s grid, so about 30 to 36 reads; I set the bound wrongly). The two substantive completeness checks passed. I am not re-running or relaxing it; the verdict `FAILED: b5-diag` stands as printed.

## 2. Diagnosis status: mechanism established, direct capture inconclusive
**Established (code, a manager-level test, and the earlier run's timestamps):**
1. The proxy answers 503 only when the AdGuard spec is nil or the role state is not `ready` (`server.go:368-372`).
2. `adguard.Role.Converge` calls `report("configuring", plan.Note)` at the start of **every** 30 s pass whenever the host has the systemd-resolved stub (the C2 explicit-binds plan), and the manager publishes it immediately and returns to `ready` only when the pass ends. A scratch test with the real `roles.Manager` showed `ready` then `configuring` (message "explicit binds note") during an unchanged pass then `ready`.
3. In the earlier run the manager's own call sequence flipped from 200 to 503 **between two calls 2 ms apart** (`/control/status` 200 at 14:03:32.949, `version.json` 503 at .951), at the instant the agent's 30 s pass was due; the next two cycles' first proxied call was 503 about 0.2 to 0.3 s after the following passes were due. So a pass keeps the role non-ready for at least about 0.3 s.
4. **Why this run did not reproduce it:** the manager's 30 s cycle and the agent's 30 s pass keep a fixed phase to each other, set by when each started. In the earlier run they coincided (cycle 0.2 to 0.3 s after the pass); in this run the manager cycles ran at :09.5/:39.6/:09.9/:40.1 and the agent's passes fell near :26/:56 (agent listening at 14:22:56), about 13 s apart, so the manager never sampled inside a pass.

**Not established:** the window itself was **not observed**. A 1 Hz sampler catches a 0.3 s window with probability about 0.3 per pass; with 6 passes the chance of seeing none is about 14 % (about 50 % for a 0.1 s window). So this capture neither confirms nor refutes it. The earlier run's actual state and message were never captured. Alternatives not excluded by evidence: a different transient state or the AdGuard Home version difference (v1.0.2 then, v1.0.3 now). I therefore state it as: **the cause is a transient `configuring` published on every unchanged pass (leading explanation, supported by items 1 to 4, not directly observed)**. B5 itself (first run on port 3000, no address conflict, DNS on UDP and TCP, stable configuration) is shown to work in this run.

**What would turn it into a confirmation, cheaply:** a Go test on the real role and server (below) that fails on the current code. It needs the agent test job (CI), because the `adguard` package cannot be built in this workspace. A higher-rate live capture (20 Hz, proxy probes continuously) is the alternative and needs another run; I do not recommend it first.

## 3. Proposed smallest correction (not implemented)
Publish a non-ready state only when a pass actually changes something. In `adguard.Role.Converge`, stop calling `report("configuring", plan.Note)` unconditionally; carry the note on the Spec copy (`explicitBinds` is already set there) and emit it only where the role really acts: in the first-run path and in the existing "applying listen addresses" branches (`convergeBare` when `!sameBinds`, `fixConfiguredBinds` for host-network containers), as part of that message. Unchanged passes then report nothing and stay `ready`. Nothing else changes: genuine changes (first run, a drifted address set, a login or policy rewrite), failures (deterministic hold, `error`), a disabled role (`stopped`) and an unhealthy AdGuard (the proxy's own 502 when it does not answer) still publish their state exactly as today; the proxy gate stays as it is.

Rejected alternatives: suppressing progress reports in `roles.Manager` for unchanged hashes (would also hide a real rewrite of the binds), and making the proxy ignore the state (would send calls to a service that is genuinely installing or failed).

**Regression coverage (all in `agent/`, run by the existing agent test job):**
1. Role: on a stub host whose configured binds already equal the plan, a full pass issues **no** `report` call and ends `ready`; with drifted binds the report is made with the note and "applying listen addresses"; first run reports the note.
2. Role: failure, held failure, disabled and stopped outcomes still end non-ready with their messages.
3. Server/manager with `-race`: N goroutines send proxied requests continuously while passes of an unchanged host run repeatedly (a blocking fake runner holds the pass open); every proxied request is answered by the backend, none 503; while a pass that really changes binds is held open, requests do get 503; after an error outcome they get 503.
4. Existing `TestStockUbuntuStubGetsExplicitDualStackBinds` and the other bind tests stay unchanged.

## 4. New agent identity and targeted requalification (if the correction is approved)
`agent/` changes, so: implementation commit, stamp commit, **one** normal CI cycle, one new image. The backend, frontend, Dockerfile, release metadata and migrations stay identical to `05167c1` (to be shown by `git diff --stat`), so the database-migration evidence and the image-level checks that depend only on those stay valid; the agent identity changes, so the following are re-evidenced on the new image, nothing else:
- `verify-images` (new digest, agent stamp);
- the **agent update leg only**: earlier release then the new agent through the normal path (`gap3-seed` to `gap3-live`; the migration checks run again as part of the same sequence because they are in that chain, at no extra cost);
- B5 with the capture at 10 Hz plus continuous proxy probing for 180 s, expecting no non-ready sample;
- the independent groups of the revised plan: group A (managed Unbound, **one** planned reboot before the C5 preview, OR-1 on the stock control-enabled managed host, C5, L1) and group B (IPVS check, adoption, OR-1 on the operator Unbound, B2 rollback and reboot), each phase depending only on its own technical prerequisites, so B2 is independent of OR-1, C5, B5 and L1. The optional second reboot is dropped (no existing release criterion requires it); C5 persistence is shown by the verification after the single reboot.
No C0 to C8, no full combined re-run beyond these.

## 5. Shortest remaining path to R6.3
1. **Your decision** on section 3 (the correction) and on whether the red-first Go test is accepted as the confirmation.
2. Implement the correction and the tests; implementation and stamp commits; one normal CI cycle; one image.
3. One targeted live run on the new image (section 4), three short disposable guests: agent-update leg, group A, group B.
4. Release-readiness review of the results. If a phase fails, it is reported as it is.
Outstanding regardless, and not closable by testing: **B8 historical contact stays unverified; production security acceptance stays outstanding;** the ten production blockers stay open as recorded, and the branches `acceptance/r63-once`, `acceptance/r63-diag-once` and the four earlier `*-live-once` branches still need deleting by you (deletion through the API is refused).
