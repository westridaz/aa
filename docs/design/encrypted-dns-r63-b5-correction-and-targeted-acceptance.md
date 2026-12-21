# R6.3 B5 correction, failing-first evidence and targeted acceptance

Status: correction implemented and CI-qualified; the targeted live acceptance is prepared and, on approval of its source, runs once. Nothing here is merged, deployed or activated. **B8 historical contact stays unverified; production security acceptance stays outstanding.**

## 1. Failing-first demonstration (actual AdGuard role and proxy path)
- Scratch branch `acceptance/b5-redfirst` (tests only, unchanged role), CI run **50824645190**, `go test -race -count=1`.
- FAIL on the real code: `TestAnUnchangedPassBesideTheResolverStubPublishesNoTransientState` (role published "configuring: ...explicit addresses..." and "configuring: waiting for AdGuard Home to answer"), the final "quiet again" check of `TestAPassThatReallyChangesBinds...`, `TestAnUnchangedPassOfTheNativeInstall...`, and the server-level `TestProxyAnswersDuringAnUnchangedReconciliationPass` (real manager, real adguard role, real proxy route; "role state was configuring ... 40 of 40 concurrent proxy requests were refused").
- PASS on the unchanged code (preservation): not-running container, changed spec, disabled role, `TestProxyRefusesWhileAPassReallyChanges...`, `TestProxyStaysClosedForAnErrorAndForAStoppedRole`.
- The regression reproduced the unwanted 503 during an unchanged pass, so the correction was implemented.

## 2. Correction
- Implementation commit `ae8869b9bb328c7d5f684332ff47cb6c9c9136d6`; stamp commit `6e175100502500699c666155ff1fdb197f94e17e` (`release/AGENT_COMMIT` = implementation commit). Outside `docs/` only four files differ from `05167c1`: `agent/internal/roles/adguard/adguard.go`, `.../steady_state_test.go`, `agent/internal/server/proxy_reconcile_test.go`, `release/AGENT_COMMIT`.
- The resolver-stub plan note is no longer published as a transient state on every pass (kept as a suffix of genuine messages); `convergeDocker` publishes "waiting for AdGuard Home to answer" only when the pass really started or recreated the container. Failures, held failures, stopped state, DoH policy reports and the proxy readiness gate are unchanged.
- Disclosure: the implementation commit message contains the placeholder "run 50822xxxx red-first"; the real run id is 50824645190. It cannot be amended after the push.

## 3. CI of the corrected candidate (one normal cycle, no retries)
CI 50824908463 success; Release security assessment 50824908197 success; Build and publish image 50824908068 success (stamp check passed).
Image `ghcr.io/westridaz/aa@sha256:66f44d612c8d822367664000537a8b88b6a8c0a937b7f6406334e1b041f8a3b7`; agent `0.6.0-rc1-dev.1353d7844865`, agent tree `1353d7844865a510185a9aa3400c6627542bd7f0`.
Regression inventory: the 3,012 events (1,073 Go PASS labels) of the earlier candidate are preserved (no test removed or weakened; the browser-e2e history of run 50807238241 stays as recorded); the new role/server tests are additions.

## 4. Targeted live acceptance (one run, three sequential disposable guests, independent groups)
- U (update leg): earlier release image → corrected candidate: gap3-seed/backup/verify/live.
- A: a-provision, **b5-diag** (180 s at 10 Hz: role ready in every sample, proxy never 503, manager row online/in sync/no error, one invocation, no retry), b5-fresh, chain (install, config and stability), ONE planned reboot, or1-managed (stock control-enabled Unbound, remote control untouched), c5-plain (fail-closed proof, preview after the reboot, apply), release-lock (L1), c5-restore, chain-uninstall.
- B: ipvs-gate (real kernel IPVS), gap2 fixture and gap2, or1 (operator Unbound, explicit zone), b2-rollback, b2-reboot.
- AdGuard Home pinned to `v1.0.3` on every guest: release archive installed before enrolment, SHA-256 checked against the release `checksums.txt`, version asserted. Disclosure: the agent's own installer-download path is therefore not exercised in this run.
- Not covered live: the control-disabled Unbound case (needs editing the operator's `remote-control.conf`, excluded); unit tests only.
- No second reboot, no C0-C8 repetition, no existing host, firewall, grant, certificate, waiver, merge or deployment. Branches to delete by the user (API refuses): see the earlier list plus `acceptance/b5-redfirst` and, after the run, `acceptance/r63t-once`.
