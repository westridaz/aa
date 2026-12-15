# Encrypted DNS R6.2: live release-candidate corrections

**Status: corrected release candidate `0.6.0-rc1-dev.158811f14eb5`, prepared for a focused TEST retest. Nothing is deployed, activated or merged by this work. Main is still `7f965a56673b7b967e66d7383a2ede9c54f8d722`. Every acceptance result recorded against an earlier candidate is stale. The release blockers listed in section 8 stay open.**

R6.2 corrects three defects found during the first live TEST activation of the R6.1.1 candidate, and fixes the one CI timing flake that surfaced twice. It adds nothing else.

## 1. Live evidence, recorded as observed (not as qualification)

Starting candidate: manager `2cfda87cdb68`, image `ghcr.io/westridaz/aa@sha256:5e01a5ac36ef…`, agent `0.6.0-rc1-dev.05519fd7bc17`, agent build commit `17a91195f949…`.

* Manager and TEST agents were upgraded; DoT desired settings were saved with environment `test`; a TEST authorization was applied.
* The backend certificate was validated (last-known-good created, `live` symlink, generation `gen-1797325400553867049-dc3ce0dc`, valid 10 Dec 2026 – 10 Mar 2027).
* Backend listeners were provisioned **after** the operator resolved two legacy refusals (section 6).
* Six IPVS services were programmed, all weights 1.
* At 10:16:19 keepalived restarted; `chk_services` returned 1; the group went to FAULT; both VIPs disappeared; client DoT queries to both VIPs timed out. This was a real TEST DNS outage (defect 1).
* The manager showed **Verified** with five green stages while that was true (defect 2).
* Revoking from the page did not work (defect 3).
* Plain DNS was recovered by unchecking DoT *Enabled* and saving: IPVS returned to the four plain services, both TCP 853 services were removed, and client resolution over IPv4 and IPv6 was confirmed (NOERROR) at 10:25:07 CET. No manual keepalived edit, IPVS flush, agent restart or firewall change was needed. **This is recorded separately and is not evidence that revocation works.**

**The DoT activation attempt is not classed as successful.** The end-to-end checks failed on both families. The gate correctly entered FAULT, but authorized eligibility was not achieved. Formal acceptance has not been completed.

## 2. Defect 1: the standalone gate did not load the authorization

Confirmed from source before any change. Keepalived runs `adguard-admin-agent verify-services` as a separate process (`gate.go`, interval 2, timeout 5, fall 3, rise 2, `init_fail`). `main.go` dispatched it straight to `VerifyServicesCLI`, which never loaded or installed the persisted activation store. The encrypted capabilities are *effective* only while `activation.Authorized(kind)` is true, which is false in a fresh process. An authorized director therefore failed with "this agent build does not support the required capability ipvs.dot-probe.v1". The R6 tests installed the store in the test process, which hid it.

Correction (`agent/internal/roles/keepalived/gate.go`, `agent/internal/activation/activation.go`):

* `verify-services` takes `--state-dir` (default `AGENT_STATE_DIR`, else the agent state directory), loads a fresh store from `<state>/activation.json`, installs it, and only then evaluates capabilities. The check is still *artifact capability AND valid, unexpired authorization AND configured services AND actual kernel IPVS state*; effective-capability checks are not replaced by artifact checks and authorization is not bypassed.
* `Store.Load` now fails closed on a malformed grant (unknown protocol, unknown scope, missing or oversized id, no expiry) and refuses a state file that is a symlink or not a regular file, is writable by group or others, or is owned by someone other than root or the running user.
* A load failure is reported as a problem **only when the configuration declares an encrypted capability**, so a damaged store never takes plain DNS down.
* The refusal now distinguishes "not authorized" (the build contains the capability) from "this build does not support" (it does not).
* `ipvsadm` runs with a `WaitDelay`, so a hung command fails within 5 s, inside keepalived's script timeout.
* The rendered keepalived configuration and its goldens are **unchanged**: IPv4+IPv6 tracking, `init_fail`, hard FAULT, script security and all of R1.1 are as before.

Tests (`agent/cmd/adguard-admin-agent/verify_services_test.go`): the test binary re-executes itself as the agent so the **production command-dispatch path** runs in a fresh process, with a fake `ipvsadm` on `PATH`, a configuration file and a persisted store, inheriting no in-memory authorization. They cover DoT, DoH and DoQ passing when authorized; each protocol authorized independently; missing, revoked (empty), expired, corrupt, wrong-scope, no-expiry, world-writable and symlinked stores failing closed with the right reason; plain DNS unaffected by a corrupt store; missing kernel services; an incompatible binary; a missing or hung `ipvsadm`; a missing configuration; revocation and re-authorization taking effect on the next run; and `AGENT_STATE_DIR`. The release-security workflow additionally runs the **shipped amd64 binary from the image** through `.github/scripts/standalone_gate.sh`.

These prove the decision logic of the real executable. They do not prove live VRRP behaviour.

## 3. Defect 2: false convergence

The manager took "eligible" from the agent's in-process service verification and never looked at VIP ownership. The agent now reports `status.runtime` (fresh, with `checked_at`):

| Fact | Source |
|---|---|
| standalone eligibility | the agent runs `verify-services` as a **separate process**, the same command, configuration file and state directory the track script uses |
| IPv4 / IPv6 VIP ownership | read from the interfaces, per family |
| VRRP state | **derived** (stopped / unknown / fault when the gate fails / master / backup / inconsistent) and labelled `derived`: keepalived exposes no query interface that can be used without changing its configuration |

The manager (`backend/app/encrypted.py`: `director_view`, `zone_availability`) now keeps the twelve facts separate: desired configuration; configuration applied; kernel services programmed; effective authorized capabilities; standalone eligibility; VRRP state; IPv4 and IPv6 VIP ownership; healthy standby; backend service health (the backend stages); zone-level availability; and end-to-end verification, which is reported as **not measured** (the manager runs no client queries and never claims one).

* A *confirmed owner* of a family is a fresh, eligible director in state master holding that VIP. A healthy BACKUP need not hold it.
* The directors stage is `done` only with every director eligible **and** every required family owned. Otherwise the protocol is `outage` (confirmed: fresh evidence, no owner), `degraded`, or not verified. Keepalived running, an IPVS table or an in-process check is never evidence by itself.
* Observations older than 180 s, unreachable directors and agents that report no runtime evidence are **unknown**, never healthy.
* `plain_dns_risk` keeps the outage warning while no confirmed owner exists and has a distinct "unknown" level; both clear on recovery.
* The page shows kernel services, standalone eligibility, VRRP state (marked derived), IPv4 and IPv6 ownership and a zone reachability line, and `effectiveState` never lets an all-green stage list override outage, partial or unknown availability.
* The R1.1 hard eligibility gate is unchanged.

Tests: `backend/tests/test_r62_availability.py` (single director in FAULT with all IPVS services present; all directors in FAULT; healthy MASTER with healthy BACKUP; healthy MASTER with incompatible BACKUP; no confirmed owner; IPv4-only and IPv6-only; stale and unreachable directors; standalone failure despite successful in-process verification, including through `observe()`; backend probes succeeding while the VIP is unavailable; recovery; plain DNS warning persistence and recovery; no end-to-end claim), `frontend/src/utils/encrypted.test.js`, and the browser test that the page never shows Verified for a zone nobody can be confirmed to serve.

## 4. Defect 3: revoke from the page

Reproduced first, with a real Chrome against the real backend, before any change. **Cause: frontend only.** The Revoke button (and Refresh) was bound `:disabled="busy"` with `busy === ''`; Vue 3 renders an empty string as a present `disabled` attribute, so the button was permanently disabled. The backend route, `RequireAdmin` and the audit record were correct. The R6.1.1 browser tests did not click Revoke.

Fix: `:disabled="!!busy"`; the request, the server's refusal (or the HTTP status, or "could not be reached") is shown; the page distinguishes **desired setting**, **authorization** (*Authorized* / *Revoked* / *Expired* / *Off*) and **withdrawal** (*in progress: directors first* / *blocked* / *complete*), so turning the desired setting off is never presented as revoking. The `DELETE` response reports the withdrawal state per zone and never claims completion while a director still serves it.

Browser tests (real frontend and backend): revoke DoT, DoH and DoQ; the confirmation declined sends nothing; revoking twice and an unknown protocol; editor and viewer see no Revoke control and the server answers 403 with nothing changed; the audit log records each revocation; disabling the desired setting leaves the authorization active.

## 5. Expiry and teardown safety

Explicit disable, revocation and expiry withdraw the encrypted director services first; backend listeners and certificate dependencies stay until every director that served the protocol confirms (the R6.1 rule, now visible as `withdrawal`). An expired or revoked authorization fails the standalone gate closed: it does not keep serving encrypted DNS to avoid an outage. A director that cannot be reached blocks the teardown and is named. Plain DNS recovery needs no manual step, even in FAULT (the plain-only list passes the gate because it needs no encrypted capability; section 1 recorded it live).

Tests (`backend/tests/test_r62_teardown.py`): desired disable; explicit revocation; expiry; revocation during provisioning and during an active configuration; director unavailable during teardown; director returning; agent restart (reports no service) and manager restart (state is re-read from the database) during teardown; backend teardown waiting for confirmed removal; idempotent repeated revoke and disable; permissions and audit.

## 6. Legacy AdGuard Home migration

A legacy backend is refused until the operator changes two things the agent never changes itself: the admin interface must listen on loopback (the operator turned off *Expose web UI*), and `tls.port_https` must be 0 (the operator backed up the configuration, set it to 0 with AdGuard stopped, and restarted). R6.2 documents both (`r6-runbook.md` §0a) and the page now shows the agent's refusal and the steps. **No protection is relaxed**: nothing overrides an exposed admin interface or an existing HTTPS listener.

## 7. CI flake

`TestBodyAndResourceLimits` failed once in R6.1 (CI 49490325596, a reset during the chunked oversize body) and once in R6.1.1 (CI 49501083154 attempt 1, `gateway_test.go:323: EOF` at the TLS handshake of the "Oversized header" step; attempt 2 passed). Cause: the preceding request still counted against `MaxConnsPerIP: 2` while the server finished closing it, so the next dial could be refused at the handshake. The helper `raw()` now retries the dial for at most 2 s. No assertion about limits, status codes or what reaches AdGuard Home was weakened. Both failures remain recorded; neither was rerun away silently.

## 8. Release blockers (all remain open)

B2 rollback / reboot; B5 fresh port-3000 provisioning; B8 DEV isolation (deferred; the live KMS firewall is not to be modified); dual-stack encrypted interoperability; DoH external admin exposure; client identity; certificate renewal / generation race; multi-director and multi-backend HA; DoQ / QUIC limits; production security assessment. The extended manual T01–T17 / Phase 4B programme is not reopened. No live qualification is claimed from mocked or automated tests.

## 9. Modified historical tests and fixtures (disclosed)

* `backend/tests/test_r6_encrypted.py`: the `host()` fixture helper gained an `rt` parameter and a `runtime()` helper; by default a director with `gate=True` now carries fresh healthy-MASTER runtime evidence, and `gate=False` a FAULT director. No existing assertion was edited.
* `backend/tests/test_r6_api.py::test_status_does_not_claim_convergence_it_has_not_seen`: its "verified" step is **changed**. It asserted Verified from the agent's in-process verification alone, which is exactly the false convergence. It now asserts that in-process verification alone is *not* Verified, then supplies runtime evidence for the Verified and FAULT steps.
* `agent/internal/dohgw/helpers_test.go`: `raw()` retries the dial (section 7).
* `frontend/src/utils/encrypted.js` `convergence()` was extended; the historical unit assertion is unchanged.
* **No golden file was modified.** The keepalived configuration and every golden are byte-identical.
* `frontend/src/locales/nl.js` gained 37 Dutch strings.

## 10. Artifact and CI record

| | |
|---|---|
| Agent source commit (carries the corrected `agent/` tree) | `6aff908f64c15d678a12672dd9d4ff98fa892514` |
| Implementation commit (manager, frontend, workflow, `release/AGENT_COMMIT`) | `af85c8410c531e9478618de894bacc3ba80426e8` |
| Documentation commit | the commit that adds this file (docs only; the candidate is the image built from the implementation commit) |
| Agent version | `0.6.0-rc1-dev.158811f14eb5` |
| Agent build commit stamp (`release/AGENT_COMMIT`) | `6aff908f64c15d678a12672dd9d4ff98fa892514` |
| Agent source tree (`git rev-parse <commit>:agent`) | `158811f14eb5e671c105e5be042b220fd2532128` |
| Toolchain | `go1.26.12` |
| Manager image | `ghcr.io/westridaz/aa@sha256:f1d93dfcf187f5e3fa63bd49fbde593e5b0fe58e89f514a14e5744298799076d` |
| SHA-256 linux/amd64 | `392b2873ee794ad4f99e5b160f07ae98dceb85785edeb92c33b2ba7c3bf49c1b` |
| SHA-256 linux/arm64 | `6b31df70b8c55643431090c6702d751ad4bf0b9c12992bf117c216161a844a69` |
| SHA-256 linux/arm | `d3b9ff2a817b6b8ec80667b8b34d54b414ba7b7fd109a7dd90673e6976a19f02` |
| CI (7 jobs, all success, first attempt) | run `49511417802` |
| Image build | run `49511417708` (success) |
| Release security | run `49511417707` (4 jobs, all success; every image step success, including the new shipped-binary gate check, the register check and the Trivy gate with 0 fixable HIGH/CRITICAL) |

Regression accounting: backend **995** passed (953 + 42); Go **622** `--- PASS` (610 + 12); combined **1,617** (baseline 1,563); frontend unit tests **22** (12 + 10); browser tests **13** (5 + 8); acceptance self-test assertions **31** (unchanged). All baseline tests are present and pass, apart from the one historical assertion changed in section 9.

Local note: the `internal/roles/adguard` package cannot pass in the local scratch toolchain (a stubbed YAML module); CI runs it with the real module and it passed there.

## 11. Focused TEST retest (to resume the existing consolidated acceptance)

Pinned in `docs/design/live-test/env.sh`. Acceptance evidence is bound to the exact candidate and topology: **no PASS carries over from the previous artifact.** The agents must be updated to `0.6.0-rc1-dev.158811f14eb5`.

1. Update the DEV manager and the TEST agents; `./r6-acceptance.sh bind` must print `bound`.
2. Authorize DoT (scope test, short expiry) with the zone marked `test`.
3. Confirm on the TEST-LB, from a shell, that `adguard-admin-agent verify-services` exits 0 **as the keepalived user**, that keepalived leaves FAULT, that both VIPs return, and that the page shows each of: eligible, MASTER, IPv4 and IPv6 held, **Verified** only then. Query DoT over both families from a client (this is the only end-to-end evidence).
4. Revoke from the page and observe: *Revoked*, withdrawal *in progress* then *complete*, services removed from the director before the backend roles. Repeat with the director stopped to see *Withdrawal blocked*.
5. Resume the consolidated acceptance at the checks that depend on a serving encrypted zone.
