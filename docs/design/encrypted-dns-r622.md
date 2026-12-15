# Encrypted DNS — R6.2.2: DoH compatibility and live provisioning visibility

**Status: release candidate prepared, nothing deployed.** Agent `0.6.0-rc1-dev.b9cbb8f9252d`. Every release blocker stays open. No live qualification is claimed from CI or from mocked/seeded tests.

## 1. Live observations bound to R6.2.1 (recorded as observed by the operator, 15 Dec 2026)

R6.2.1 (agent `0.6.0-rc1-dev.aa5258d86fd1`, image `sha256:1b7e453f…`) was deployed by the operator to the DEV manager, TEST-LB and TEST-DNS.

What worked:
- Legacy plain-DNS runtime reporting: the warning disappeared, TEST-LB was eligible, MASTER was derived, both VIPs were held.
- Native DoT activation with a TEST authorization. A temporary outage warning appeared while IPVS was first being programmed (the two TCP 853 services were not yet there); it recovered by itself and the page then showed Verified. **Client-side interruption was not measured, so no claim of uninterrupted availability is made.** The final runtime had all six services (direct routing, weight 1) and `sudo /usr/local/bin/adguard-admin-agent verify-services` exited 0.
- Client queries from KMS at 11:39 CET: `kdig @10.0.1.165 +tls +tls-ca +tls-host=dns-test.fournine.cloud cloudflare.com` gave TLS 1.3, certificate trust and hostname OK, NOERROR, DNSSEC AD, 65.3 ms; the IPv6 query to `2a02:a469:614a:1001::165` gave the same results in 6.1 ms.
- Revocation: the page showed "Authorization revoked", "Withdrawal in progress, directors first", "Withdrawal complete"; both TCP 853 services were removed, four plain services remained, `verify-services` exited 0; plain DNS at 11:45:41 CET: IPv4 NOERROR/AD 2 ms, IPv6 NOERROR/AD 1 ms. DoT was then reauthorized.
- The R6.2 standalone-eligibility, false-convergence and revocation corrections and the R6.2.1 correction were functionally retested successfully.
- With `UI_PROXY_ENABLED=true` on the DEV manager the embedded AdGuard GUI worked, native admin stayed loopback-restricted and direct agent API access needed mTLS. This is **not** a production security qualification.

**What failed (live): DoH.** DoH was enabled and authorized (environment test, `dns-test.fournine.cloud`, TCP 443, certificate warn 14 / critical 5). TEST-DNS runs AdGuard Home v1.0.2, configuration schema 35. Repeatedly from 11:55:34 to 12:00:04 CET, about every 30 s:

```
adguard: converge failed: AdGuardHome.yaml does not carry the DoH policy after the restart (AdGuard Home rewrote it): [allow_unencrypted_doh_off]; the previous AdGuardHome.yaml was restored
doh_gateway: converge failed: the DoH gateway did not become ready: not_ready (forwarding); the failed gateway was removed
```

DoH was never activated. The page showed both VIPs owned, authorization applied, certificates valid, DoT degraded, DoH "provisioning", backend configuration error, and no explanation of why.

## 2. Root cause (verified against the real binaries)

Official release tarballs were downloaded in CI and in the build sandbox and their SHA-256 matched upstream `checksums.txt`:

| AdGuard Home | schema | where the "allow DoH without TLS" switch lives |
|---|---|---|
| v0.107.73 | 33 | `tls.allow_unencrypted_doh` (honoured) |
| v0.107.74 | 34 | migrated to `http.doh.insecure_enabled` (with `http.doh.routes`) |
| v1.0.2 | 35 | `http.doh.insecure_enabled`; **drops** `tls.allow_unencrypted_doh` on restart |

R6.2.1 always wrote the legacy key. v1.0.2 accepted the edit, restarted, rewrote the file without it, and the agent's post-restart verification (correctly) rolled back. A real v1.0.2 migrating a schema-33 file whose legacy key is true produces schema 35 with `insecure_enabled: true`, so the setting survives an upgrade. A config without a `tls` section gets `tls.port_https: 443` filled in by AdGuard Home, which the agent still refuses (the gateway stays the only external DoH exposure); real fixtures therefore set `port_https: 0`.

## 3. Changes

**Schema compatibility (agent).** The policy writer reads `schema_version` and writes exactly one key: `tls.allow_unencrypted_doh` below schema 34, `http.doh.insecure_enabled` from 34 (verified up to 35). Never both. Schema missing, below 23, or newer than verified is refused before any restart (`schema_unsupported`). Unchanged: loopback admin binding required, native `tls.port_https` must be 0, HTTP DoH routes, trusted proxies, DNS config, filters, rewrites, upstreams, users, DoT/DoQ, DNSSEC and unmanaged fields are preserved; AdGuard Home is never downgraded.

**Bounded retry of deterministic failures (agent).** Failures are classified (`schema_unsupported`, `policy_violation`, `config_rewritten`, `persistent_rejection`, `certificate`, `prerequisite_blocked`). A held failure is not re-run (no restart of a healthy service, no gateway recreate) until the desired state, the role's fingerprint (schema, DoH setting and value, `port_https`, admin address, trusted proxies, binary stat or image id, certificate stat) or the certificate changes, an operator calls the retry endpoint, or the slow automatic re-probe (15 minutes) is due. Nothing is permanent. A held failure is persisted and restored at start, so restarting the agent is not a restart loop. The DoH gateway waits, without acting, while the AdGuard policy is held. Other protocols are not reported as failed. New mTLS endpoints `POST /v1/adguard/retry` and `POST /v1/doh-gateway/retry`.

**Manager and interface.**
- `GET /api/encrypted-dns/operations` and `POST /api/encrypted-dns/zones/{zone}/{protocol}/retry` (editor+ / `load_balancers`; 409 if nothing is held; audited as `encrypted.retry`). Viewers see state but no retry control and the server refuses them.
- The Encrypted DNS page refreshes itself (5 s while something is in progress, 30 s idle) with one request in flight, obsolete answers discarded, pause while the tab is hidden, immediate refresh when it becomes visible or after a change, bounded back-off (5 s doubling to 60 s), polling stops on leaving the page and on 401/403, and the manual Refresh button stays. Polling is read-only. It never repaints a dialog, an unsaved edit or the scroll position.
- Three separate clocks are shown and never merged: page refresh, manager collection (`Agent.last_seen`), and agent runtime observation (`runtime.checked_at` of the oldest director). Cached data is never presented as fresh; the 180 s runtime freshness rule is unchanged.
- Overview "Active operations" card (hidden when idle): Encrypted DNS provisioning, withdrawal and agent upgrades; per operation zone, protocol, hostname:port, type, state, "N of 5 stages complete — NN%", current stage, affected server, last observation, error reason, retry state and a link to the detail. No ETA, no smoothing, no invented timestamps. States are shown only when evidenced; missing or stale evidence is "Unknown".
- Expandable per-protocol provisioning detail: the five stages (operator authorization; certificate validation; backend listeners applied; backend readiness; director activation and eligibility), per-server failure with a plain title ("TEST-DNS — AdGuard Home rewrote its configuration without the DoH policy"), the rollback result ("Previous configuration restored"), what to do, retry state and the Retry button. Desired, authorization, deployment and availability stay separate; Verified is never shown from incomplete or stale evidence.
- English and Dutch (82 new strings in `nl.js`), light and dark, desktop and mobile, status never by colour alone.

**Release-security triggering.** The workflow now also runs on push to `testing/**` when agent, backend, frontend, `Dockerfile`, `backend/Dockerfile*`, compose files, `release/**`, `docs/release/**`, `.github/scripts/**` or the workflow itself change; docs-only pushes are excluded; manual dispatch is unchanged and no check was weakened. It triggered by itself on both R6.2.2 pushes and passed.

## 4. Verification

**Real AdGuard Home integration (new CI job "real AdGuard Home integration", build tag `realadguard`).** Pinned, checksum-verified v1.0.2 (`65272303…fec2c`) and v0.107.73 (`bf61a592…7ee4`) linux/amd64 binaries (`agent/testdata/adguardhome-pins.txt`, `.github/scripts/fetch_adguardhome.sh`), isolated temp dirs and ports. All passed in CI run 49540646492: fresh config, restart and YAML persistence for both schemas; migration 33→35 keeping the switch; rollback when the server drops the setting (asserting the exact live failure text); four refused configs (missing, not YAML, unknown newer, too old) with no restart; nonzero native HTTPS port refused; DoT continuity through the policy; a held failure cannot restart-loop the server (counted starts); the real restricted gateway in front of the real daemon answering GET and POST over HTTP/1.1 and h2 with certificate validation, DNSSEC preserved, management paths 404 and the admin port unreachable on the client address.

**Browser acceptance (real Chrome, real SPA and backend, throwaway DB).** 25 tests: the 13 existing plus 12 new — provisioning advances without a reload; a failed configuration names the server and reason with rollback shown and never Verified; the Overview card agrees with the detail and links to it; a verified zone is not listed; stale stays stale and polling never ages data backwards; no overlapping requests and an obsolete response is discarded; polling pauses in a hidden tab, resumes when visible and stops on navigating away; network failure keeps the last answer, backs off and recovers; expired session stops polling; dialog, unsaved edit and scroll survive refreshes; manual Refresh; retry sent by an administrator and refused for a viewer; Dutch, dark, phone-width without overflow.

**What is synthetic.** No agent or AdGuard Home runs in the browser job. The agent-reported state (what a reconcile pass writes to the database) is seeded by `frontend/e2e/seed.py`; everything the interface and manager do with it is real code. The screenshots (desktop and mobile, light and dark, Overview and provisioning detail) are of that seeded state and are labelled as such. Neither the browser tests nor the screenshots are live evidence; the live DoH result is the operator's retest.

## 5. Disclosures

- **Modified existing test:** `frontend/e2e/encrypted-dns.e2e.mjs`, "a TEST authorization does not cover a zone saved as production". It read the server state once after the second save while the first save's success message was still on screen; it failed once in CI (`expected 'off', actual 'blocked'`). It now waits for the server state. The intent is unchanged.
- **Defect in my own new test, found by CI:** `TestAHeldFailureSurvivesAnAgentRestart` used the real clock for the restarted manager against a hold stamped with a fixed clock, so it began failing once real time passed the 15-minute re-probe (it passed locally before then). Fixed by giving both managers the same fixed clock; this produced a second agent commit and a new agent identity, so the first R6.2.2 push (CI run 49539082173, agent tests failed) and the second (49539891820, browser e2e failed on the racing assertion above) are superseded and kept in the history.
- No golden file, fixture or historical assertion was otherwise modified; all other new tests are additions. The `retry` field is omitted when empty, so existing status goldens are unchanged.
- CI gained an eighth job (real AdGuard Home integration); the browser job now exports its throwaway keys and sets `SYNC_INTERVAL_SECONDS=86400` so the background sync cannot overwrite seeded state.
- Not changed: strict config validation, script security, the ten-second verification window, rollback protections, last-known-good, drain preservation, durable applied-service verification, the R1.1 hard VRRP eligibility gate, the 180 s runtime freshness rule, false-convergence protection, TLS verification.

## 6. Open release blockers (unchanged)

B2 rollback/reboot; B5 fresh port-3000 provisioning; B8 DEV isolation; dual-stack encrypted interoperability; DoH external admin exposure; client identity; certificate renewal/generation race; multi-director/multi-backend HA; DoQ/QUIC limits; production security assessment. Live DoH is **unverified** until the retest below passes.

## 7. Artifacts

| | |
|---|---|
| Agent source commit | `069cdb5d55c075ac093770e08bbaeba610f42db1` (agent-only; an earlier agent commit `9dd9d1c…` is superseded by the test-clock fix) |
| Agent source-tree identity | `b9cbb8f9252d1137fd75c9672c04ecc57cdbba83` |
| Agent version | `0.6.0-rc1-dev.b9cbb8f9252d` (previous `…aa5258d86fd1` not reused) |
| Tested head (implementation) | `bdab180d6477f6cc1fd2d4314b239cab90a14936` (manager/UI commit `9cdcef0…`, pin commit `fe223bb…`) |
| Image | `ghcr.io/westridaz/aa@sha256:fe769ea1e002fc8db706e075c3f38574a09eec782716b650f8a042c193e066a1` |
| Agent SHA-256 | amd64 `531f7e44739b8e93c540b4333b55cabff5c771fc63d1baa7489bed48bf1337ab`; arm64 `f6b9c613b3f9b1a22dbbe365750ba90d2f70976b797aa7f92008ced655d50ba2`; arm `90fe53b0373161ad8d914274af8ee075c98d64aa85d1d24daa69aeffb3577541` |
| Go toolchain | go1.26.12 (pinned `agent/GO_VERSION`) |
| CI | run 49540646492, attempt 1, 8/8 jobs green |
| Image build | run 49540646517, attempt 1 |
| Release security | run 49540646656, attempt 1, 4/4 jobs green (triggered automatically by the push) |
| Superseded runs | 49539082173 (agent tests failed: clock-dependent test), 49539891820 (browser e2e failed: racing assertion) |

**Regression accounting.** Backend 1,006 → 1,025 (+19, all passing; ruff clean). Go `--- PASS` 631 → 650 (+19, counted from `go test -race -count=1 -v ./...`); the `realadguard` tests are separate (7 test functions, 13 with subtests, all PASS, plus the gateway test). Frontend unit 22 → 39 (+9 poller, +8 operations). Browser e2e 13 → 25. Acceptance self-test 31 (unchanged). CI jobs 7 → 8; release-security 4.

## 8. Retest preparation (operator-controlled; not run by Claude)

1. Update the DEV manager to the image above.
2. Update the TEST agents to `0.6.0-rc1-dev.b9cbb8f9252d` (check the SHA-256 for the host architecture).
3. Confirm plain DNS and DoT are operational.
4. Confirm the Encrypted DNS page refreshes by itself (last-updated moves, no reload).
5. Confirm the Overview "Active operations" card appears while something is in progress and disappears when idle.
6. Enable and authorize DoH (TEST scope).
7. On TEST-DNS (schema 35) confirm `http.doh.insecure_enabled: true` persists in `AdGuardHome.yaml` after the restart and `tls.allow_unencrypted_doh` is absent.
8. Confirm the restricted gateway becomes ready.
9. Confirm all eight IPVS services (`verify-services` exit 0).
10. Confirm standalone eligibility.
11. Confirm both VIPs are held.
12. Query DoH over IPv4 and IPv6 with certificate validation.
13. Confirm external management paths on 443 are denied.
14. Confirm DoT still works.
15. If provisioning fails, confirm it shows the server and reason, is held after one attempt, and that the journal shows no repeating restart; use Retry once the cause is fixed.
16. DoQ only after DoH has been verified by the operator.
