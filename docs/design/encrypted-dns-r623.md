# Encrypted DNS — R6.2.3: manager encrypted-service validation and reconciliation correction

**Status: manager-only release candidate prepared, nothing deployed.** The agent is unchanged (`0.6.0-rc1-dev.b9cbb8f9252d`). Every release blocker stays open. No live qualification is claimed from CI or seeded tests.

## 1. Live observations bound to R6.2.2 (operator, 15 Dec 2026) — recorded separately

**Succeeded (actual):** automatic page refresh; the Overview Active operations card; expandable provisioning detail; separate page, manager and agent timestamps; AdGuard Home v1.0.2 (schema 35) DoH configuration with `http.doh.insecure_enabled: true` persisting; the restricted DoH gateway ready.

**Succeeded (actual), direct backend DoH queries at 18:06:55 CET:**
- IPv4 `10.0.1.175:443` — TLS 1.3, HTTP/2 POST, HTTP 200, certificate trust and hostname verified, NOERROR, DNSSEC AD, 7.4 ms.
- IPv6 `2a02:a469:614a:1001::175:443` — the same results, 6.7 ms.

The R6.2.2 schema-compatibility failure is resolved on the real backend. **DoH through the VIPs has not worked and is not claimed.**

**Failed (actual), DoH through the VIPs:** provisioning stayed at 4 of 5 stages (80%). IPv4 and IPv6 DoH queries through the VIP failed because the TCP 443 IPVS services were never installed. TEST-LB held only six virtual services (IPv4/IPv6 UDP 53, TCP 53, TCP 853, all weights 1); `verify-services` exit 0; both VIPs held. A direct mTLS `GET /v1/keepalived` returned fresh evidence (eligible, keepalived active, MASTER derived, both VIPs owned, `checked_at` 2026-12-15T17:07:04Z, applied services dns-udp, dns-tcp, dot, matching desired and applied hashes), yet the manager showed stale director evidence (`last_synced` 16:55:59, `in_sync` 1, stored `checked_at` 16:55:59Z).

Manager log, about every 60 s from 18:08 to 18:16 CET:
`ValueError: services[3] (doh): tls_name only applies to dot, doh and doq services` from the load balancer reconcile.

## 2. Root cause (confirmed in source)

1. `validate_services()` (`backend/app/capabilities.py`) accepted a TLS name only for `dot`; the `elif svc.get("tls_name")` branch therefore rejected the name the manager itself puts on every DoH and DoQ service (`director_services`), with a message that contradicted its own condition. The agent decoder (`keepalived/services.go`) accepts an optional, validated name for DoH and DoQ. So the manager could never build a spec containing DoH.
2. The exception was raised in `_lb_plan`, before the reconcile ever contacted the director. The whole task died, so the director's healthy runtime was never collected or stored: stale evidence, and the previous `in_sync=1` kept.

Source identity: at the published R6.2.2 head `bdab180` line 437 of `hosts.py` is the `validate_services(...)` call inside `keepalived_spec`; the raising line is in `capabilities.py`. The pasted traceback therefore appears to omit its middle frame; the code in the pinned repository and the traceback agree. The published image's contents were not opened directly here.

## 3. Changes (manager only; `agent/` untouched)

- **Validation:** DoT requires a valid name; DoH and DoQ validate and lowercase a name when present and may omit it (the agent then fails closed on the probe, as before); a name on plain DNS is still refused. DoQ UDP 853, protocol/port rules, conflict detection, required plain DNS, authorization and TEST/production scope, fail-closed handling are unchanged. The name is never dropped and certificate verification is not touched.
- **Reconciliation isolation:** if the desired director spec cannot be built, the plan carries the error and no spec. The manager sends nothing (the director keeps its last known good configuration, and is not told to stand down), reads the director's actual state and stores it exactly as received, records the desired side as failed (`last_error` = "desired configuration rejected by the manager: …", `desired_hash` empty, `in_sync` false). If the read fails nothing is stored, so no freshness is invented. Other directors and zones are unaffected; the 180 s freshness rule is unchanged.
- **Visibility:** the protocol gets a `director_spec` failure naming the director and the exact error; the DoH directors stage is `failed` (4 of 5, 80%), the operation is Blocked, and the Overview card shows "Why it is blocked: <director>: <error>". A protocol the director already serves (DoT) is not reported as failed and stays distinguishable. There is no Retry button for it (the operator corrects the configuration; the next pass applies it), and the retry endpoint answers 409. Verified is never shown.
- **Minor UI:** DoH gateway reads "Off" when DoH is disabled; the Active operations grid no longer leaves a grey area beside a single card; the last-updated time follows the configured time format; 5 Dutch strings.

## 4. Verification

- **Backend 1,025 → 1,065 (+40):** validator per protocol (valid, normalised, invalid, missing, inappropriate, unauthorized, unchanged rules); the production path (`director_services` → `_lb_plan`) for DoT, DoH, DoQ, DNS+DoT+DoH and DNS+DoT+DoH+DoQ with independent capabilities; reconciliation delivering the generated spec; invalid desired spec without losing fresh collection or keeping `in_sync`; failed read not inventing freshness; healthy DoT distinct from blocked DoH; other zones continuing and recovery after correction; API and Overview feed carrying the exact reason. They fail against the previous validator.
- **Manager-to-agent boundary (new, in the backend CI job):** `.github/scripts/agent_decode_check.sh` exports the specs generated by those tests, copies a Go test into the agent package for the step only, and decodes and renders them with the real agent (`Decode`, `Render`): 6, 6, 6 virtual servers for DNS+one encrypted service, **8 for DNS+DoT+DoH, 10 with DoQ**. The copied file is removed and `git status -- agent` must be empty, so the agent tree identity is unchanged. This passed in CI.
- **Browser e2e 25 → 28:** exact blocked reason in the detail and on the Overview card with no Retry and no Verified; the block clears by itself after correction; gateway Off when DoH is disabled.
- Seeded browser state is synthetic (as in R6.2.2); it proves the interface, not live behaviour.

## 5. Disclosures

- No existing test, fixture or golden was modified; the new tests are additions. The first CI run of the code (`bd5e6dd`, CI 49603977853) failed in the backend job at my own boundary script, which checked for an untouched `agent/` while the copied Go test was still present (the decode tests themselves passed); `0806956` fixes the script. That failed attempt is kept in the history.
- Runs on `0806956` first failed to start (attempts before the last) because GitHub refused them for account billing, not for any check; they were re-run after the Actions budget was raised.
- The new backend CI step uses Go (`setup-go`, version from `agent/GO_VERSION`).

## 6. Open release blockers (unchanged)

B2 rollback/reboot; B5 fresh port-3000 provisioning; B8 DEV isolation; dual-stack encrypted interoperability; DoH external admin exposure; client identity; certificate renewal/generation race; multi-director/multi-backend HA; DoQ/QUIC limits; production security assessment. DoH through the VIPs remains **unverified** until the retest passes.

## 7. Artifacts

| | |
|---|---|
| Tested head / corrective commit | `0806956a5b6c5d4385750bd118b36bbbf3fe9163` (implementation `bd5e6dd9fcc3342a39550c45aa7887c3a172c156`) |
| Manager image | `ghcr.io/westridaz/aa@sha256:f8ed1d7d8eaec14b4f1e7f4537d34123bfa608b81c36f5a3264c670870986d1c` |
| Agent version / source commit / tree | `0.6.0-rc1-dev.b9cbb8f9252d` / `069cdb5d55c075ac093770e08bbaeba610f42db1` / `b9cbb8f9252d1137fd75c9672c04ecc57cdbba83` — unchanged |
| Agent SHA-256 (unchanged) | amd64 `531f7e44739b8e93c540b4333b55cabff5c771fc63d1baa7489bed48bf1337ab`; arm64 `f6b9c613b3f9b1a22dbbe365750ba90d2f70976b797aa7f92008ced655d50ba2`; arm `90fe53b0373161ad8d914274af8ee075c98d64aa85d1d24daa69aeffb3577541` |
| Go toolchain | go1.26.12 |
| CI | run 49604820735, passing at attempt 5 (attempts 1–4 did not start: billing), 8/8 jobs |
| Image build | run 49604820959, passing at attempt 4 (1–3 billing) |
| Release security | run 49604820627, passing at attempt 4 (1–3 billing), 4/4 jobs; manifest and binaries identical to R6.2.2 |
| Earlier run of the same code | `bd5e6dd`: CI 49603977853 (boundary script defect, above), image 49603977872, release-security 49603977856 |

**Regression accounting.** Backend 1,025 → 1,065 (+40). Go `--- PASS` 650 (unchanged; `agent tests` log) — combined 1,715. Frontend unit 39. Browser e2e 28 (+3). Acceptance self-test 31. Real AdGuard Home integration (pinned v1.0.2 and v0.107.73): all pass. CI 8 jobs; release-security 4 jobs. The boundary test is an additional Go test run in the backend job and is counted separately.

## 8. Retest preparation (operator-controlled; not run by Claude)

1. Update the DEV manager to the image above. **The agents need no update** (same agent version and checksums).
2. Confirm the manager log no longer shows `tls_name only applies…` and the load balancer's runtime observation is fresh again.
3. Confirm DoT and plain DNS are still operational.
4. With DoH authorized, confirm the page advances to 5 of 5 and the director shows the TCP 443 services.
5. On TEST-LB confirm all eight IPVS services (UDP/TCP 53, TCP 853, TCP 443, IPv4 and IPv6) and `verify-services` exit 0.
6. Confirm standalone eligibility and both VIPs.
7. IPv4 and IPv6 DoH queries through the VIPs with certificate validation (GET and POST).
8. Confirm external management paths on 443 are denied and DoT still works.
9. DoQ only after the operator has verified DoH.
