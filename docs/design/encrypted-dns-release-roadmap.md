# Encrypted DNS: release-oriented roadmap (native DoT, DoQ, restricted DoH gateway)

> **R6.4, R6.5 and production from 26 December 2026 on:** [consolidated R6.4 roadmap](r64-consolidated-roadmap.md). The text below is kept as it was.

Scope: only what is essential to ship encrypted DNS load balancing safely. Nothing here is implemented yet; this is a plan for approval.
Rules that stay in force: no safety gate is removed to go faster; `main` stays at `7f965a56673b7b967e66d7383a2ede9c54f8d722` until a release candidate is approved;
encrypted services stay **refused by the agent** (`encryptedKindsAvailable = false`) until the activation gates in R1 are implemented and tested; every phase needs automated tests and the six CI jobs plus the image build; each phase stops for approval.

Starting point (done): explicit service model and capability negotiation (P2), TCP and DoT health probes (P3A/3B), safe Keepalived apply transaction (P4A), unicast fix (P4A.1), live evidence for DNS/UDP+TCP 53 (P4B, with waivers; see `encrypted-dns-phase4b-closure.md`).

## Release blockers (a release candidate is impossible while any is open)

| # | Blocker | Closed by |
|---|---|---|
| B1 | Activation gates 1–5 and 7 from the 3B list (fresh capability check across all directors, capability loss/downgrade, no incompatible MASTER, applied-service verification after restart, no false convergence) | R1 |
| B2 | No live-qualified rollback/recovery (waived in P4B) | R1 fault-injection tests **and** one focused scripted live rollback test and one live reboot test; **both must actually pass** (no return to T01–T17) |
| B3 | DoH gateway exposing anything but `/dns-query`, or AdGuard administration reachable through a VIP | R3 |
| B4 | Certificate renewal with no hot reload / no last-good retention | R5 |
| B5 | Fresh AdGuard provisioning failure on web port 3000 | R0: corrected, **live verification pending** |
| B6 | No real AdGuard DoT/DoQ/DoH listener ever exercised through IPVS | R2/R4 lab |
| B7 | Agent release versioning is commit-based, not artifact-based | R6 |
| B8 | Dev manager network isolation not established; no audit evidence that production agents were not contacted (P4B finding 5) | `encrypted-dns-r0.md` section 4: evidence + re-established isolation, without touching the production manager or NPMplus |

## R0 — Close known findings (implemented; see `encrypted-dns-r0.md`)
1. Root-cause and fix the web-port-3000 provisioning failure (finding 1); regression test; keep port 80 documented until fixed.
2. Understand the "sync daemon already running" reload warning; make reload idempotent or document it as benign with a test.
3. Decide the IPv6 link-local VIP correction (finding 2): implement with tests or record as accepted for Keepalived 2.3.x.
4. Operator records the dev isolation deviation (B8).

## R1 — Activation gates and failure-path automation (no new protocol yet)

**Status: implemented and CI-green at the R1 checkpoint (`encrypted-dns-r1.md`); live qualification (B2, B5, B8) still outstanding.**
1. Manager: before any encrypted service is pushed, re-verify capability on **every enabled director** with a fresh `info`; stale or missing = refuse.
2. Capability loss or downgrade after apply: stop pushing, report not-in-sync, never silently drop an encrypted service.
3. Agent: a director that lacks the encrypted capabilities must not become MASTER with an incomplete service set (VRRP priority drop / `track_script` that fails when the applied service set is incomplete). This is the failure mode that causes outages.
4. Applied-service verification after agent restart (persist and re-verify, not just in memory); no false "in sync" during recovery.
5. Fault-injection tests (mocked service manager) for rollback, LKG restore, verification timeout, power loss mid-transaction. Keep the 10 s window.
6. Live (operator-approved minimum, both must pass): one focused scripted rollback test and one reboot test on TEST-LB; around each reload also record `ipvsadm -Ln --daemon` and `net.ipv4.vs.backup_only` before and after (R0 finding 2). Not the full T01–T17 programme.

## R2 — Native DoT (TCP 853) activation

**Status: implemented (disabled by default) and CI-green at the R2 checkpoint (`encrypted-dns-r2.md`); live qualification and R3 activation outstanding.**
Design: IPVS direct routing for TCP/853 to backends terminating TLS themselves (AdGuard Home), health via the existing DoT probe. The director never holds private keys.
1. Lift the agent refusal for `dot` only, behind R1 gates and the capability.
2. Renderer: virtual_server TCP/853 with the DoT probe; both address families; reload/restart classification covered by goldens.
3. Tests: renderer goldens, status/drain, gate refusal when capability is missing, probe failure removes the real server.
4. Live lab (single scripted run): real AdGuard DoT through the VIPs from an external client with system trust store; IPv4 and IPv6.

## R3 — Restricted DoH gateway on each DNS backend (agent-managed)

**Status: implemented (disabled by default) and CI-green at the R3 checkpoint (`encrypted-dns-r3.md`); live qualification and R5 certificate handling outstanding.**
Operator decision: **no TLS termination on the directors.** The IPVS Direct Routing architecture is preserved; directors stay lightweight and never hold a private TLS key. TCP/443 is load balanced by IPVS next to the other services,
and each backend runs the gateway.

Design:
1. **Agent-managed component** (`doh_gateway` role) on every DNS backend. It terminates TLS with the **existing backend service certificate** (the one AdGuard Home's DoT/DoQ use; same files, read-only, no second key).
2. **Request allowlist by construction:** only `GET` and `POST` on exactly `/dns-query` (RFC 8484: `GET ?dns=…`, `POST application/dns-message`). Everything else is answered locally with 404/405 and **never forwarded**: no `/control`, no UI, no other path, no `CONNECT`, no `Upgrade`, no
   absolute-form targets, no encoded or dot-segment variants. Bounded header and body sizes, request and idle timeouts, connection and rate limits.
3. **Forwarding only to a protected local AdGuard Home DNS endpoint** (loopback/Unix socket DNS-over-HTTP or plain DNS on `127.0.0.1`), never to AdGuard's administration listener. No admin credentials are ever sent.
4. **Client identity:** the gateway replaces `X-Forwarded-For`/`Forwarded`/`X-Real-IP` from the client with the real peer address (trusted local proxy integration, e.g. AdGuard's trusted-proxies setting limited to the loopback hop); inbound values are discarded, never appended to.
5. **Exposure guard:** AdGuard's web/admin listener must not be reachable on the VIP. The agent verifies that TCP/443 on the VIP address is served by the gateway and that the admin port is not bound on a client-facing address (bind guard on the backend, and a negative probe from the director side); activation is refused otherwise. IPVS and the director firewall never expose the admin port.
6. **Direct-node health probe:** the director probes each backend's own address (not the VIP) with a strict TLS handshake (system trust store, name verification, no skip-verify) followed by a real DoH query on `/dns-query`, plus a negative check that a non-DNS path is refused. The backend reports **gateway readiness** (listening, certificate loaded and valid, upstream reachable) and is only added to IPVS when ready.
7. **Certificate hot reload:** the gateway reloads on renewal without dropping established connections, keeps the last good certificate if the new one is invalid or mismatched, and reports certificate state in status (R5).
8. **Strict TLS validation:** TLS 1.2+ (1.3 preferred), no weak ciphers, ALPN `h2`/`http/1.1`, no renegotiation, no session tickets across certificates beyond the standard lifetime.
9. **Activation is gated:** DoH stays refused until the gateway, certificate handling (R5) and exposure protections all exist and pass their tests. R3 activation is explicitly gated on the R5 certificate requirements.
Tests: path/method allowlist matrix (encoded paths, `//`, `..`, smuggling, `Host` mismatch, absolute-form, `Upgrade`), forwarded-header replacement, size and timeout limits, HTTP/2, readiness gating, admin-port non-exposure, certificate reload and last-good retention, probe positive and negative. Security review before activation.

## R4 — Native DoQ (UDP 853)

**Status: implemented (disabled by default) and CI-green at the R4 checkpoint (`encrypted-dns-r4.md`); live qualification outstanding. The affinity design differs from item 1: see that document, section 5 (no IPVS persistence; per-flow mapping, documented limits).**
Hardest because QUIC connections are bound to 4-tuples and clients may migrate.
1. Affinity: IPVS UDP persistence (source-based) so a connection stays on one backend. **Operator decision: connection resets during client address migration are accepted for the first release and documented as a limitation; transparent QUIC connection migration is not promised.** Failover behaviour is defined and tested (backend removal resets its connections; clients retry), and security limits (rate, amplification, handshake limits) are set.
2. Strict QUIC health probe (QUIC handshake with certificate and name verification + one query), modelled on the DoT probe; fail closed.
3. Renderer for UDP/853 alongside TCP/853 (coexist, already allowed by the service model); tests and goldens.
4. Live: DoQ client against real AdGuard through the VIP; failover and backend removal behaviour recorded.

## R5 — Certificates

**Status: implemented (disabled by default) and CI-green at the R5 checkpoint (`encrypted-dns-r5.md`); live qualification and activation outstanding.**
1. Hot reload with last-good retention: a failed renewal must never replace a working certificate; the previous one is kept and used.
2. Expiry monitoring surfaced in status; alert before expiry (threshold decided by operator).
3. Test: renewal, bad renewal (mismatched key, wrong name, expired), recovery. Existing receiver (`adguard-cert-deploy`) behaviour preserved.

## R6 — Deployment and release qualification
1. Artifact-based agent versioning (`agent-release-versioning-roadmap.md`) so a docs-only commit no longer creates a new version.
2. Upgrade path: capability-gated, canary on one director first, rollback = previous binary kept by the updater (today the self-update keeps **no** backup; fix or document).
3. Multi-director failover and incompatible-standby prevention (lab, one scripted run each); multi-backend distribution (lab).
4. Release notes list exactly what is live-qualified and what only has automated coverage.

## Critical security checks (every encrypted phase)
- Director holds **no private key** (DoT/DoQ terminate on backends); the DoH gateway key, if any, is mode 0600 root-only and covered by backup rules.
- No administration endpoint reachable through any client-facing VIP, port 443 especially; scan the VIP from outside before each release.
- TLS: modern minimum version, SNI/name verified by probes against the system trust store; no verification disabled anywhere.
- Gateway: allowlist by construction, bounded requests, no credential forwarding, no open redirects.
- Rate/connection limits on the VIPs; amplification review for UDP 853.
- Dependency and image review (CI image digest pinned; govulncheck / pip audit as CI steps if not present).
- Secrets: nothing in logs or status; backups of keys encrypted.

## Deployment requirements
- Ubuntu 24.04/26.04 amd64 directors, Keepalived 2.3.x, `ip_vs` modules, root-owned agent path (script security).
- Each backend: AdGuard Home (or compatible) with DoT/DoQ listeners and a valid certificate for the service name; directors trust the issuing CA via the system store.
- Certificate distribution through the existing receiver; firewall rules for 53, 853 (TCP/UDP) and 443 (gateway only).
- Manager and all agents at a capability-compatible version before activation; activation per zone, canary first.

## Operator decisions (approved)
1. Live recovery minimum: one focused scripted live rollback test and one live reboot test; both must pass before blocker B2 closes. No return to the extended manual programme.
2. DoH: **no director-side TLS termination.** Gateway on each backend, agent-managed, IPVS-load-balanced TCP/443 (R3 above).
3. DoQ: connection resets on client address migration accepted for the first release and documented; affinity, failover, strict QUIC probes and security limits implemented.
4. Order: R0, R1, R2, R3, R5, R4, R6. R3 activation stays gated until the R5 certificate requirements are satisfied.

## R6 — Release engineering, manager integration and release-candidate preparation

**Status: R6.1 release candidate prepared (`encrypted-dns-r61.md`), after the R6 checkpoint (`encrypted-dns-r6.md`): release candidate `0.6.0-rc1` for operator-controlled TEST qualification. Nothing is deployed, activated or merged. F-1 (pip and its vendored setuptools) is closed; F-2 (unfixed Debian base packages) is recorded finding by finding and accepted for TEST only; all 20 live acceptance checks (`docs/design/live-test/r6-acceptance.sh`, runbook `r6-runbook.md`) are UNVERIFIED; two checks (DoQ behaviour, AdGuard QUIC amplification) are unqualified and keep their release blockers open.**


**R6.2 (live corrections): the standalone VRRP gate now loads the persisted authorization, the manager reports Verified only from fresh runtime evidence of a confirmed VIP owner, and revocation works from the page (`encrypted-dns-r62.md`). New agent artifact `0.6.0-rc1-dev.158811f14eb5`; earlier acceptance evidence is stale; all release blockers stay open; nothing deployed or merged.**

**R6.2.1: legacy plain-DNS directors now report runtime evidence (`encrypted-dns-r621.md`); candidate agent `0.6.0-rc1-dev.aa5258d86fd1`; blockers open; nothing deployed or merged.**

**R6.2.2: DoH compatibility with AdGuard Home schema 35, bounded retry of deterministic failures, automatic status refresh, the Overview Active operations card and a detailed provisioning view (`encrypted-dns-r622.md`); the live R6.2.1 DoH failure is recorded there. Candidate agent `0.6.0-rc1-dev.b9cbb8f9252d`; live DoH unverified; blockers open; nothing deployed or merged.**

**R6.2.3: manager-only correction: DoH/DoQ TLS names accepted by the manager, an invalid desired director spec no longer blinds runtime collection (exact reason shown), manager-to-agent decode check (`encrypted-dns-r623.md`). Agent `0.6.0-rc1-dev.b9cbb8f9252d` unchanged; DoH through the VIPs unverified; blockers open; nothing deployed or merged.**

**R6.2.4: Encrypted DNS page redesign and AdGuard Home LAN/VIP administration (`encrypted-dns-r624.md`). TEST release-candidate checkpoint, tested head `2641a4e`; new agent `0.6.0-rc1-dev.e1d66fefe51d` (`admin-access.v1`); manager image `sha256:4181ae6c...`. CI, image build and release-security pass, with CVE-2026-91094 (dpkg) accepted conditionally for ISOLATED TEST qualification only (expires 2027-01-15, not for production). Management access is NOT live verified. Outstanding PRODUCTION requirement (separate from the ten formal blockers): certificate-validated HTTPS for VIP administration and a protected director-to-backend management transport; both use plain HTTP today and are restricted to isolated TEST management networks. The ten formal production release blockers stay open; nothing deployed or merged.**

**R6.2.6: secure management transport implemented and CI-qualified (HTTPS on IPv4/IPv6 literals via a separate management CA, mutual-TLS director-to-backend hop via a hop CA, optional managed redirect, certificate-role readiness fix; `encrypted-dns-r626.md`). Tested head `7131999`; agent `0.6.0-rc1-dev.971c77dafd5e`; manager image `sha256:67996dff...`. Implementation tests only: NO live deployment evidence, so the production management-transport requirement and all ten blockers stay open; nothing deployed or merged.**

**R6.2.6 focused live acceptance (16 December 2026): secure management (HTTPS direct and VIP over IPv4/IPv6, authenticated hop, redirects) live-tested successfully; redirect, untrusted-source denial, plaintext-hop refusal, DNS continuity and DoH isolation were live-measured, CA trust and UI certificate status are operator-reported (`encrypted-dns-r626.md` section 11). The manager-only update did NOT clear the old TEST-DNS upgrade operation (earlier prediction withdrawn); the agent update did. Restart persistence, revocation on established connections, renewal lifecycle, failover, withdrawal/rollback and more unauthorized-identity cases remain pending. Not full production qualification; all ten blockers and the production management-transport requirement stay open. Pins, artifacts and CVE-2026-91094 expiry (15 January 2027) unchanged.**

**R6.2.7: internal health-check identity (managed AdGuard Home client `AdGuard Admin health check`, native query-log and statistics exclusion, preserved 5 s interval), upgrade reconciliation (superseded records), Query Log layout fix, shadow-utils remediation (temporary checksum-pinned package upgrade) and the TEST-only SQLite CVE-2026-119586 acceptance: CI-qualified as a TEST candidate (`encrypted-dns-r627.md` section 12). Tested head `0ebc107`; CI `49779619059` 8/8, image build `49779618736`, release-security `49779618756` 4/4 (0 fixable, 0 unreviewed, 0 blockers, 49 accepted TEST-only); agent `0.6.0-rc1-dev.1f8bd9f2f2f7`; manager image `sha256:fae884a8...`. Implementation tests only: NO R6.2.7 live evidence, the readiness semantics and the multi-director automatic-upgrade limitation are documented as open, and all ten blockers stay open. Nothing deployed or merged; the next step is the operator's live acceptance (section 14). CVE-2026-91094 expiry (15 January 2027) unchanged.**

**R6.2.7 live acceptance (16 December 2026, isolated TEST, operator-confirmed, not independently captured): manager updated and healthy; both TEST agents updated; no stuck upgrade operation in Overview; Query Log full width; dedicated health-check client provisioned; native query-log and statistics exclusion verified, and switched independently; restart persistence; IPv4/IPv6 DNS, DoT, DoH and DoQ; HTTPS management and redirects; CLEAN servers unchanged (`encrypted-dns-r627.md` section 14.1, which lists the checklist cases NOT covered and therefore unverified). Artifacts, the 2,081 regression baseline and the security register (49 TEST-only acceptances, both dpkg and SQLite expiries 15 January 2027) unchanged. Not production qualification: all ten blockers, the readiness-semantics limitation and the multi-director automatic-upgrade issue stay open. Next: the acceptance plan for the outstanding R6.2.6 management-transport gaps and B2 rollback/reboot recovery (`encrypted-dns-next-acceptance-plan.md`; written, not started, nothing implemented).**

**R6.3 proposal (16 December 2026): optional managed Unbound role (fresh native install, safe adoption of the existing TEST-DNS Unbound, loopback-only, transactional configuration, DNSSEC, optional local DoT, optional AdGuard upstream) is a DESIGN PROPOSAL ONLY (`r63-managed-unbound-proposal.md`): no implementation, deployment or merge until the operator reviews and approves it. The R6.2.7 checkpoint (2,081 tests) and all ten blockers are preserved; the acceptance plan for the outstanding R6.2.6 management-transport gaps and B2 is in `encrypted-dns-next-acceptance-plan.md` (plan only).**

**R6.2.5 (partial): stuck agent-upgrade confirmation fixed (role routes and status shapes), Details navigation and not-found route, light theme, optional query-log filter for the agent's DoH-gateway readiness probe (`encrypted-dns-r625.md`). Tested head `d76c40e`; agent unchanged (`0.6.0-rc1-dev.e1d66fefe51d`); manager image `sha256:3a0b6dc6...`. The secure management transport (HTTPS VIP, protected hop, redirect) is design only: the production management-transport requirement and all ten blockers stay open; nothing deployed or merged.**

**R6.3 C0 (16 December 2026): real-binary verification complete in disposable environments (`encrypted-dns-r63-c0-findings.md`, runs `49788080329` and `49789906041`). No product code, no TEST-DNS change. C1 to C8 are NOT started; the revised C1 plan awaits operator approval. R6.2.7 (2,081 tests), all ten blockers and the finding register are unchanged.**

**R6.3 C1 (16 December 2026): Unbound data model, capability negotiation and READ-ONLY discovery implemented and qualified in CI (`encrypted-dns-r63-c1.md`; tested commit `4e1e103`, CI `49804774258`, image `sha256:28df6d47...`, agent `0.6.0-rc1-dev.f25320a8b9a7`; 2,145 tests = 2,081 + 64). Not accepted live: awaits the operator's read-only acceptance on TEST-DNS and a separate approval for C2. Nothing installs, adopts, configures, restarts or applies anything. All ten blockers, the finding register and the 49 TEST-only acceptances are unchanged; nothing merged or deployed.**

**R6.3 C1 live (16 December 2026, operator-supplied): core read-only discovery PASSED on TEST-DNS (no snapshot differences; Discovered, unmanaged; hash `a21717e27118`). Remaining C1 acceptance cases (hash stability, AdGuard upstream preservation, DNS continuity, viewer authorization, agent unavailability and recovery) are OPEN. C2 not started and needs separate approval. Artifacts, 2,145-event baseline, 49 acceptances, ten blockers, CLEAN-LB and CLEAN-DNS unchanged.**

**R6.3 C1 CLOSED (16 December 2026): live acceptance complete. Core results are operator-supplied terminal/browser evidence; the remaining eight checks (hash stability, AdGuard upstream preservation, DNS continuity over ten transport combinations, failed discovery preserving the last observation, agent recovery, Unbound process preservation, viewer authorization, discovery authorization restrictions) are operator-confirmed, with no captured output. C1 artifacts (image `sha256:28df6d47...`, agent `0.6.0-rc1-dev.f25320a8b9a7`) and the 2,145-event baseline are the live-accepted candidate. C2 (automated native installation on fresh hosts) is authorized and in progress; nothing merged or deployed.**

**R6.3 C2 QUALIFIED in CI and on disposable real hosts, REVISED after the port-53 review (16 December 2026; `encrypted-dns-r63-c2.md`): automated native Unbound installation on fresh agent-managed hosts, off by default; supported beside AdGuard Home on port 53 and the systemd-resolved stub without changing either (proved by unit tests and by real runner VMs). Candidate: tested commit `f0df6a8`, CI-tested head `8400b32`, CI `49876550672`, image `49876550370` (`sha256:9feb4305...`), release-security `49876550464` (FIXABLE 0, BLOCKERS 0, 49 TEST-only), live `49876550207` and `49881794994`; agent `0.6.0-rc1-dev.0cdaa3a3c2d3`; 2,241 tests = 2,145 + 96. The first C2 candidate (`0.6.0-rc1-dev.88f82f6e47ee`) is superseded. Managed install only on amd64 real-VM-verified Ubuntu 26.04/24.04/22.04 and Debian 13/12. NOT accepted live. The C1 rollback digest `28df6d474033...` was verified against the C1 CI logs. C3 to C8 not started; ten blockers, 49 acceptances and `aa/main` unchanged; nothing merged or deployed.**

**R6.3 C2 live finding (16 December 2026, operator-measured on TEST-UNBOUND): fresh-host AdGuard Home first run failed beside the systemd-resolved stub (`listen udp 0.0.0.0:53: address already in use`). Fixed with an explicit-bind policy and real first-run tests (`encrypted-dns-r63-c2.md` section 16); B5 stays open with widened criteria, ten blockers unchanged. Third candidate: head `da7f195`, agent `0.6.0-rc1-dev.5cd90573562e`, image `sha256:da9ee665...`, CI `49927233957`, release-security `49927233774` (FIXABLE 0, BLOCKERS 0, 49 TEST-only; a new `vite` advisory was fixed, not accepted); 2,262 tests = 2,241 + 21. The previous two candidates are superseded. C2 live acceptance PENDING; C3 to C8 not started; nothing merged or deployed; `aa/main` unchanged.**

**R6.3 C2 live (17 December 2026, operator-measured on TEST-UNBOUND): the first-run correction passed and recovered without reinstall; the C2 approval and the automated installation succeeded (Unbound PID 7255, AdGuard Home and systemd-resolved untouched, resolv.conf unchanged), but the MANAGER did not recognise the finished installation (Installing, unmanaged, Active operations stuck). Cause: the manager judged the phase from the agent's PUT acknowledgement (HTTP 202, no state) instead of GET (`encrypted-dns-r63-c2.md` section 17). Fixed in the manager only; the agent is unchanged (`0.6.0-rc1-dev.5cd90573562e`). Fourth candidate: head `689083e`, image `sha256:2aac083b...`, CI `49949420539`, release-security `49951679567` (FIXABLE 0, BLOCKERS 0, 49 TEST-only); 2,286 tests = 2,262 + 24; the real manager, real agent binary and real Unbound reconcile on 2 runner VMs and 5 QEMU guests with a real reboot (run `49944024045`). Third candidate superseded. B5 stays open; ten blockers unchanged; C2 live acceptance PENDING; C3 to C8 not started; nothing merged or deployed; `aa/main` unchanged.**

**R6.3 C2 CLOSED (17 December 2026): live acceptance complete on TEST-UNBOUND with the fourth candidate (`encrypted-dns-r63-c2.md` section 18). The manager reconciliation correction, a real VM reboot (all services back by themselves; Unbound PID 1126, AdGuard Home 1242, agent 1243, systemd-resolved 604; DNSSEC and IPv4/IPv6 checks passed; preserved checksums) are operator-measured; agent and manager restart persistence and the five remaining cases (Managed and Ready after reboot, existing-installation protection, load-balancer restrictions, older-agent protection, viewer authorization) are operator-confirmed only. Both live defects (fresh-host provisioning, installation reconciliation) stay recorded with their recoveries. Live-accepted pins in `env.sh` updated (image `sha256:2aac083b...`, agent `0.6.0-rc1-dev.5cd90573562e`, head `689083e`). NOT production qualification: all ten blockers, the 49 TEST-only acceptances and both 2027-01-15 expiries unchanged; `aa/main` unchanged; nothing merged or deployed by us.**

**R6.3 consolidated roadmap (17 December 2026; `r63-consolidated-roadmap.md`, requirements only): Resolver interface reorganization (tabs, health and ownership summary, one state vocabulary, the two "What was verified" sections distinguished, statistics), NPMplus centralized certificate integration as a new formal checkpoint (R-CERT; the FourNine sync keeps running untouched; five trust domains kept separate; no key in logs or the UI), improved fresh-host provisioning overview, CLEAN environment unchanged, and the coverage matrix for retiring the original FourNine deployment package (`fournine-zip-retirement-matrix.md`; the package has not been read and is not marked obsolete). Only C3 is authorized to be implemented.**


R6.3 C3 (adoption of an existing Unbound): QUALIFIED CANDIDATE on disposable hosts, head `9970ee4a84e022258954846a16ebf9580aa3ff93`, agent `0.6.0-rc1-dev.7c13af2b6283`, image `ghcr.io/westridaz/aa@sha256:2276f2e3f77c7d28b2f2d37e52698c1d3ea8c6de66939ee26fcd79be20cefc05`. See `encrypted-dns-r63-c3.md` for evidence, disclosures and the TEST-DNS live acceptance runbook. Live acceptance on TEST-DNS is pending operator execution. All ten production blockers remain open. C4–C8 not started.

R6.3 C3 second revision (after the operator review): QUALIFIED CANDIDATE on disposable hosts, head `a040461692d580582f2c4c6766a1e0787abd340d`, agent `0.6.0-rc1-dev.a185588ef537`, image `ghcr.io/westridaz/aa@sha256:7da1c7d92ed2fb33ddaaacbc3a014ad042cc2bfd85495cd46398a5dfed12c9a8`. Hash-only rollback record, real manager→agent→Unbound adoption tests, TEST-DNS runbook corrected (5335/8535). Only runbook Part A (discovery, observe-only) is to be run on TEST-DNS. Supersedes `9970ee4a`. All ten production blockers remain open; C4–C8 not started.

R6.3 C4 (managed Unbound configuration lifecycle; operator authorization of 17 December 2026): IMPLEMENTED, qualification on disposable hosts in progress, awaiting operator review (`encrypted-dns-r63-c4.md`: 17-option reload-class catalog, ownership targets never merged, durable reconciled operations, rollback, runbooks for TEST-UNBOUND and TEST-DNS). C3 closed on the operator's visual verification only. C5 to C8 and R-CERT not started; ten blockers, 49 acceptances, both 2027-01-15 expiries and `aa/main` unchanged.
