# Encrypted DNS: release-oriented roadmap (native DoT, DoQ, restricted DoH gateway)

Scope: only what is essential to ship encrypted DNS load balancing safely. Nothing here is implemented yet; this is a plan for approval.
Rules that stay in force: no safety gate is removed to go faster; `main` stays at `7f965a56673b7b967e66d7383a2ede9c54f8d722` until a release candidate is approved;
encrypted services stay **refused by the agent** (`encryptedKindsAvailable = false`) until the activation gates in R1 are implemented and tested; every phase needs automated tests and the six CI jobs plus the image build; each phase stops for approval.

Starting point (done): explicit service model and capability negotiation (P2), TCP and DoT health probes (P3A/3B), safe Keepalived apply transaction (P4A), unicast fix (P4A.1), live evidence for DNS/UDP+TCP 53 (P4B, with waivers; see `encrypted-dns-phase4b-closure.md`).

## Release blockers (a release candidate is impossible while any is open)

| # | Blocker | Closed by |
|---|---|---|
| B1 | Activation gates 1–5 and 7 from the 3B list (fresh capability check across all directors, capability loss/downgrade, no incompatible MASTER, applied-service verification after restart, no false convergence) | R1 |
| B2 | No live-qualified rollback/recovery (waived in P4B) | R1 fault-injection tests **and** one live rollback + one live reboot test on TEST-LB (small, scripted) |
| B3 | DoH gateway exposing anything but `/dns-query` | R3 |
| B4 | Certificate renewal with no hot reload / no last-good retention | R5 |
| B5 | Fresh AdGuard provisioning failure on web port 3000 | R0 |
| B6 | No real AdGuard DoT/DoQ/DoH listener ever exercised through IPVS | R2/R4 lab |
| B7 | Agent release versioning is commit-based, not artifact-based | R6 |
| B8 | Dev/lab isolation not verified (P4B finding 5) | R0 |

## R0 — Close known findings (small, first)
1. Root-cause and fix the web-port-3000 provisioning failure (finding 1); regression test; keep port 80 documented until fixed.
2. Understand the "sync daemon already running" reload warning; make reload idempotent or document it as benign with a test.
3. Decide the IPv6 link-local VIP correction (finding 2): implement with tests or record as accepted for Keepalived 2.3.x.
4. Operator records the dev isolation deviation (B8).

## R1 — Activation gates and failure-path automation (no new protocol yet)
1. Manager: before any encrypted service is pushed, re-verify capability on **every enabled director** with a fresh `info`; stale or missing = refuse.
2. Capability loss or downgrade after apply: stop pushing, report not-in-sync, never silently drop an encrypted service.
3. Agent: a director that lacks the encrypted capabilities must not become MASTER with an incomplete service set (VRRP priority drop / `track_script` that fails when the applied service set is incomplete). This is the failure mode that causes outages.
4. Applied-service verification after agent restart (persist and re-verify, not just in memory); no false "in sync" during recovery.
5. Fault-injection tests (mocked service manager) for rollback, LKG restore, verification timeout, power loss mid-transaction. Keep the 10 s window.
6. Live: one scripted rollback test and one reboot test on TEST-LB (the minimum that replaces the waived T-tests; not the full programme).

## R2 — Native DoT (TCP 853) activation
Design: IPVS direct routing for TCP/853 to backends terminating TLS themselves (AdGuard Home), health via the existing DoT probe. The director never holds private keys.
1. Lift the agent refusal for `dot` only, behind R1 gates and the capability.
2. Renderer: virtual_server TCP/853 with the DoT probe; both address families; reload/restart classification covered by goldens.
3. Tests: renderer goldens, status/drain, gate refusal when capability is missing, probe failure removes the real server.
4. Live lab (single scripted run): real AdGuard DoT through the VIPs from an external client with system trust store; IPv4 and IPv6.

## R3 — Restricted DoH gateway
Problem: DoH is HTTPS on 443; passing 443 straight through would expose AdGuard's admin UI/API through the client-facing VIP. Required: a gateway on the director (small reverse proxy, TLS terminated with the service certificate) that allows **only** `GET/POST /dns-query` (and nothing else: no `/control`, no UI, no redirects), forwards to a backend DoH or to plain DNS, with request-size and rate limits, and no admin credentials ever forwarded.
1. Agent role `doh_gateway` with an allowlist-by-construction route table; everything else returns 404 without touching a backend.
2. Tests: path/method allowlist (including encoded paths, `//`, `..`, HTTP/1.1 smuggling, `Host` mismatch), body size, timeouts, HTTP/2; an explicit test that every AdGuard admin path is unreachable.
3. Security review before activation (see Security checks).
4. Live: DoH through the VIP; admin path through the VIP must fail.

## R4 — Native DoQ (UDP 853)
Hardest because QUIC connections are bound to 4-tuples and clients may migrate.
1. Decide affinity: IPVS UDP persistence (source-hash/`persistent`) so a connection stays on one backend; document that connection migration to a new source address may reset the connection (client retries).
2. DoQ health probe (QUIC handshake + one query), modelled on the DoT probe; fail closed.
3. Renderer for UDP/853 alongside TCP/853 (coexist, already allowed by the service model); tests and goldens.
4. Live: DoQ client against real AdGuard through the VIP; failover and backend removal behaviour recorded.

## R5 — Certificates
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

## Decisions needed from the operator
1. Is one live rollback and one live reboot test (R1.6) acceptable as the minimum to close B2, or is a documented permanent waiver preferred (it would stay a release-note limitation)?
2. DoH gateway: terminate TLS on the director (needs the key there) or relay to a backend DoH endpoint? Recommendation: terminate on the director with a dedicated certificate, forwarding plain DNS to backends.
3. DoQ affinity: accept "migration may reset" (recommended) or require migration-safe routing (large work, not recommended for first release).
4. Order: recommended R0, R1, R2 (DoT), R3 (DoH), R5, R4 (DoQ), R6. DoQ last because it is the riskiest and least essential.
