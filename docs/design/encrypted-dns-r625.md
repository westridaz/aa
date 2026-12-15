# R6.2.5: stuck upgrade fix, navigation, light theme, health-check filter, and the secure management transport design

Status: TEST release-candidate **checkpoint, partial**. Sections 3, 4, 5 and the health-check filter are implemented and
tested. **Section 6 (HTTPS VIP administration, protected director-to-backend hop, redirect) is NOT implemented in this
checkpoint**: only its design is recorded here. The production management-transport requirement stays open.
All ten formal production release blockers stay open (B2 rollback/reboot; B5 fresh port-3000 provisioning; B8 DEV
isolation; dual-stack encrypted interoperability; DoH external admin exposure; client identity; certificate
renewal/generation race; multi-director/multi-backend HA; DoQ/QUIC limits; production security assessment).
No merge, no deployment, no production activation, `aa/main` unchanged. The agent is unchanged (same identity as R6.2.4).

## 1. Actual R6.2.4 live evidence (15-16 Dec 2026, operator-reported)

Infrastructure: TEST-LB 10.0.1.170 / 2a02:a469:614a:1001::170; TEST-DNS 10.0.1.175 / 2a02:a469:614a:1001::175;
TEST VIP 10.0.1.165 / 2a02:a469:614a:1001::165; TLS name `dns-test.fournine.cloud`; AdGuard Home v1.0.2, schema 35.
The R6.2.4 manager and both TEST agents were updated on 15 Dec 2026; the CLEAN agents were deliberately left unchanged.

- **Frontend (observed live):** collapsible zones, compact summaries, all six tabs, compact completed provisioning, automatic
  refresh indicator, CLEAN warnings visible while collapsed, TEST Healthy, DoT/DoH/DoQ Verified, both management modes with
  desired and observed readiness, management URLs and Open AdGuard Home buttons, dark mode substantially improved.
  Comprehensive live mobile and multi-browser acceptance was **not** performed.
- **Management configuration:** direct backend HTTPS TCP 9080; VIP HTTP TCP 9080; internal hop TCP 9081; backend `test-dns`;
  failover disabled; trusted `10.0.100.0/24` and `2a02:a469:614a:100::/64`. The authorized Windows PC reached
  `https://10.0.1.175:9080`, `https://[2a02:a469:614a:1001::175]:9080`, `http://10.0.1.165:9080`,
  `http://[2a02:a469:614a:1001::165]:9080`. Certificate hostname/IP validation of the HTTPS connections is **not claimed**:
  the Let's Encrypt certificate covers `*.fournine.cloud` and `fournine.cloud` and has no IP SANs.
- **Exposure combinations:** all four direct/VIP on/off combinations PASS. With both off, `ss -lntp | grep -E ':(9080|9081)\b'`
  printed nothing on TEST-LB and TEST-DNS. All ten IPVS services stayed present with weight 1; `verify-services` exit 0.
- **DNS continuity** (16 Dec 2026 00:02:28 CET, both management modes withdrawn): plain UDP and TCP, DoT, DoH POST and DoQ over
  IPv4 and IPv6, all ten PASS (CA and hostname verification on; TLS 1.3, HTTP/2, QUICv1; NOERROR with DNSSEC AD). Individual
  timings, not benchmarks: DoT 9.0/7.1 ms, DoH 101.1/107.6 ms, DoQ 7.1/148.7 ms (IPv4/IPv6).
- **Unauthorized client** (KMS, 10.0.10.30 and 2a02:a469:614a:30:250:56ff:fe8b:bce8, outside the trusted networks): direct IPv4/IPv6
  HTTPS 9080 TLS unexpected EOF / broken pipe; VIP IPv4/IPv6 HTTP 9080 empty reply; hop IPv4 9081 empty reply, IPv6 refused.
  All six denied, no AdGuard content. Not a production security assessment.
- **DoH admin isolation:** `/`, `/login.html`, `/control/status`, `/control/dns_info` on the DoH VIP over IPv4 and IPv6: 8 requests, all HTTP 404.
- **Deliberately deferred by the operator (NOT live PASS):** live revocation of a trusted network on an established connection;
  management persistence through controlled agent and manager restarts. Also unverified live: multi-director and multi-backend
  management failover. They are retained below as live retest steps.

## 2. Stuck "Agent upgrade / Verifying 2 of 3" (root cause proven from code)

Observed: Overview showed `test-dns`, "Agent upgrade", Verifying, 2 of 3, "Runtime verified", last observation 13 minutes ago,
indefinitely, while the host was online at the new version with DNS and management working.

Root cause (`backend/app/hosts.py::_confirm_upgrade_if_verified`, before this change): the manager confirms an upgrade (so the
agent may release its preserved binary) only after reading **every enabled role** from the agent. It did `GET /v1/<role name>`
using the role names that `/v1/info` lists (`ipvs_backend`, `doh_gateway`, `admin_access`), but the agent routes them with
hyphens (`/v1/ipvs-backend`, `/v1/doh-gateway`, `/v1/admin-access`; `agent/internal/server/server.go`). Those requests are
404, which was treated as "not verified", silently. In addition it required `state == "ready"` from every role, while
`certificates` and `admin_access` report no lifecycle `state` at all. So a host running any of those roles could never be
confirmed. This is not director/Keepalived evidence being demanded of a DNS-only host (that hypothesis was checked and is
**false**: the loop only reads the roles the host itself runs); it is a route-name and status-shape mismatch.
What is not proven: why TEST-LB did not show the same operation. By the same code any host running those roles is affected;
the manager had no recorded reason to tell us, which is the second defect fixed below.

The UI also presented the time the agent wrote the upgrade record as "Last runtime observation", which is not a runtime observation.

### Fix
- `AgentClient` accepts either spelling of a role and always requests the hyphenated route.
- `backend/app/upgrade_check.py`: role-appropriate readiness. `adguard`, `ipvs_backend`, `activation`, `dnsdist`, `keepalived`:
  `state == ready`. `doh_gateway`: `ready` or `state == ready`. `certificates`, `admin_access`: `available`. A DNS backend is
  judged only by its own roles; a director still needs keepalived and dnsdist ready; version, artifact and health checks are unchanged;
  a reported version alone never confirms.
- Every pass records `info["upgrade_check"] = {ok, reason, checked_at, to}` with the exact first failing reason.
- The operation state is derived, never invented: `unknown` without a fresh (180 s) observation of the agent; `verifying` while
  progressing; `blocked` with the reason after 5 minutes; "timed out" wording after 30 minutes (also when no result exists);
  `failed` with the agent's own reason for `rolled_back`. It leaves Active operations only when the agent itself reports `confirmed`.
- Existing stuck records reconcile on the next pass after the manager upgrade: the roles are now readable, the check passes, the
  manager sends the normal confirm call, the agent records `confirmed`, and the operation disappears. **No agent reinstall, restart or
  repeated mutation** is involved.
- The card shows the upgrade record time as "Upgrade recorded by the agent" and "Last verified by the manager" / "Not verified by the manager yet".

## 3. Broken Details link (root cause)

`upgrade_operations` hardcoded `"link": "/agents"`; the router has `/hosts` and no `/agents`, and no fallback route, so the
page rendered an empty layout. Fix: the link is `/hosts?host=<name>`; the Hosts page marks and scrolls to that row (and says so if
the host is unknown); `ActiveOperations` resolves every link through `operationTarget()` against the router table and shows
"No details page for this operation" instead of a dead link (external, protocol-relative and unknown routes are refused); the router
has a `not-found` fallback page that names the address. Authentication still applies to unknown routes.

## 4. Light theme decisions

Palette (centralized tokens in `frontend/src/style.css`): page `#F1F4F7`, sidebar `#E8EDF2`, cards `#FAFBFC`, table header band
`#E9EEF4`, border `#D4DCE5`, text `#1E293B`, secondary text `#526174`, brand fill `#16834B`. Adjusted for contrast (WCAG ratios computed):
text-use green `#11693C` (the suggested `#16834B` is 4.0-4.3:1 on the layered greys, so it stays the button fill, white-on-it 4.79:1),
red `#B3302A`, amber `#8F5A00`, blue `#2A64A8`, purple `#7D3A9B`. New tokens: `--table-head`, `--input-bg`, `--disabled-bg`, `--nav-hover`,
`--modal-backdrop`, `--neutral-bg`, `--blue-bg`, `--purple-bg`, `--amber-bg`, `--track`. Dark values are unchanged (a test pins the three
dark surfaces). Zone pills now take only a hue from the zone; their lightness comes from the theme (they were 1.75:1 in light and 2.08:1 in
dark before). Semantic success/warning/error/info colours are kept.
Browser tests measure the real rendered colours (>= 4.5:1) on Overview, Hosts and Encrypted DNS in both themes, the settings dialog,
inputs, and mobile sideways-scroll. Screenshots use the **synthetic** multi-zone fixture (fake agents), not live data.

## 5. Recurring localhost root NS queries (`.` every ~5 s on TEST-DNS)

Originating component: the agent's **DoH gateway readiness loop** (`agent/internal/dohgw/server.go`: `ReadyInterval` default 5 s,
`Evaluate` -> `selfForward`, a `.` NS query, ID 0x5a5a, sent through the gateway's own forwarding path to the local AdGuard Home,
presented with client 127.0.0.1). It is infrastructure health checking by the agent, not client traffic and not the Keepalived
`probe-dns` checks (those run from the director's address every 2 s).
- Filter: Query log gets an optional "Hide internal health checks" toggle (off by default, remembered per browser, shows how many were
  hidden). The match is exact: loopback client **and** root name **and** type NS. Other localhost queries and root NS queries from other
  clients are never hidden. Server side: `GET /api/querylog?hide_internal=true` (`internal` flag on each entry).
- Dashboard statistics: **not changed.** AdGuard Home aggregates its counters internally and exposes no per-query breakdown, so the manager
  cannot subtract the probe exactly, and an estimate would be invented data. The exact fix is at the source (a dedicated client identity for the
  probe that AdGuard Home can exclude from statistics) and needs an agent change, left for the next iteration.
- Interval: 5 s is about 17,280 queries/day per gateway host, negligible load. The same tick also decides gateway readiness (certificate,
  forwarding, exposure guard), so lengthening it delays detection of a broken backend. Recommendation: keep 5 s for this release candidate
  and do not disable the check; reconsider once the probe has its own client identity.

## 6. Secure management transport: design only, NOT implemented

Proposed (to be implemented and live-verified before the production requirement can close):
1. **Managed internal CA for management identities.** The manager already runs a private CA for agent mTLS. Issue separate, short-lived
   management server certificates with explicit IP and DNS SANs per listener address (`https://10.0.1.165:9080` validates only when the IP
   is in the SAN). Keep hostname access with the existing DNS-name certificate. Document CA installation for Windows (certlm.msc, Trusted
   Root) and others. Never disable verification, never trust a self-signed certificate silently.
2. **Certificate distribution to directors without copying backend service private keys:** the director generates its own key and CSR; the
   manager signs it (as already done for agent certificates), so no private key leaves its host.
3. **Director to backend hop:** the agent's existing mTLS identity (manager CA) is reused: the director presents its agent client certificate,
   the backend listener requires and verifies it against the manager CA and checks the identity is an authorized director of that zone;
   the director verifies the backend's agent certificate name. No plaintext fallback, not source-IP-only.
4. **Optional HTTP to HTTPS redirect at the managed forwarder** (never native `tls.force_https`): off by default, separate validated
   ports, trusted-network restricted, fixed configured target (never from the Host header), no credentials forwarded over HTTP, never on `/dns-query`.
Until then the current limitation stays: VIP administration is HTTP and the hop is HTTP, restricted to isolated TEST networks.

## 7. Tests added or modified

Added: `backend/tests/test_r625_upgrade.py` (37 tests; uses the real `AgentClient` against a transport that serves exactly the agent's route
table read from `server.go`; DNS-only, director, mixed role, wrong version/artifact/health, refused confirmation, recovery, stale, timeout,
reconciliation, rolled back, link, query-log signature); `frontend/e2e/links.e2e.mjs` (7: clicks Details of provisioning, withdrawal and agent
upgrade and checks the destination, automatic removal, not-found for `/agents`, sign-in still required, unknown host); 9 theme tests in
`scale.e2e.mjs`; 1 frontend unit test.
Modified historical test (disclosed): `test_an_agent_upgrade_in_flight_is_an_operation_with_its_own_three_stages` now sets `last_seen`, because an
upgrade of an agent that was not recently observed is correctly `unknown` instead of `verifying`.

## 8. Upgrade, rollback and operator-controlled live retest

Upgrade: update the manager image only. The agents are unchanged, so no agent update is needed. Rollback: redeploy the previous manager image
(`4181ae6c...`); no data migration is involved (`info["upgrade_check"]` is an additive key).
Retest steps: (1) after the manager update wait one reconcile pass; TEST-DNS's stuck operation should disappear without any agent action;
(2) click Details on any remaining operation and confirm it opens Hosts with the row marked; (3) browse to `/agents` and confirm the not-found page;
(4) compare light and dark themes on a phone and a desktop; (5) on TEST-DNS tick "Hide internal health checks" and confirm only the `.` NS
loopback rows disappear; (6) the deferred R6.2.4 cases: revoke a trusted network during an open management session, restart the agent and
the manager with management enabled, multi-director/multi-backend failover.

## 9. Qualification evidence

Tested head `d76c40ed0d3eb32da3a74abde1bd42eb52d0a8d4` on `aa/testing/encrypted-dns` (`aa/main` unchanged at `7f965a56`).
- CI run `49674729277`: 8/8 jobs success (agent tests, browser e2e, backend tests, three agent builds, frontend build, real AdGuard Home integration).
- Image build `49674729255` success. Release-security `49674729221` success (4/4 jobs): 0 fixable, 0 unreviewed, 0 blockers, 48 accepted for TEST only
  (not production approval). CVE-2026-91094 stays TEST-only, expiry 2027-01-15, not extended.
- Manager image `ghcr.io/westridaz/aa@sha256:3a0b6dc63730e12ff920f7b92548f6b9fc11681eafebbbfc706b6c7db805c631`.
- Agent unchanged: `0.6.0-rc1-dev.e1d66fefe51d` (commit `0d5026f7`, tree `e1d66fefe51d`, go1.26.12); SHA-256 amd64 `b7b1f8cf...ddf96a`, arm64 `529bea76...cad047ae`,
  arm `f9734486...0996026e` as recorded in R6.2.4. No separate signing step exists: BuildKit provenance/SBOM attestations only.
- Counts: backend 1,149 (was 1,112); frontend unit 55 (was 54); browser e2e 56 (was 40); acceptance self-test 31. Go not re-counted locally (agent unchanged; CI agent tests pass).
- The doc/roadmap/pin commit was pushed `[skip ci]`.
