# Encrypted DNS — R6.2.4: page redesign and AdGuard Home LAN administration

**Status: TEST release-candidate checkpoint on `testing/encrypted-dns`; nothing merged, deployed or activated.**
CI, the image build and the release-security assessment all pass on the final corrected checkpoint (section 14).
One base-image finding, CVE-2026-91094 (dpkg), is accepted **conditionally for isolated TEST qualification only**
after the verification in section 9.1; it is **not approved for production**. No live qualification is claimed for
anything new in this document. The ten formal production release blockers stay open (section 11), and there is an
additional outstanding production requirement for management transport (section 10).

Evidence is kept in three separate classes throughout: **LIVE** (an operator on the real TEST systems),
**CI / unit / integration** (automated, including the real AdGuard Home binaries), and **SYNTHETIC browser**
(a real browser against the real backend, with invented zones seeded as "what agents reported").

## 1. LIVE evidence: R6.2.3 acceptance (operator, 15 Dec 2026)

Recorded as reported by the operator. The manager itself did **not** perform these client queries.

- Systems: TEST-LB 10.0.1.170 / 2a02:a469:614a:1001::170; TEST-DNS 10.0.1.175 / 2a02:a469:614a:1001::175; DNS VIP
  10.0.1.165 / 2a02:a469:614a:1001::165. TLS hostname `dns-test.fournine.cloud`. AdGuard Home v1.0.2 (schema 35),
  Keepalived 2.3.4, IPVS Direct Routing.
- Plain DNS over UDP and TCP 53: PASS on IPv4 and IPv6.
- DoT 6.5 ms (IPv4) / 6.1 ms (IPv6). DoH POST 6.6 ms / 6.2 ms. DoQ 66.4 ms (IPv4) / 7.3 ms (IPv6).
  DoH GET passed in the earlier R6.2.3 test. All protocols stayed enabled together during coexistence testing.
- Also observed: TLS 1.3; QUICv1 for DoQ; HTTP/2 for DoH; HTTP 200 for valid DoH GET and POST; certificate chain and
  hostname verification enabled; NOERROR with DNSSEC AD; all ten expected IPVS services present with weight 1;
  `verify-services` exit 0; derived MASTER; both VIPs owned; all three protocols Verified at 5/5; certificates Valid
  with 84 days remaining; backend listeners applied; DoH gateway ready.
- The management paths `/`, `/login.html`, `/control/status` and `/control/dns_info` returned HTTP 404 through the
  DoH VIP on both address families.

Not claimed: full production qualification, or anything about R6.2.4 behaviour.

## 2. Page redesign (frontend)

The Encrypted DNS page now scales to many zones, directors and backends:

- **Compact zone cards**, collapsible. A zone with nothing needing attention starts folded; zones that need
  attention start open. Warnings and unknown evidence stay visible on a folded zone's header chips, and "unknown"
  is never shown as healthy. Expand all / Collapse all; a summary strip (zones, enabled protocols, provisioning,
  blocked or failed, certificate warnings).
- **Tabs per zone:** Overview, DNS backends, Directors, Certificates, Provisioning, Management.
- **Inventories** with search and filter (name, address, version; all / needs attention / offline).
- **Certificates grouped** per backend and certificate: one row for a certificate shared by several protocols. The
  row shows the worst result, and each protocol keeps its own result and exact problem below it.
- **Refresh preserves the operator's place:** tab, search, filter, open diagnostics, folded zones, unsaved dialog
  edits and scroll position; rows are updated in place.
- **Active operations** on the Dashboard gained a Retry action (administrators, held failures only), a withdrawal
  line and a contrast fix.
- **Theme-aware** notice, chip, badge and table-header colours.
- **Dutch** strings for everything new (75 added to `nl.js`).

Known limitation: the view state is held in memory. A full browser reload starts from the defaults; only the
`?zone=&protocol=` link is honoured. The automatic refresh is what keeps the operator's place.

### Defects the new acceptance tests found (all fixed in this checkpoint)

1. A grouped certificate row read "Valid" for a certificate that did not cover a protocol's hostname, with the
   details folded: the expiry class ignored `problems` and `renewal_failure`. A problem now counts as critical, a
   failed renewal as at least a warning, and the zone header chip uses the same rule (3 new unit tests).
2. The amber "Degraded" badge was 3.2:1 in light mode; inactive zone tabs were 2.6:1 in dark mode (a `<button>`
   inheriting the browser's light fill).
3. Mobile: the page was 984 px wide in a 390 px viewport. Cause: visually hidden labels (`position: absolute`)
   inside a scrolling table escaped it; the operator authorization table also had no scroll container.
4. Long certificate blocker text blew up table rows; blockers are now clamped to one line with "+N more".

## 3. AdGuard Home LAN administration: architecture

### 3.1 What existed
There was no agent-side proxy. The manager-side proxy (`routers/proxy.py`) reaches AdGuard Home over the
manager→agent mTLS path. The legacy "publish the web UI" setting (`expose_web_ui` / `web_port`) is unchanged and
cannot be used with the DoH gateway, because the gateway requires AdGuard Home's own web binding on loopback. That
is why a separate, managed path was needed.

### 3.2 The choice: an access-controlled forwarder in the agent (not IPVS)
- **Direct, per backend:** the backend's agent listens on the backend's own LAN IPv4 and/or IPv6 address and
  forwards to AdGuard Home on loopback.
- **Through the VIP, per zone:** the **director** agent listens on the VIP address (free-bind, so a director that
  does not currently own the VIP still holds the listener and starts answering the moment it does) and forwards
  to the **selected** backend's internal "hop" listener. The hop listener trusts only the directors' own IPv4
  addresses as /32. The director dials from a pinned source address so the backend can tell a VIP-routed request
  from a direct one.
- **Why not IPVS:** a TCP service on the VIP in IPVS Direct Routing forwards to the same port on the real server, so
  it would need a second port on each backend, kernel service and keepalived spec changes, an exemption in the
  standalone gate and a change to the exposure guard. The forwarder touches none of those: management traffic never
  enters IPVS, never uses the DoH gateway and never shares a port with 53, 443 or 853. DNS (UDP/TCP 53, TCP 853,
  TCP 443, UDP 853) is unaffected by construction.
- Capability `admin-access.v1` is registered dynamically: present in the agent's effective capabilities and
  artifact, absent from `Supported()` (so no historical keepalived test changed). The manager refuses to send a spec
  to an agent that does not advertise it and shows "blocked: update the agent first".

### 3.3 Security model (enforced in the agent, not only validated in the manager)
- Native AdGuard Home keeps its loopback binding; a non-zero native `tls.port_https` is still refused.
- No wildcard listener: the bind must be an explicit non-loopback unicast address. A direct listener must forward
  to loopback and bind an address assigned to a real interface (never a backend VIP on `lo`); a VIP listener may bind
  a non-owned address but not loopback, and its upstream must be non-loopback and not its own address.
- Trusted networks are mandatory, explicit and IPv4/IPv6 aware; `/0` is refused. An untrusted client gets no
  response at all (the connection is closed). **The policy is enforced at accept time and again on every request**
  (see 9.2), so withdrawing a network cuts off connected clients.
- Ports must be 1024–65535 and may not be 22, 53, 80, 443, 784, 853, 3000, 5443, 8053, 8443, 8853 or the agent's
  own port; the manager additionally refuses ports used by the host, the web UI setting, balancers and encrypted
  services. Reserved is reported before range.
- Apply is transactional: new sockets open first; on any failure they are closed and the running set is untouched.
  A policy-only change swaps atomically without rebinding. A bind failure is transient (the 30 s converge loop
  retries); the persisted spec is re-applied after an agent restart. It fails safe and never touches DNS listeners.
- `/dns-query` can never reach the admin path; the exposure guard probes only AdGuard Home's own web port and is
  unmodified.
- Stored secrets remain Fernet-encrypted; certificate validation is never disabled.

### 3.4 Direct versus VIP behaviour, HTTPS, and trade-offs
- The four combinations (direct on/off × VIP on/off) are independent and each is genuinely enforced. Existing
  exposure settings are preserved on upgrade; all new settings default to **off**.
- **Direct listeners** can serve HTTP or HTTPS using the agent's managed certificate. That certificate names a
  host, not an IP: open the page by the host name, because a browser will (correctly) refuse it on an IP URL. The UI
  says so and the check is never turned off.
- **VIP listeners are HTTP only.** Directors hold no service certificate. This is a documented limitation: use only
  on trusted management networks, and use the backend's own address with HTTPS where encryption is needed.
- **Multi-backend zones:** the operator selects the target backend explicitly. Failover is off by default; when
  enabled it moves to the next enabled online backend by id and says so on the page. Sessions do not move between
  backends (you sign in again), and a change made through the VIP applies to the target backend only unless the
  zone's own sync copies it. Nothing implies cross-instance sync.
- The director→backend hop is HTTP (a verified `upstream_tls_name` is supported by the agent but is not generated by
  the manager).

### 3.5 Manager and UI
Settings live on `Server` (`mgmt_lan_*`), `Zone` (`mgmt_vip_*`, `mgmt_hop_port`) and `Agent.admin_state`; columns
are added at start by `_ensure_columns` (tested from a real old-schema database). API:
`GET /api/management/zones/{id}`, `PUT /api/management/servers/{id}`, `PUT /api/management/zones/{id}`, gated by the
load-balancer capability and audited. `_provision_admin_access` runs after the encrypted step and is independent: a
failure is recorded in the status and never fails the host. The page shows the **desired** setting separately from
what agents **report**: Ready appears only from a fresh (under 180 s) agent report of listening listeners with a
reachable upstream; stale or missing reports read "Not confirmed", never Ready. "Open AdGuard Home" appears only when
the endpoint is reported listening. Per-backend links are in the backend inventory.

## 4. Implementation commits (local branch `testing/encrypted-dns`, pushed to `aa` only)

| Commit | Content |
|---|---|
| `ea41043` | page redesign (zone cards, tabs, grouping, theme-aware styles) |
| `0df747b` | agent: admin forwarder (superseded by `0d5026f`) |
| `38771e4` | manager management access, boundary check, Active operations Retry |
| `bbffc7d` | `AGENT_COMMIT` → `0df747b` (superseded) |
| `18b7252` | frontend: management tab and dialogs, scalability suite, certificate fix, dark and mobile fixes, Dutch |
| `464b924` | old-schema upgrade test |
| `0d5026f` | agent: per-request trusted-network enforcement (found by CI, section 9.2) |
| `01ee294` | `AGENT_COMMIT` → `0d5026f` |
| `47c46a0` | CI fixes: admin export directory, scroll-anchoring tolerance |
| `16119de` | documentation checkpoint (CI and image build pass; release-security not triggered by docs) |
| `8a22d02` | release-security evidence step for the dpkg applicability (workflow only; pushed `[skip ci]`) |
| `2641a4e` | register entry for CVE-2026-91094 (TEST only, expires 2027-01-15), optional expiry in the register check, 3 tests |

Tested implementation commit: `47c46a0d696412dae09e90096aa5ebb1ada83299` (unchanged agent and manager code since).
**Qualified checkpoint: `2641a4e6a72f9d7289976201d3205b6a4d0f331e`** (section 14).

## 5. Regression accounting

| Suite | Baseline | Now | Added |
|---|---|---|---|
| Backend pytest | 1,065 | **1,112** | +47 (43 management, 1 old-schema upgrade, 3 register tests added with the security decision) |
| Go `--- PASS` (CI, `go test -race -v ./...`) | 650 | **673** (combined with backend: 1,785) | +23 (`adminaccess` 16 incl. IPv6 and the revocation test, `roles/adminaccess` 7) |
| Frontend unit | 39 | **54** | +15 |
| Browser e2e | 28 | **40** | +12 (`scale.e2e.mjs`) |
| Acceptance self-test | 31 | 31 | 0 |
| CI jobs | 8 | 8 | passed |

Also run: the real AdGuard Home integration job (v1.0.2 schema 35 and v0.107.73 schema 33), which now includes the
`adminaccess` package against the real binaries (login page and API through the forwarder, restart and recovery);
and the manager-to-agent boundary, where the real agent decoder accepts the six manager-generated admin specs and
the seven keepalived specs.

### Modified historical tests and files (disclosed)
- `agent/internal/server/server_test.go` `TestMTLSPolicy`: the expected capability list is now
  `[admin-access.v1 ipvs.services.v1]` (was `[ipvs.services.v1]`).
- `frontend/e2e/provisioning.e2e.mjs`: `openPage` navigates with `?zone=<id>` (a zone needing nothing starts folded);
  the "R6.2.3: DoH gateway reads Off" test opens the backends tab first; the scroll assertion in "dialogs, unsaved
  edits and scroll position survive refreshes" changed from exact equality to a tolerance of 8 px, because Chrome's
  scroll anchoring shifted `scrollTop` by 2 px in CI (1934 → 1932) while the visible content stayed put.
- `.github/scripts/agent_decode_check.sh` and `.github/workflows/ci.yml` were extended (admin decode test; real-AdGuard
  job also vets and tests `adminaccess`). No golden file was changed. The keepalived decode test is untouched.

## 6. Synthetic frontend acceptance (not live evidence)

`frontend/e2e/scale.e2e.mjs` with `seed_scale.py` and `scale-fixtures.mjs`: four invented zones (a disabled legacy
CLEAN zone; TEST with 1 director and 1 backend; LAB; LAN with several directors and backends). It verifies compact
height, folding, tabs, multiple inventories, search and filter, refresh preservation (including DOM node identity and
no loading placeholder), active-operation visibility, warnings in folded zones, computed WCAG contrast in both themes,
no sideways scroll on mobile, certificate grouping with a mixed failure, stale and unknown accuracy, and the whole
management flow (validation, desired-versus-reported, per-switch independence).

Screenshots (desktop and mobile, light and dark; multi-zone, expanded, active and blocked provisioning, management,
backend, director and certificate inventories) were delivered with the checkpoint and are regenerated by
`E2E_SHOTS=<dir> npm run test:e2e`. They are labelled synthetic.

## 7. CI and artifacts (`westridaz/aa`)

Sequence on `testing/encrypted-dns` (every attempt is kept in the history):

| Head | CI | Image | Release security | Result |
|---|---|---|---|---|
| `464b924` | `49651885771` fail | `49651885783` ok | `49651885802` fail | three defects, fixed (9.2); plus the dpkg finding |
| `47c46a0` | `49654909580` ok | `49654909672` ok (`sha256:d3e802c1...`) | `49654909535` fail | only the unreviewed dpkg finding |
| `16119de` (docs) | `49657108955` ok | `49657108678` ok | not triggered | documentation |
| `8a22d02` | skipped | skipped | dispatch `49659498507` (image `d3e802c1...`) | evidence run: step output in 9.1 |
| **`2641a4e`** | **`49660612185` ok** (8 jobs) | **`49660612196` ok** | **`49660612360` ok** (4 jobs) | **qualified** |

- **Manager image of the qualified checkpoint (immutable digest):
  `ghcr.io/westridaz/aa@sha256:4181ae6ccf5cf2c9de1239c7e0c2034bf73491b0f65ca32301e7de696aac3348`.**
  (It differs from the `47c46a0` image only because the build carries the new commit; the agent artifacts are identical.)
- `aa/main` unchanged at `7f965a56673b7b967e66d7383a2ede9c54f8d722`.

### New agent identity (verified against the release manifest in the release-security run)
- Version `0.6.0-rc1-dev.e1d66fefe51d`; commit `0d5026f74188d7b28c8cac417ebec1b0f9e5353e`; agent tree
  `e1d66fefe51d4484345911c16a58b0d49f1f2a12`; build stamp from `release/AGENT_COMMIT`; toolchain go1.26.12; 5 modules
  (quic-go v0.66.0, x/crypto v0.61.0, x/net v0.65.0, x/sys v0.51.0, yaml.v3 v3.0.1).
- SHA-256: linux/amd64 `b7b1f8cf9630368476cf0f26f06e183fed2b67b246a8d4eabf8147a538ddf96a`;
  linux/arm64 `529bea76612227de014009bbb2e6a29f60b7a5241708ead9cda5ce16cad047ae`;
  linux/arm `f97344865d22e05d03603a0c3c30261ba9446ef90f9b0092936382d40996026e`.
- Integrity is the manifest hash and size check (OK for all three). The image build attaches BuildKit provenance and
  SBOM attestations (visible in the build log). I found no separate cryptographic signing step in the logs, and none
  is claimed.
- The previous agent (`0.6.0-rc1-dev.b9cbb8f9252d`, commit `069cdb5`) is superseded. No agent source changed after `0d5026f`: the
  agent tree, version and all three checksums are identical in the `47c46a0` and `2641a4e` runs.

## 8. Not verified here

- IPv6 listener behaviour was **not** run in the local sandbox (no IPv6). It runs in CI (passes) and is covered by
  manager spec tests, spec validation and decode tests. Real-network IPv6 behaviour is not live verified.
- Nothing about management access is live verified. VIP management with a real VRRP failover is not verified.

## 9. Findings during this checkpoint

### 9.1 CVE-2026-91094 (dpkg 1.22.22): verified, then accepted for isolated TEST qualification only
Trivy reports it HIGH (NVD scores it 5.5, medium). It was the only reason release-security failed on the first
checkpoint, and nothing in R6.2.4 changed the image's packages: it is a base-image finding published on 13 Nov 2026.
Each condition set for the acceptance was verified; the register entry was added only after all of them held.

| Condition | Evidence |
|---|---|
| Official tracker and affected version | Debian security tracker: "directory traversal when unpacking 3.0 (quilt) source packages ... the packaging tarball could contain the quilt database directory (.pc) with attacker controlled symlinks". Source package `dpkg`: bookworm 1.21.23 vulnerable, **trixie 1.22.22 vulnerable**, forky/sid 1.23.12 fixed. The image has `dpkg 1.22.22`. |
| A fixed package for the supported base | **None.** The fix exists only in forky/sid (1.23.12). Moving the pinned Debian 13 base to a testing release is not appropriate. The check fails by itself the day a fixed trixie package is published (a finding with a fix can never be registered). |
| The published image | Release-security dispatch run `49659498507` on `ghcr.io/westridaz/aa@sha256:d3e802c1...` (the tested `47c46a0` image), exported filesystem and `docker run`: installed dpkg-family packages are **`dpkg 1.22.22` and `apt 3.0.4` only**. `dpkg-dev`, `libdpkg-perl`, `quilt` and `patch` are absent, and there is **no `dpkg-source` and no `Dpkg::Source` module**. The vulnerable unpacking code is not in the image. |
| The application does not run dpkg or dpkg-source | The same run scanned the 78 shipped Python files and the entrypoint: **no reference to dpkg or apt-get and no process-execution call**. Source review agrees: `backend/app` has no `subprocess`, `os.system`, `os.popen` or `shutil.which`; the entrypoint only `exec`s the container's fixed command (`python -m uvicorn ...`). The agent's `apt-get install` runs on managed hosts and uses those hosts' own dpkg, not this image. |
| No path processes attacker-supplied Debian source packages | The one upload endpoint is the admin-only backup restore (gzip/SQLite data). The proxy streams request bodies to AdGuard Home without interpreting them. Nothing accepts, stores or unpacks a Debian package. |
| Privilege reduction and hardening | 0 set-id files in the image (verified); the container starts as root only so the entrypoint can repair the data volume, then drops to uid 10001 and refuses to run as root if that fails; compose sets `no-new-privileges`, `cap_drop: ALL` and adds back only CHOWN, FOWNER, DAC_OVERRIDE, SETUID and SETGID for that one-time drop. |

**Remaining uncertainty.** The exact vulnerable files were taken from the CVE description ("unpacking 3.0 (quilt)
source packages") and the absence of the whole source-unpacking toolchain, not by reading the upstream patch. Someone
with a shell in the container, or a later code change that executes programs, could change the picture; the evidence
step now fails the release-security run if `dpkg-source`, `quilt` or `Dpkg::Source` appear in the image, or if the
application starts to reference dpkg/apt or to execute a program. A different, unrelated vulnerability in `dpkg`'s
binary-package handling is outside this entry (it matches this one CVE and this package only).

**Recorded decision.** `docs/release/finding-register.json` gained **exactly one** entry for
(`CVE-2026-91094`, `dpkg`): applicability `limited`; reviewed "R6.2.4 engineering review 2026-12-15; operator
conditional acceptance for ISOLATED TEST qualification only, given 2026-12-15 on the stated verification; NOT approved
for production"; **expires 2027-01-15**; reassessment triggers: a fixed dpkg for Debian 13 is published, the base image
digest changes, dpkg-dev / libdpkg-perl / quilt appear in the image, the application starts to execute programs or
accept package files, or the expiry date passes. The 47 existing entries are byte-identical.
The register check now also honours an optional `expires` date: after it, the finding counts as unreviewed and the run
fails. This only strengthens the policy (no entry from R6.1 has an expiry, and they behave as before); it adds no
waiver. Trivy is not configured to ignore anything, and the full report still lists the finding.

### 9.2 Defects fixed after the first push (attempt on `464b924`)
1. **Per-request trust enforcement (security).** The trusted-network check ran only when a connection was accepted,
   so a client that connected while its network was trusted kept being served on its keep-alive connection after the
   operator withdrew the network. Found by the IPv6 listener test in CI. Fix: the current policy is checked on every
   request and a non-matching client gets no response. New IPv4 regression test
   `TestNarrowingTheTrustedNetworksCutsOffAnEstablishedConnection`, verified to fail without the fix. This changed the
   agent, hence the new agent identity above.
2. **Boundary collision.** The R6.2.3 keepalived decode test reads every `*.json` in the shared export directory and
   tried to decode the new admin specs as keepalived specs. Admin specs are now exported to an `admin/` subdirectory.
3. **Scroll assertion** in an R6.2.3 e2e test (disclosed in section 5).

## 10. Limitations and the outstanding management-transport requirement
- **VIP administration and the director-to-backend management hop use plain HTTP today.** Keep both restricted to
  isolated TEST management networks with explicit trusted networks. Direct per-backend listeners can use the managed
  certificate, but an IP-literal URL will not validate a name-based certificate (the check is never disabled).
- **Outstanding production requirement (not implemented in this checkpoint, and separate from the ten formal release
  blockers):** certificate-validated HTTPS for VIP administration, and a protected (authenticated and encrypted)
  director-to-backend management transport. The current implementation is preserved unchanged for controlled TEST
  acceptance.
- Sessions do not move between backends; changes through the VIP apply to the target backend only; the view state is not
  kept across a full reload; failover of the target is opt-in and by id order.

## 11. Remaining release blockers (all still open)
B2 rollback and reboot; B5 fresh port-3000 provisioning; B8 DEV isolation; dual-stack encrypted interoperability;
DoH external admin exposure; client identity; certificate renewal and generation race; multi-director and
multi-backend HA; DoQ/QUIC limits; production security assessment. The CVE-2026-91094 acceptance and the 47 earlier
register acceptances are for TEST qualification only and must be reassessed before any production use.

## 12. Live retest (not run; no destructive or outage-producing step without explicit operator approval)
1. Update the DEV manager to the tested image digest above.
2. Update the TEST agents only if management access is to be tested (the encrypted-DNS behaviour does not need it).
3. Confirm encrypted DNS still works: plain DNS, DoT, DoH, DoQ on both families, as in section 1.
4. Open the redesigned Encrypted DNS page; check folding, tabs, search and the summary.
5. Start a provisioning change and confirm progress appears without a reload and your tab, scroll and open details stay.
6. Check dark mode and a narrow window.
7. Enable direct management on TEST-DNS (port from the allowed range, trusted LAN network).
8. Log in to AdGuard Home at `http://10.0.1.175:<port>`; confirm the page shows Ready only after the agent reports it.
9. Enable VIP management for the zone, with the target backend selected explicitly.
10. Log in via `http://10.0.1.165:<port>`.
11. Repeat 8 and 10 over IPv6 (`http://[2a02:a469:614a:1001::175]:<port>`, `http://[2a02:a469:614a:1001::165]:<port>`).
12. From a client outside the trusted networks, confirm the connection gets no response; then withdraw a trusted network
    and confirm a client already connected is cut off on its next request.
13. Confirm `/dns-query` through the DoH VIP still returns 404 for `/`, `/login.html`, `/control/status` and
    `/control/dns_info`, and that the management port is not reachable through the DoH listener.
14. Disable VIP management on its own; confirm direct still works and the VIP port stops answering.
15. Re-enable VIP, then disable direct on its own; confirm the VIP still works.
16. Confirm plain DNS, DoT, DoH and DoQ still work with every combination above.
17. Restart the TEST agents, then the manager (one at a time, with approval); confirm the settings and listeners return.
18. Record what was observed, separately from this document's CI and synthetic evidence.

## 13. Upgrade and rollback
- **Upgrade:** deploy the manager image. At start it adds the new columns with everything off, preserving existing
  exposure settings. Agents that predate `admin-access.v1` keep working; management shows "blocked: update the agent
  first" for them. Update agents through the existing agent update path when management is wanted.
- **Rollback:** turn off both switches first (the manager then tells each agent holding a spec to remove it), confirm
  the listeners are gone, then roll back the manager image and, if wanted, the agent. The added columns are ignored by
  the previous manager. Do not roll back an agent while it still holds a management spec.

## 14. Final qualification record (TEST release candidate)

Qualified checkpoint `2641a4e6a72f9d7289976201d3205b6a4d0f331e` (CI `49660612185`, image `49660612196`, release-security
`49660612360`, all attempt 1):

- CI: 8 of 8 jobs pass (backend tests, agent tests with `-race`, browser e2e, frontend build, real AdGuard Home
  integration for v1.0.2 and v0.107.73, and the three agent cross-builds).
- Release security: 4 of 4 jobs pass. Register check: **0 fixable, 0 unreviewed, 0 release blockers, 48 accepted for TEST
  only** (the 47 existing entries plus CVE-2026-91094). Trivy suppresses nothing and still lists the finding.
- Counts: backend **1,112** (1,109 + 3 register tests), Go `--- PASS` **673**, combined **1,785**, frontend unit **54**,
  browser e2e **40**, acceptance self-test **31**.
- Agent: `0.6.0-rc1-dev.e1d66fefe51d`, commit `0d5026f74188d7b28c8cac417ebec1b0f9e5353e`, checksums as in section 7 (unchanged).
- Manager image: `ghcr.io/westridaz/aa@sha256:4181ae6ccf5cf2c9de1239c7e0c2034bf73491b0f65ca32301e7de696aac3348`.

`docs/design/live-test/env.sh` candidate pins and the roadmap were updated after this qualification, in a documentation-only
commit on top of `2641a4e` (the final head; it changes nothing under `agent/`, `backend/`, `frontend/` or the image inputs).
Earlier acceptance results are stale against these pins. This is a TEST release-candidate checkpoint: it is not merged,
not deployed, not activated, and not a production qualification.
