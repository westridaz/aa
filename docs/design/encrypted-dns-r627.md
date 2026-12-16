# R6.2.7 — Internal health-check identity and upgrade reconciliation

Status: TEST qualification only. No deployment, no merge, no production change. All ten formal production release blockers stay
open (see `encrypted-dns-release-roadmap.md`). Nothing here is live evidence until the operator has run the acceptance checklist in §9.

## 1. What was investigated, and what AdGuard Home really does

The DoH gateway's readiness probe sends a root-zone NS query (`.` type NS) to its own AdGuard Home every five seconds, over loopback
(about 17,280 queries per backend per day). AdGuard Admin's "Hide internal health checks" filter only hides them in this application;
the native AdGuard Home query log and statistics still filled with them.

Before any design was fixed, the mechanisms were exercised against the two real releases the project pins: v1.0.2 (schema 35) and
v0.107.73 (schema 33). They behaved the same.

| Question | v1.0.2 | v0.107.73 |
|---|---|---|
| `POST /dns-query/<ClientID>` on the web port is accepted and recorded with that `client_id` | yes | yes |
| A ClientID needs a persistent client to be identified | no | no |
| A persistent client with `ignore_querylog` leaves those queries out of the native query log | yes | yes |
| `ignore_statistics` leaves them out of the native statistics (checked as an exact count delta) | yes | yes |
| Ordinary queries (plain `/dns-query`, other ClientIDs) stay logged and counted | yes | yes |
| The client and its flags survive an AdGuard Home restart | yes | yes |
| Updating both flags to false restores logging and counting | yes | yes |
| An invalid ClientID (for example `Bad_ID!`) is answered with an error-class DNS message, HTTP 200 | yes | yes |
| A non-empty allowed-clients list that does not admit the ID refuses the identified probe | yes | yes |
| An ID in the disallowed-clients list is refused while plain queries still work | yes | yes |

Consequences for the design:

* The identity is the ClientID path `/dns-query/aa-health-probe`. Exclusion needs the persistent client; identification does not.
* An operator access list can refuse the identity. That must be detected and reported, never silently altered.
* Statistics exclusion works on both releases, so no limitation had to be documented. Nothing is estimated or subtracted anywhere:
  if AdGuard Home does not exclude, the count stays what AdGuard Home says.

## 2. Design

### 2.1 Agent (`agent/internal/dohgw`, `roles/dohgateway`)

* New optional field `probe_client_id` (a lower-case DNS label, validated; anything else is refused at decode). Empty keeps the
  probe exactly as before, including the configuration bytes, so an unset field changes nothing on a running host.
* The probe interval stays five seconds. With an ID the probe goes to `/dns-query/<id>`; **client queries never carry it** and the
  client-facing path rules are unchanged.
* The identity never decides readiness and never makes it stricter or looser than before. A REFUSED answer to the identified probe,
  or a failure on the identified path alone, falls back to the plain probe in the same cycle; that is the pre-R6.2.7 check. An
  unreachable or HTTP-failing AdGuard Home is still not ready.
* The gateway reports `probe`: `client_id`, `interval_seconds` and `identity` (`unconfigured`, `identified` or `refused`). The role
  status carries it to the manager.
* New capability `doh-probe-identity.v1`. The manager sends the field only to an agent that lists it; an older agent would refuse a
  spec with an unknown field (strict decoding), so none of it is sent.

Pre-existing behaviour that was deliberately **not** changed: the probe does not judge the response code, so a valid DNS answer such
as SERVFAIL or REFUSED counts as "forwarding works". An earlier draft of this checkpoint required NOERROR. That was withdrawn: the
real-AdGuard test instances answer SERVFAIL for a root NS query (their upstream is a dead port), and an operator access list that
refuses loopback would have taken a gateway that serves clients out of service. This limitation is listed in §10.

### 2.2 Manager (`backend/app/health_identity.py`, `sync.py`, `hosts.py`, `routers/health_identity.py`)

* One managed AdGuard Home persistent client: name `AdGuard Admin health check`, id `aa-health-probe`, global settings and filtering
  on, `ignore_querylog` and `ignore_statistics` from the operator's settings.
* It is created, updated and removed by the normal reconcile pass for agent-managed backends of a zone with DoH enabled. It does not
  depend on the "manage clients" switch, which belongs to the settings profile.
* Only the exact client (name **and** id) is ever touched. Operator-made clients are never changed. An operator client that already
  uses the id, or a client with the managed name but other ids, is a **conflict**: reported, not touched, and the probe stays
  unidentified.
* Access lists are read, never written. A deny-list entry for the id, or an allow-list that lists neither the id nor the loopback
  address, is reported as `blocked_by_denylist` / `blocked_by_allowlist`.
* After every change the client is read back; what is shown is what AdGuard Home holds, not what was asked for.
* The agent is told to use the id only when the client is verified (`provisioned`) and the feature is on. Until then the spec is
  byte-identical to before.
* Query-log exclusion is verified from the server's own log: with the agent reporting `identified` and the client excluding, probe
  entries newer than the moment the exclusion was verified (plus a 60 s grace) mark it `leaking`; none marks it `excluded`; without
  agent evidence it stays `unknown`. A disabled AdGuard Home query log is reported as such.
* Statistics exclusion is verified by reading the client configuration back (`configured`); AdGuard Home exposes no per-client
  statistics to check against, and the exact-delta behaviour is proven by the real-binary tests (§8), not by the running manager.
* Settings (`enabled`, `exclude_querylog`, `exclude_statistics`, all default on) live in `AppSetting`, are audited, and applying
  them triggers a reconcile of the agent-managed servers. `GET/PUT /api/health-identity`.
* Turning the feature off, or a backend that no longer serves DoH, removes only the managed client.

### 2.3 AdGuard Admin's own query-log filter

`is_internal_health_check` keeps its original signature (loopback client, root name, NS) for probes that are not migrated, and now
also matches the exact ClientID together with the root name and type NS. A root NS query from another client, or under another id,
is not matched; the id alone is not enough.

## 3. Frontend

The Encrypted DNS page, DNS backends tab, shows a compact "Health-check identity" section for zones with DoH enabled: the three
switches (identify the probe, keep it out of the native query log, keep it out of the native statistics) and, per backend, the probe
identity as the agent reports it, the AdGuard Home client state, and the query-log and statistics exclusion, with the reason when a
backend cannot use it (conflict, access list, not verified). Light and dark themes, English and Dutch, a stacked layout on phones.
Monitoring is never switched off by these controls.

## 4. Upgrade reconciliation (§3 of the request)

The R6.2.6 live finding: after a manager-only update the TEST-DNS operation kept reading "the agent runs X, the upgrade record
targets X, this manager ships Y" for ever.

* An upgrade record that is `installed` (never confirmed) or `rolled_back`, whose target is **not** the release this manager ships,
  is now **superseded**: history, not an operation in flight. It is not active, so it no longer occupies the Overview "Active
  operations" card, and it is listed separately (`superseded` in the operations response) with the exact reason and both versions.
* It is not success and not failure of the current artifact. Nothing confirms anything: `_confirm_upgrade_if_verified` is unchanged
  (exact version, build commit, health and every role must pass), and a test proves an older or mismatching artifact is never
  confirmed.
* The shipped artifact itself is never reclassified: an upgrade to it is verified as before, a rolled-back shipped artifact is still
  shown as failed, and `prepared` (in flight) is untouched.
* With no shipped release (manager without a manifest) nothing is reclassified.
* A newer upgrade record replaces the superseded one and is active again; `confirmed` removes it. The update decision
  (`update_due`) never looked at the record, so a newer artifact remains available.
* Unchanged on purpose: a peer director whose upgrade record is unconfirmed still blocks an automatic upgrade of the other director,
  including when that record is superseded. Two directors both in that state need the manual (forced) update.

## 5. Query Log layout (added to this checkpoint)

Cause: the table width was the *sum of saved pixel widths*, and the row-clipping CSS hid the rest, so a wide card stayed half empty
while cells truncated. Not cosmetic: the sizing model was wrong.

* Default widths are weights that fit the card exactly (between each column's minimum and preferred width); below the sum of the
  minimums the table scrolls inside its card, never the page.
* Widths set by a drag are kept as set (grown proportionally only when the card is wider). Reset restores the fitted defaults and
  clears both storage keys. The old pixel key is still read, and its proportions are kept.
* Time and Server no longer truncate at the tested desktop width; client, domain, answer and upstream carry full-value tooltips.
* Live moved next to Refresh; "Hide internal health checks" joined the other filters; vertical spacing reduced.
* Filters, widths and scroll position survive live refresh.

## 6. Disclosure: historical tests modified

* `backend/tests/test_r625_upgrade.py`: six operations-API tests used an upgrade record whose target (`b`, `y`, `z`) is not the
  shipped version (`0.6.0`, patched by that file's autouse fixture). With the new classification such a record is superseded, so
  their records now target `0.6.0`; the assertions are unchanged. The earlier-upgrade check test keeps a different `to` in
  `upgrade_check`.
* `agent/internal/server/server_test.go` `TestMTLSPolicy`: the exact capability list gained `doh-probe-identity.v1` (4 entries instead of 3; the
  file already carried the R6.2.4 and R6.2.6 notes for the same assertion).
* `frontend/e2e/scale.e2e.mjs`: nothing existing changed; tests were added.
* No other Go test, golden or fixture was modified; new helper `startGatewayWith` in `dohgw/helpers_test.go` is additive.

## 7. Files

Agent: `dohgw/{config,dnsmsg,forward,server}.go`, `roles/dohgateway/dohgateway.go`, `capabilities/capabilities.go`.
Manager: `health_identity.py`, `routers/health_identity.py`, `sync.py`, `hosts.py`, `operations.py`, `upgrade_check.py`,
`routers/querylog.py`, `main.py`. Frontend: `components/HealthIdentity.vue`, `EncZone.vue`, `views/QueryLog.vue`, `locales/nl.js`.
CI: `.github/workflows/ci.yml` (manager health-identity against the real releases), `.github/scripts/agent_decode_check.sh`
(manager-built gateway specs through the real decoder).

## 8. Tests added

* Go unit (`dohgw/probe_identity_test.go`, `roles/dohgateway`): identified path and client paths, REFUSED fallback, unreachable backend
  still not ready, unconfigured keeps the legacy path, strict ID validation, configuration byte-identical when unset, fingerprint
  change.
* Go real AdGuard Home, both releases (`dohgw/real_probe_identity_test.go`): identified probe with no client (logged), managed client
  excludes probes from the native log and statistics with an exact count, ordinary traffic stays visible, persistence across an
  AdGuard Home restart, an unreachable backend is detected, allow/deny-list interaction, exclusion off restores logging and counting,
  operator client unchanged.
* Python (`test_r627_health_identity.py`, `test_r627_upgrade.py`): reconcile (idempotent, drift, conflict, access lists, leak
  detection, dry run, errors), settings and API, sync plan and persistence, capability gating, the filter, the real host plan through
  the real agent decoder, superseded classification and non-confirmation.
* Python against real binaries (`boundary_real_adguard.py`, not collected; run by the real-AdGuard CI job): the manager's code through the
  real `AdGuardClient`.
* Browser: Query Log (7 tests: light/dark, desktop/mobile, resize, reset, saved widths, live refresh) and the health-check section
  (4 tests: light/dark × desktop/mobile).

## 9. Security gate (follow-up of 2026-12-16)

The release-security run for `283e2fc` stopped at the register check on two
findings that are not caused by R6.2.7 code (the vulnerability database moved after R6.2.6):

| Finding | Package | Installed | Fix | State |
|---|---|---|---|---|
| CVE-2026-150246 (shadow-utils) | `passwd`, `login.defs` | 1:4.17.4-2 | 1:4.17.5-0+deb13u1 | remediated (§9.1), verified in the built image by run `49779618756` |
| CVE-2026-119586 (SQLite shell `.recover`) | `libsqlite3-0` | 3.46.1-7+deb13u2 | none in Debian | accepted by the operator 2026-12-16 for isolated TEST qualification only (expires 2027-01-15), see §9.2 and `encrypted-dns-r627-sqlite-proposal.md` |

One register entry was added, for CVE-2026-119586, only after the operator's explicit approval; no existing entry was changed. The 48 earlier TEST-only acceptances, including CVE-2026-91094 (dpkg), which expires on
**2027-01-15** and is neither extended nor broadened, are untouched.

### 9.1 Temporary targeted remediation: shadow-utils

* **Base images are unchanged and still official and digest-pinned.** `python:3.14-slim@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e`
  (Python 3.14.11, Debian 13.8, `passwd`/`login.defs` 1:4.17.4-2) stays both builder and runtime. Old digest = new digest.
  (`golang` and `node` pins are not part of this change.)
* **Why no new base:** `bases.yml` run `49773786480` resolved every candidate official tag (`python:3.14-slim`, `-trixie`, `3.14.2`,
  `3.14.3`, `3.13-slim`, `3.15-rc-slim`, `3-slim`/`slim` = 3.15.3). All carry `passwd`/`login.defs` 1:4.17.4-2. The bookworm tag is Debian 12 and is not a
  substitute. No official image has the fix yet.
* **What the Dockerfile now does** (stage `runtime-prepared`, so the shell-less `RUNTIME_BASE=runtime-raw` path is unaffected): requests
  exactly `passwd=1:4.17.5-0+deb13u1` and `login.defs=1:4.17.5-0+deb13u1` from the signed Debian-Security index (apt verifies the
  signature), then requires the downloaded `.deb` files to match pinned SHA-256 values (taken from that signed index in the run above):
  | file | SHA-256 |
  |---|---|
  | `login.defs_4.17.5-0+deb13u1_all.deb` | `3fb067d6e9491eb88024ed12f2356394c1ae60e6da50291830ec9bccb28bd798` |
  | `passwd_…_amd64.deb` | `35deae8ce611c865bc9fc88120d9e4eaa93e001324a1db8403adfec280ce693b` |
  | `passwd_…_arm64.deb` | `d3155608228bd2a3d671cab10854cf2e0ad610695098dab78724cf794499af97` |
  | `passwd_…_armhf.deb` | `286c849304d43304f5b2641148dfba211569c18b1b3bf2b991b5a24635a4757d` |
  Installation is `--no-install-recommends`. No dependency is pulled in: the simulated install in the run above lists exactly "2 upgraded, 0 newly installed, 0 to remove".
  The dpkg inventory before and after must differ in exactly these two packages. An unknown architecture, a missing package, a checksum mismatch,
  a different version or any other change **fails the build**; there is no fallback to the vulnerable version. No general `upgrade`.
  Package lists and downloaded archives are removed afterwards.
* **Unchanged restrictions:** the set-id clearing (`passwd` re-installs set-id binaries; the following step clears every bit and fails the build if one is left),
  pip removal, the container user/entrypoint, no new packages, read-only application files (COPY, root-owned), capability and `no-new-privileges` runtime settings (checked
  by the release-security workflow, which also starts the application from the built image).
* **Snapshot investigation:** `snapshot.debian.org` is reachable and lists 1:4.17.5-0+deb13u1, and the base's own sources carry a
  snapshot timestamp (20261123, before the fix). A dated snapshot suite would need `Check-Valid-Until=false` (an expired signed
  Release file) and a second trust decision; pinned file checksums give the same fixed bytes with a smaller trust surface, so they were chosen.
* **Honest limitations:** the image is **not claimed to be byte-reproducible** (base layers, timestamps and the dpkg database
  are not controlled). The `.deb` bytes are fixed, but the build needs the Debian security mirror, and Debian removes
  superseded versions from it eventually, when this step fails closed and must be refreshed or removed.
* **Qualification scope:** the qualification in §12 applies to the actual hardened runtime image, the default `RUNTIME_BASE=runtime-prepared` Debian image that contains this step. The alternative `runtime-raw` target (the shell-less hardened base) does **not** include the remediation and does **not** inherit this qualification: it would need its own base-image check and release-security run.
* **Temporary:** when an official python base digest ships `passwd`/`login.defs` >= `SHADOW_FIXED`, bump the digest and delete the step;
  the release-security check "installed passwd/login.defs >= fixed version" stays.
* **Verification** is in the release-security run for the commit that carries it: installed versions read from the built image's dpkg database,
  the full Trivy scan with the register check, the set-id and application-start checks.

### 9.2 SQLite CVE-2026-119586: evidence (no acceptance)

* **Advisory / root cause** (Debian security tracker, NVD, VulnCheck, OpenCVE agree): the **sqlite3 command-line shell**, versions through 3.54.1: the `.recover`
  command writes attacker-planted dot-commands stored in `sqlite_schema.sql` values verbatim, so `.shell`/`.system` lines run when that output is fed back into the shell.
  The advisories describe no library flaw. Upstream fix status: reported fixed after 3.54.1 (3.54.2 per OpenCVE); Debian trixie has none at the time of the scan.
* **Image facts** (release-security evidence step, from the built image, printed every run and failing the run if violated): no `sqlite3`, `sqldiff`,
  `sqlite3_analyzer` or `sqlite3_rsync` executable anywhere in the filesystem; `sqlite3` is not on PATH; only `libsqlite3.so.0` (3.46.1-7+deb13u2) used by Python's `_sqlite3`.
  The base image has no `sqlite3` executable either (`bases.yml` run `49773226084`).
* **Reachability from the application:** the backend starts no process at all (`subprocess`, `os.system`, `os.popen` etc. are absent from `backend/app`
  and `docker-entrypoint.py`), never calls `executescript`, `load_extension`, `iterdump`, or a recover/dump function, and never runs SQL text from a file. The only paths
  that give SQLite an untrusted file are the admin-only backup restore routes: the file is size-limited and gunzipped, opened **read-only** through the library, refused if it declares a virtual
  table, checked with `PRAGMA integrity_check` under `trusted_schema=OFF`, then copied with the online backup API. None emits or interprets dot-commands. These facts are now
  pinned by `backend/tests/test_r627_sqlite_scope.py`.
* Operator-side: an operator who runs the `sqlite3` shell on a downloaded backup with `.recover` is outside the image; the proposal records that as a reassessment trigger/note.
* The library is not removed and database functionality is not weakened.

## 10. Health-check identity verification (follow-up)

| Requirement | Evidence |
|---|---|
| the managed ClientID is actually used | real v1.0.2 and v0.107.73: `boundary_real_adguard.py` (identified probe is logged before the client exists, with `client_id` = `aa-health-probe`); agent `real_probe_identity_test.go` |
| log and statistics exclusion switch **independently** | new `test_query_log_and_statistics_exclusion_switch_independently_on_the_real_release`: all four combinations on both releases, effect checked on the real log and counter |
| ordinary localhost and other clients stay visible | same test (plain `/dns-query` and `/dns-query/external-client` always logged and counted) |
| operator persistent clients preserved; conflicts reported, never touched | `boundary_real_adguard.py` conflict and operator-client assertions; `test_an_operator_client_using_the_id_or_the_name_is_a_conflict_and_never_touched` |
| access-list restrictions reported accurately | real allow-list/deny-list states `blocked_by_allowlist`/`blocked_by_denylist`; lists never altered |
| persistence across restart | real restart on both releases; exclusion still `provisioned` and effective |
| configuration failure never reports exclusion | unreachable server, failed write, failed read-back and conflict produce error/conflict states, never `provisioned`; `probe_client_id_for` hands the ID to the agent only for `provisioned` |
| 5 s interval and native exclusions preserved | unchanged agent interval; exclusion is AdGuard Home's own `ignore_querylog`/`ignore_statistics` |

### 10.1 Readiness semantics (documented, not changed)

The 5 s DoH-gateway probe sends one DNS query through AdGuard Home's DoH endpoint. **A successful transport response is not proof of successful DNS
resolution.** The gateway counts any well-formed DNS answer, including SERVFAIL and REFUSED, as "forwarding works"; only an HTTP/transport failure makes it not ready.
The identity affects only how the probe is labelled; if the identified request is REFUSED (for example an access list), the plain probe is sent in the same cycle and the result is reported as
`identity: refused` without changing readiness. An earlier idea of requiring NOERROR was withdrawn because the real test instances answer SERVFAIL (dead upstream) and an access list that refuses loopback
would take a serving gateway out of service. This is a pre-existing readiness policy and a known limitation; changing it needs its own decision.

## 11. Upgrade reconciliation: limitation and requirements

* **Multi-director automatic upgrades:** a peer director whose upgrade record is `prepared` or `installed` (superseded or not) still blocks the other director's *automatic* upgrade. Superseding a record changes only how it is
  presented, never the peer-director protection. With two directors in that state an operator must use the forced update. This is a deliberate limitation, **added to the HA acceptance requirements** for multi-director/multi-backend HA (a production blocker that stays open): the HA acceptance must show an automatic upgrade of both directors in sequence, a blocked-peer case, and recovery from a stale peer record.
* **Superseded records stay historical evidence.** They remain in the operations response (`superseded`, with both versions, the rollback information and the exact reason) and in the audit history. Removal from "Active operations"
  never erases a genuine failure (a rolled-back shipped artifact stays failed) and never implies the artifact was verified: nothing is confirmed unless the exact version, build commit, health and every role pass.

## 12. Qualification (TEST candidate, 16 December 2026)

**R6.2.7 is qualified as a TEST release candidate by CI and release-security (sections 12.1 to 12.3). The operator has since deployed it to the isolated TEST environment and confirmed the live acceptance outcome in section 14.1 (operator-confirmed, not independently captured). All ten formal production release blockers stay open.**

### 12.1 What was qualified

| Item | Value |
|---|---|
| Tested implementation commit | `0ebc10780e3cbe5fa05d128ca307ec4bf4b0c96a` (branch `testing/encrypted-dns` on the private repo `aa`; later commits on the branch are documentation and candidate pins only, `[skip ci]`, and change no code, Dockerfile, workflow or register) |
| CI | run `49779619059`: **8/8 jobs success** (backend tests, frontend build, agent tests, agent build amd64, arm64 and arm, browser e2e, real AdGuard Home integration) |
| Image build | run `49779618736`: success |
| Release security | run `49779618756`: **4/4 jobs success** (frontend dependencies, agent modules, python dependencies, container image) |
| Scan result | **FIXABLE 0, UNREVIEWED 0, RELEASE BLOCKERS 0, ACCEPTED FOR TEST ONLY 49** (the 48 earlier acceptances plus CVE-2026-119586) |
| Qualified manager image | `ghcr.io/westridaz/aa@sha256:fae884a89d6f3b570402a0b088ef8b67be5000ae33cfacff614f14c9e90ef2d5` |
| Agent version | `0.6.0-rc1-dev.1f8bd9f2f2f7` |
| Agent source commit (`release/AGENT_COMMIT`) | `a1e9041e5f0a6a743885fe01d0d7480f0436d5b5` |
| Agent source-tree hash | `1f8bd9f2f2f70401ea4119bfcfa5228ad2394cd4` (`git rev-parse HEAD:agent`, identical at the tested commit; `git diff --stat a1e9041 HEAD -- agent` is empty) |
| Toolchain | go1.26.12, 5 modules |
| Agent SHA-256, linux/amd64 | `960d8fb291e7e449cb6bfde7d8538fc700b0d7685da1c5438502879a2268db70` |
| Agent SHA-256, linux/arm64 | `a8eed11e5065b04c1f805a4b8bbf8629d8af1a08cac125b07307844d88a0907e` |
| Agent SHA-256, linux/arm | `0aad7d880824ce09d223dff9e6d011da07544ac1d87a21c527f1cc30977b2ed3` |
| Base images (digests unchanged) | `python:3.14-slim@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e` (builder and runtime); golang and node pins unchanged |

The agent checksums are the ones the release-security job verified against the manifest inside the published image ("OK linux/…"). The agent is **new** compared with R6.2.6 (`0.6.0-rc1-dev.971c77dafd5e`): the manager must be updated and the agents must be updated too (section 13).

**Scope of the qualification: the actual hardened runtime image**, i.e. the default build (`RUNTIME_BASE=runtime-prepared`, the Debian image that contains the shadow-utils step, pip removal and set-id clearing). The alternative `runtime-raw` target (the shell-less hardened base, built with `--build-arg RUNTIME_BASE=runtime-raw`) does not run that step, was neither built nor scanned here, and **does not inherit this qualification**.

### 12.2 Test-count reconciliation against R6.2.6

| Suite | R6.2.6 | R6.2.7 (run `49779619059`) | Change |
|---|---|---|---|
| Backend (pytest, 0 skipped) | 1,192 | **1,217** | +25: 15 health-identity, 7 upgrade reconciliation, 3 SQLite scope |
| Go (PASS events, 0 FAIL) | 702 | **710** | +8: probe identity, spec decoding, capability |
| Frontend unit | 55 | **55** | 0 |
| Browser e2e (all pass, 0 fail) | 57 | **68** | +11: 7 Query Log layout, 4 health-check section |
| Acceptance self-test | 31 | **31** | 0 (re-run locally on this branch: 31) |
| Backend + Go | 1,894 | 1,927 | +33 |
| Total reported events and assertions | 2,037 | **2,081** | +44 (= 25 + 8 + 11) |

Not in these counts: 14 manager boundary tests (`backend/tests/boundary_real_adguard.py`: 6 original plus 8 for the four independent exclusion combinations, each on both AdGuard Home releases) and the Go `realadguard` tests. Both run in the real-AdGuard CI job, which succeeded; CI forbids skipped tests, so they live in non-collected files. The real AdGuard Home releases tested are **v1.0.2 and v0.107.73**, from the pinned binaries.
Historical tests modified are disclosed in section 6; none was weakened.

### 12.3 Security gate (final)

* shadow-utils CVE-2026-150246: fixed. The built image holds `passwd` and `login.defs` 1:4.17.5-0+deb13u1; zero set-id files; zero fixable findings. Temporary step, to be removed when an official base carries the fix (section 9.1).
* SQLite CVE-2026-119586: **one** new register entry, TEST only, applied after the operator's approval on 2026-12-16, machine-readable `expires` 2027-01-15, five reassessment triggers; the finding is still reported by the scanner. Not approved for production. See section 9.2 and the proposal file.
* CVE-2026-91094 (dpkg) is unchanged and still **expires 2027-01-15**; the 48 earlier entries are byte-identical.

### 12.4 Limitations that remain (stated, not hidden)

* **Readiness semantics (section 10.1):** a successful transport response from the 5 s DoH probe is not proof of successful DNS resolution (any well-formed DNS answer counts). Unchanged policy.
* **Multi-director automatic upgrade (section 11):** a peer director's unconfirmed `prepared`/`installed` record blocks the other director's automatic upgrade, superseded or not; two directors in that state need the forced update. Part of the HA acceptance requirements.
* The image is not byte-reproducible; the shadow-utils step needs the Debian security mirror; only the amd64 checksum branch has run in CI (section 9.1).
* Live evidence is **operator-confirmed only** (section 14.1): no terminal output, screenshot or log was captured or supplied, and none is reproduced or invented here. No claim of live qualification is made from CI, mocked or synthetic tests.
* Ten formal production blockers open: B2 rollback/reboot; B5 fresh port-3000 provisioning; B8 DEV isolation; dual-stack encrypted interoperability; DoH external admin exposure; client identity; certificate renewal/generation race; multi-director/multi-backend HA; DoQ/QUIC limits; production security assessment.

## 13. Exact manager upgrade instructions (TEST only)

Nothing here is run by the automation; the operator performs it on the TEST manager, never on DEV or production.

1. Record the running image: `docker inspect --format '{{.Image}} {{index .RepoDigests 0}}' <manager container>` (this is the rollback target; the R6.2.6 image is `ghcr.io/westridaz/aa@sha256:67996dff62ee25015137be64254eafa2b115fe1a0c4decb1a15d3b73aa5df7db`).
2. Back up the manager database with the built-in backup (Settings, Backups, "Back up now") and copy the file off the host.
3. Set the image to the immutable digest, never a tag: `ghcr.io/westridaz/aa@sha256:fae884a89d6f3b570402a0b088ef8b67be5000ae33cfacff614f14c9e90ef2d5`, then `docker compose pull && docker compose up -d`. The manager keeps its existing `SECRET_KEY`/`FERNET_KEY`; the database migrates itself (no destructive change).
4. Check `GET /api/health` returns 200 and the container is healthy. Overview, Active operations: the stale R6.2.6 TEST-DNS operation may now appear under "superseded" with its reason (history, not success).
5. Update the TEST agents (normal TEST agent update): expected agent version `0.6.0-rc1-dev.1f8bd9f2f2f7`, commit `a1e9041e5f0a6a743885fe01d0d7480f0436d5b5`. Directors and backends in any order. Until an agent lists `doh-probe-identity.v1` the manager does not send it `probe_client_id`, so a mixed fleet keeps working with the legacy probe.
6. In DNS backends of the TEST zone, "Internal health-check identity" turns on by default for DoH zones: the managed AdGuard Home client `AdGuard Admin health check` (id `aa-health-probe`) is created on the backends. Operator clients and access lists are not changed.
7. **Rollback:** restore the recorded image digest (step 1) and `docker compose up -d`; restore the step-2 backup only if the database needs it (the restore creates a pre-restore safety copy). The agents can stay: an R6.2.6 manager ignores nothing it was sent. The managed AdGuard Home client can be left in place or removed by switching the setting off before rolling back.
8. Do not touch DEV or production; do not deploy on the production manager.

## 14. Live acceptance checklist (operator, TEST only)

Record each line as PASS, FAIL or not run, with the captured command output or screenshot, against the candidate values in `docs/design/live-test/env.sh`.

**A. Upgrade and reconciliation**
1. Manager runs the digest `sha256:fae884a8…`; `/api/health` 200.
2. The old TEST-DNS upgrade operation is shown as superseded (not Active) with both versions and the rollback information; it is not displayed as success or as a failure of the new artifact.
3. After the agent update: all hosts online with version `0.6.0-rc1-dev.1f8bd9f2f2f7`, commit `a1e9041e…`; the upgrade is confirmed only after exact version, commit, health and roles match.
4. (Open, HA requirement) with two directors, note whether the peer record blocks the automatic upgrade; record the forced-update path.

**B. Health-check identity**
5. DNS backends tab shows the section with per-backend state `provisioned` (or an accurate conflict/blocked reason) after the agent update.
6. On each backend's AdGuard Home UI (Settings, Client settings) exactly one client `AdGuard Admin health check`, id `aa-health-probe`, with the expected exclusions; operator clients unchanged.
7. Query Log (AdGuard Home and Insights): after 60 s no entries for `aa-health-probe` and no rise of the statistics counter from the probe; a manual `dig`/DoH query from an ordinary client still appears and is counted.
8. Switch only "query log" exclusion off: probe entries appear, statistics stay unchanged; back on. Then only "statistics". Restore both.
9. Restart AdGuard Home on a backend: client and exclusions persist.
10. If an access list is set that refuses the ID, the page says `blocked_by_allowlist`/`blocked_by_denylist`; the list is untouched; the gateway readiness behaves as documented in section 10.1.
11. The probe interval is still 5 s (agent status, `probe.interval_seconds`).

**C. Insights, Query Log**
12. Full-width table, no page overflow, horizontal scroll inside the table only; timestamps, server and client not truncated; tooltips show full IPv6 addresses, domains, answers and upstream URLs.
13. Resize a column, reload: width kept; Reset restores the default widths. Live sits next to Refresh; "Hide internal health checks" sits with the other filters; live refresh keeps filters, widths and scroll position. Check light and dark themes on desktop and a phone-sized window.

**D. Regression**
14. DNS continuity on IPv4 and IPv6 (UDP/TCP 53, DoT 853, DoH 443, DoQ 853) before and after; DoH administration paths still 404.
15. Secure management (HTTPS direct and VIP, redirects, untrusted-source denial) unchanged from R6.2.6.

Not covered by this checklist and still open: established-connection revocation, restart persistence of the whole fleet, certificate renewal lifecycle, multi-director and multi-backend failover, withdrawal and rollback, the production security assessment.

### 14.1 Live acceptance outcome (operator-confirmed, 16 December 2026)

At 12:23 CET on 2026-12-16 the operator reported that R6.2.7 was deployed to the isolated TEST environment and that twelve items were checked successfully. **Evidence class: Operator-confirmed.** These are the operator's statements; no terminal output, screenshot, log or browser capture was provided to this repository, and none is recorded or invented here. The qualified artifacts are unchanged: manager `sha256:fae884a8…`, agent `0.6.0-rc1-dev.1f8bd9f2f2f7` (commit `a1e9041e…`), tested head `0ebc107`; the regression baseline stays 2,081; the security register (49 TEST-only acceptances, CVE-2026-91094 and CVE-2026-119586 both expiring 2027-01-15) is unchanged.

| # | Operator-confirmed item | Checklist lines it covers | Result |
|---|---|---|---|
| 1 | Manager updated and healthy | A1 | Confirmed |
| 2 | Both TEST agents updated | A3 (updated; the exact version and commit strings were not separately reported) | Confirmed |
| 3 | Overview has no stuck upgrade operation | A2 (no stuck operation) | Confirmed |
| 4 | Query Log uses the full available width | C12 (width only) | Confirmed |
| 5 | Dedicated health-check client provisioned | B5, B6 (provisioned) | Confirmed |
| 6 | Native query-log exclusion verified | B7 (query log) | Confirmed |
| 7 | Native statistics exclusion verified | B7 (statistics) | Confirmed |
| 8 | Independent exclusion switches tested | B8 | Confirmed |
| 9 | Restart persistence verified | B9 | Confirmed (which restart, AdGuard Home or agent or both, was not stated) |
| 10 | IPv4 and IPv6 DNS, DoT, DoH and DoQ verified | D14 (transports) | Confirmed |
| 11 | HTTPS management and redirects verified | D15 (HTTPS management, redirects) | Confirmed |
| 12 | CLEAN servers remain unchanged | not a line of the checklist above (added by the operator) | Confirmed |

**Checklist cases not covered by this confirmation: UNVERIFIED** (nothing is assumed from the twelve items):

* A2: that the old operation is shown as *superseded* with both versions and the rollback information (only "no stuck operation" was confirmed).
* A3: the exact agent version string and commit on each host.
* A4: multi-director automatic-upgrade behaviour (open HA requirement; the TEST zone has one director).
* B6: that operator-created persistent clients on the backends were unchanged.
* B7: that ordinary clients (localhost and external) stay visible and counted while probes are excluded.
* B10: the access-list refusal states (`blocked_by_allowlist`/`blocked_by_denylist`) and the gateway readiness behaviour (section 10.1).
* B11: the 5 s probe interval in the agent status.
* C12: no truncation of timestamps/server/client, full-value tooltips, horizontal scroll confined to the table.
* C13: column resize and saved widths, Reset, Live next to Refresh, filter grouping, state kept on live refresh, light and dark themes, phone-sized window.
* D14: DoH administration paths still returning 404.
* D15: denial from an untrusted source.

Outcome: the core R6.2.7 behaviour (upgrade reconciliation, dedicated health-check client with independent native exclusions, restart persistence, Query Log width, DNS continuity, management transport, clean servers untouched) is operator-confirmed live on the TEST environment. This does not close any of the ten production blockers, the readiness-semantics limitation (section 10.1) or the multi-director upgrade limitation (section 11), and is not production qualification. The remaining gaps from R6.2.6 and B2 are planned in `docs/design/encrypted-dns-next-acceptance-plan.md` (plan only; nothing implemented or run).

## 15. Status

Qualified as a TEST candidate (section 12); live acceptance operator-confirmed on the isolated TEST environment (section 14.1; unverified cases listed there). Next: the acceptance plan for the outstanding R6.2.6 management-transport gaps and B2 (`encrypted-dns-next-acceptance-plan.md`), not started. No merge, deployment or production activation; `aa/main` stays at `7f965a56673b7b967e66d7383a2ede9c54f8d722`.
