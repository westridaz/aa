# Encrypted DNS, R6: release engineering, manager integration and release-candidate preparation

STATUS: implementation checkpoint. A release candidate prepared for **operator-controlled TEST
qualification**. Nothing here was deployed, activated or merged by Claude; `main` is unchanged
(`7f965a56673b7b967e66d7383a2ede9c54f8d722`), nothing was pushed to `origin`, the fork was not
touched, and the live KMS firewall, production services, manager and NPMplus were not modified.
No behaviour of a live system is claimed anywhere in this document: every statement about live
behaviour is listed as UNVERIFIED in the blocker matrix (section 12) until the consolidated
acceptance procedure (section 10) has run and reported PASS.

> **Superseded in part by R6.1 (`encrypted-dns-r61.md`):** the F-1/F-2 findings recorded here are resolved or recorded there, the 18-check acceptance procedure became 20 checks bound to the candidate, and the candidate image changed. This document stays as the history of the R6 checkpoint.

## 1. Starting checkpoint and the complete CI history

R4 (native DoQ) was approved: agent commit `75afe80ee67622bc1145441a16df097392b25683`, docs `5be9ff3`,
image `ghcr.io/westridaz/aa@sha256:46ab59bf4f05612ee4d4b83702fdb26c6af2adcc8686b60188ae9cc31acc944f`.
Regression baseline at that checkpoint: **1,407 events = 830 backend + 577 Go**.

Development and CI failure history that this document keeps on record (none of it is rewritten):

| What | Commit | Run | Result |
|---|---|---|---|
| Dependency workflow, cancelled | `e89af16` | CI 49413210339 | cancelled; its audit run 49413210489 succeeded |
| First govulncheck gate | `d7f895f` | CI 49414166877 | `agent tests` **failed** at the govulncheck step on the runner's cached Go 1.26.11 standard library (four `net/http` advisories) before any test ran; the other five jobs passed; image 49414166865 succeeded; audit 49414166869 succeeded |
| R5.4 TOTP | R5.4 | CI 49402534598 | **failed on its first attempt** (`tests/test_totp.py::test_sign_in_then_asks_for_the_code`, a 30-second time-step flake: 1 failed / 821 passed) and **passed on rerun**. R5 did not change the backend. It is not a clean first-attempt run. |
| R4 | `1783b5e` | CI 49413434736 | success (audit run 49413434879: "No vulnerabilities found") |
| R4 | `062ecd8` | CI 49415068856 | success (Go 576, backend 822, image 49415068892) |
| R4 | `75afe80` | CI 49415634456 | success (Go 577, backend 830, image 49415634213) |
| R4 docs | `5be9ff3` | CI 49416727135 | success (Go 577, backend 830, image 49416727129, digest `sha256:ba3f616d56c69297cda5789d900e0e1a035100ac19d462cd0fe16d3d64f0f94f`) |

R6 history (all on `aa/testing/encrypted-dns`, newest last):

| Commit | Content | CI | Image |
|---|---|---|---|
| `8461e16` | R6.3 agent: per-protocol operator authorization | not pushed alone | |
| `e5eada3` | R6.4/R6.5: manifest, verified upgrade, confirm/rollback | 49419331729 **all six jobs passed** | 49419331901 **failed** (see below) |
| `90c2fa5` | fix: manifest tool, role routes | 49419901823 success | 49419901834 success |
| `f438ad3` | **mislabelled commit**, see below | not pushed alone | |
| `87b4d6d` | R6.1/R6.2/R6.3 manager | 49421633658 success | 49421633623 success |
| `6402992` | R6.2 frontend, Dutch strings, node tests | 49422357868 success (Go 610, backend 929) | 49422357724 success |
| `a5b527c` | R6.6/R6.7 security workflow, inventories, acceptance script | 49422928998 success | 49422929007 success; the release-security run 49422929266 **failed in its image job** (the Trivy action tag did not resolve), the other three jobs passed |
| `d4ac2de` | Trivy from a pinned container image | 49423495887 success | 49423495871 success |
| `23c887f`, `f7acfb1`, `cd7e2ef`, `a5ee4ed`, `9bbe79d` | release-security diagnostics only (workflow file); no code change | success each (CI/image) | success each |
| `2db60ed` | Trivy gate moved last | 49428009250 **failed**: `tests/test_lists.py::test_insights_summarise_history_and_source_health` (see below); 928 passed, 1 failed; Go 610 PASS, node 9/9, govulncheck clean | 49428009357 success, digest `sha256:2227a03372d03522bb32ebc81eb0b0fa935f34db6d1fbb80a7986b2c177b4bcb` |
| next | determinism fix of that test + this document | see the checkpoint report | |

Disclosures about this history:

* **Image failure of `e5eada3`.** The release manifest tool read its module list from its own build
  information, which has no third-party modules, so `go run ./cmd/release-manifest` stopped the image
  build ("no module information is embedded in this tool"). Fixed in `90c2fa5`: the toolchain and
  modules are now read from the built agent binaries, and every architecture must agree.
* **A gap found on the way.** The agent registered the `activation`, `certificates` and `doh_gateway`
  roles but had no HTTP routes for them, so the manager could not have reached them. `90c2fa5` adds
  `/v1/activation`, `/v1/certificates` and `/v1/doh-gateway`, tested to need the manager's certificate.
* **Mislabelled commit `f438ad3`.** A background command left over from the compaction of the earlier
  session committed the manager work in progress (`encrypted.py`, model and host edits) under the
  message of `8461e16`. It was never pushed on its own and is part of the history of `87b4d6d`.
  The history was not rewritten; the message is simply wrong.
* **`ci.sh` selected the wrong run id** for `a5b527c` (it printed the release-security run as the image
  run). The image run is 49422929007; the table above has the right ids.
* **A time-of-day flake in an existing test, found by the run of `2db60ed`.** `test_insights_summarise_history_and_source_health`
  (not touched by R6) creates an event "one hour ago" and expects it in today's bucket. Between 00:00 and 01:00 UTC
  that event belongs to yesterday, and the CI run of `2db60ed` happened at about 00:2x UTC, so the test failed
  (`daily[-1]["added"]` was 0, not 30). Earlier runs had passed only because they ran before midnight UTC. R6 did
  not cause it. The test now creates the event at `now`; every assertion is unchanged. The failed run is kept in
  the table above and was not rerun.
* No CI run was rerun to obtain a pass in R6. No test was skipped or deleted; the one existing test changed is the
  one above, plus the stubs listed in section 11.

## 2. Operator decision on DoQ affinity (approved)

Per-flow IPVS mapping, **no source persistence, no global IPVS timeout changes.** Accepted: connection
resets on a client address or port change, on backend loss and on director failover. The same-source-port
limitation is documented (R4 design, section 5): an existing IPVS entry for the same client address and
port keeps directing traffic to a backend that has become unhealthy until the entry expires (default UDP
timeout 300 s), so a client reconnecting from the *same* source port can still reach the failed backend
for a while. Persistence and global timeouts are not introduced without live evidence; the acceptance
check `doq-interop` records what is observed.

## 3. R6.1 manager integration

New modules: `backend/app/encrypted.py` (settings, validation, authorization, the staged gate),
`backend/app/routers/encrypted_dns.py` (API), tables `EncryptedZoneConfig` and `EncryptedActivation`,
and `Agent.encrypted_state` (observed status only).

* **Independent per-zone settings** for DoT, DoH and DoQ: enabled, service hostname (a DNS name; never an
  IP, wildcard or trailing dot), port (defaults 853, 443, 853; native DoQ stays on 853), and certificate
  warning/critical thresholds (defaults 14 and 5 days; critical must be lower than warning).
* **Listener conflict and management exposure validation.** Ports 53, 22, 80, 3000, 3001, 8080, 8443, 9090
  and every web or DNS port of the zone's own servers are refused for an encrypted listener; two enabled
  protocols may not share a transport and port (DoT/DoH on 853 conflict, DoT and DoQ on 853 do not, being
  TCP and UDP).
* **Staged, fail-closed provisioning.** A stage is attempted only when every earlier one is *verified from
  fresh runtime status*: (1) the operator authorization is applied on every director and backend;
  (2) every backend holds a valid certificate for the hostname (not expired or critical, name covered);
  (3) AdGuard's encrypted listeners / the DoH backend preparation are applied; (4) backends are ready
  (and for DoH the gateway is ready with no exposure reasons); (5) only then do the **directors** receive the
  encrypted service spec, and `verified` additionally needs every director to report the service applied
  and its runtime verification `verified`.
  `director_services()` is the only door: it returns `None` (the legacy plain-DNS spec, with its original
  hash) unless the gate passes, so an encrypted spec is never sent before the backend components are
  provisioned and verified.
* **Fresh capability negotiation** is unchanged and still applies to the spec that finally goes out: every
  enabled director is read from the agent itself, an unreachable or incapable peer blocks it (R1.1).
* **Separate states.** The API reports `desired`, `applied` (a director demonstrably serves it), `verified`
  (all five stages done), and `state` in `off | blocked | provisioning | verified | degraded | failed |
  draining`. "Applied" is never shown as "verified"; `degraded` is a serving protocol whose prerequisite
  regressed.
* **Reverse-order teardown.** Disabling or revoking removes the service from the directors first. A backend
  role is kept while any director still reports serving the protocol and is stood down only afterwards;
  the grants are removed last. The status reports `draining` meanwhile.
* **Plain DNS zones are unchanged**: a zone nobody configured produces byte-identical specs (the legacy
  golden files are untouched; a test asserts no `services`, `requires` or `tls_listeners`).

## 4. R6.2 management interface

`/api/encrypted-dns` and the **Encrypted DNS** page (Fleet menu). Shows plain/DoT/DoH/DoQ settings per
zone, IPv4/IPv6 readiness (the zone VIPs and the backends' addresses), director capabilities and
eligibility, backend health and listeners, DoH gateway readiness and exposure reasons, certificate expiry
class, days left, active fingerprint, renewal failures and whether the last known good certificate is being
served, the stage-by-stage blockers, agent compatibility/upgrade state (version, build commit, pending
upgrade phase), and the plain-DNS risk (section 6). Thresholds are editable per protocol.

* Permissions: any signed-in user may read; changing settings needs the `load_balancers` permission;
  **authorizing or revoking a protocol needs an administrator**, and both are audited.
* Input validation: 422 for every invalid hostname, port, threshold, scope or duration.
* **No key material or credentials**: the API never reads or returns a key; agent-reported status passes
  through a scrubber that drops any field whose name suggests a secret (only `key_type` and fingerprints
  are allowed through). Tests inject `private_key`, `api_token` and a PEM into agent status and assert none
  reaches the response.
* Existing interfaces (`/api/load-balancers`, `/zones`, `/servers`, `/agents`) are asserted unchanged.
* Frontend regression coverage: `npm test` (Node's built-in runner, no new dependency) runs 9 tests on the
  presentation rules and a static check that the view never binds a key or credential field; it is a CI step
  of the existing `frontend build` job. Dutch strings were added with the merge tool.

## 5. R6.3 explicit, fail-closed activation

Three layers, never conflated:

1. **Artifact capability**: what the binary contains (`/v1/info` `artifact_capabilities`; every build lists all
   four).
2. **Operator authorization**: a per-protocol grant, **off by default**, with scope `test` (max 30 days) or
   `release` (max 365 days), an expiry and the operator's name, stored 0600 and replaced atomically on the
   agent (`activation` role), recorded in the manager (`EncryptedActivation`). A corrupt or missing file means
   everything off. The manager sends exactly the unexpired grants, so revoking sends the empty set.
3. **Runtime readiness**: the existing role checks and the R1.1 VRRP gate.

`/v1/info` `capabilities` lists an encrypted capability only while its protocol is authorized *and* its role is
ready; `artifact_capabilities` always lists them. An artifact never activates itself. The old development
locks stay as test hooks that are OR-ed with the grant, they cannot be set in production. A separately
authorized **TEST-only activation** needs no merge and no global switch: an administrator grants scope `test`
for the protocol in the manager, and it expires on its own. No safety gate was removed: authorization is an
additional requirement on top of strict validation, script security, the ten-second verification window,
rollback protection, LKG, drain preservation, durable applied-service verification and the VRRP gate.

## 6. Risk: losing plain DNS when an encrypted eligibility gate fails

Investigated and kept **fail-closed**. A director whose configured encrypted service cannot be served fails
its VRRP check script and drops the VIPs, and with them its plain DNS. The loss is zone-wide only when *every*
director is ineligible. `plain_dns_risk()` computes this from the directors' reported verification and the API
and page state it explicitly ("Plain DNS is down for this zone"), so the operator sees the exposure instead of
discovering it. Mitigations that exist: the staged gate refuses to send an encrypted spec to a director until
the backends are verified; one director is upgraded at a time; the previous configuration is the LKG. What
does **not** exist, deliberately: a mode that keeps plain DNS up while an encrypted service is broken, because
that would let a director own a VIP while advertising a service it cannot answer. That trade-off is the
operator's decision and is listed as an open item for the TEST qualification (`failover`, `vrrp-gate`).

## 7. R6.4 artifact-based agent versioning

* **Explicit release version**: `agent/RELEASE` (now `0.6.0-rc1`). A tag `vX` must equal it. A non-tag build is
  `<RELEASE>-dev.<12 hex of the git tree hash of agent/>`, so **a commit that does not change `agent/` does not
  change the version** (the tree hash of `agent/` is `9cc85882cbd5…` in `90c2fa5`, `87b4d6d`, `6402992`,
  `a5b527c` and `d4ac2de`, whose commits changed manager, frontend, documentation or workflows only).
* **Manifest** (`/app/agent-bin/manifest.json`, written in the image build by `cmd/release-manifest` from the
  built binaries): release version, build commit, agent source tree, exact Go toolchain, every linked module
  with version and `go.sum` hash (a replaced module fails the build), per architecture OS/arch/SHA-256/size,
  the artifact capabilities and compatibility metadata. `VERSION` must equal it.
* **Immutable identifiers**: the image digest, plus the per-binary SHA-256 in the manifest.
* The manager verifies the shipped files against the manifest on every read; a binary that does not match
  (corrupted or replaced), a manifest that is incomplete or unparseable, or a `VERSION` that disagrees
  withholds the affected binaries instead of offering them. A development image without a manifest keeps the
  legacy behaviour.
* Dev CI keeps detecting changes (the dev version moves when `agent/` changes); a release artifact traces to
  one commit and one tree.
* Toolchains observed: CI jobs built with Go **1.26.11**; the release-security run used **1.26.12**; the image
  stage uses `golang:1.26-alpine` and records its exact version in the manifest. The module versions are in the
  manifest and in `agent/go.sum` (quic-go v0.66.0, x/net v0.65.0, x/crypto v0.61.0, x/sys v0.51.0).

## 8. R6.5 safe upgrade and rollback

Agent (`selfupdate`): the candidate is downloaded and checksummed, then asked to describe itself (`info`:
version, commit, OS, architecture, Go version, capabilities). The upgrade is refused **before the running
binary is touched** on a checksum mismatch, a wrong OS or architecture, a version that disagrees with the
request, a manifest commit/arch mismatch, a candidate that cannot describe itself, or an **unsupported
downgrade** (the candidate lacks a capability the active configuration requires, read from the keepalived
`requires` header: HTTP 409). Only then is the previous binary copied to `<exe>.prev` (checksummed), a
record written (`prepared`), the binary replaced and the record set to `installed`.

The manager confirms (`POST /v1/self-update/confirm`) **only after a fresh runtime verification** in the same
pass: the shipped version is running, health answered and every enabled role reports `ready`. Without
confirmation the agent counts boots; after more than 3 unconfirmed boots (a crash loop) it restores the
preserved binary itself, and an interrupted `prepared` phase is repaired at startup. Manual rollback
(`POST /v1/self-update/rollback`) verifies the preserved binary's checksum and is refused if it would lose a
required capability. Credentials, CA and configuration are not touched by any of this; directors hold no
private TLS key (the certificate store lives on backends).

Manager: **no automatic downgrade** (`is_downgrade`; a forced update by the operator is the only way, and the
agent still refuses it if it would lose a capability); **one director at a time** (an automatic upgrade waits
while another director of the zone is offline or has an unconfirmed upgrade); the manager never reports an
upgrade as converged without that fresh verification.

Limits, stated plainly: a configuration gate that requires a capability protects only against binaries that
read it. **It does not protect against an arbitrary older binary that rewrites or removes the gate**, and this
document does not claim it does; the defences are the pre-swap refusal above, the checksummed preserved
binary and the manager's refusal to downgrade automatically. Interrupted-upgrade and restart-recovery
behaviour is covered by automated tests with simulated hosts; a real reboot is the `upgrade-canary` check.

## 9. R6.6 security and release packaging

Assessment workflow `.github/workflows/release-security.yml` (no ignore file, no waiver; a finding turns the
run red). Results of the runs so far (job logs, not artifacts):

| Area | Tool | Result |
|---|---|---|
| Go modules and standard library | `govulncheck ./...` on Go 1.26.12 | **No vulnerabilities found** (CI `agent tests` on 1.26.11 also clean) |
| Python (56 resolved packages from `requirements.txt`) | `pip-audit` | **No known vulnerabilities found** (also run locally on the same resolved set) |
| Frontend (npm, production and development) | `npm audit` | **found 0 vulnerabilities** |
| Container image, artifacts | manifest verification of the shipped binaries (run 49428009327) | **OK** for `linux/amd64`, `linux/arm`, `linux/arm64` against `manifest.json`; version `0.6.0-rc1-dev.9cc85882cbd5`, commit `2db60ed…`, toolchain **go1.26.12**, 5 modules |
| Container image, key material | file scan of the image (same run) | no key material or credential files outside system packages |
| Container image, vulnerabilities | Trivy 0.58.1 | **UNRESOLVED FINDINGS, see below**: the gate is red |
| Licences | `docs/release/python-licences.md`, `frontend-licences.txt`, Go module list in `deps.yml` | recorded; no unknown licence among the production dependencies; one MPL-2.0 Python package (`certifi`) and the SIL OFL / UFL font packages are notable, all permit this use |

**Unresolved image findings (not waived, no ignore file; the gate stays red).**

* **F-1: `setuptools 70.3.0`, CVE-2025-47273 (HIGH, fixed in 78.1.1), CVE-2026-59890 (MEDIUM), GHSA-xmj3-9gf7-h52w (LOW).**
  The only fixable HIGH, and the reason the gate fails. Evidence from the run's diagnostics: it is **not an installed
  package**. It is listed in `pip 26.3`'s own `_vendor/vendor.txt` (`setuptools==70.3.0`, vendored as `pip/_vendor/pkg_resources`)
  in the `python:3.14-slim` base layer, and Trivy reports it from that file (no file path). The affected code of
  CVE-2025-47273 is `setuptools.package_index`; **no `package_index.py` exists anywhere in the image**, and the other
  two advisories concern building source distributions and Windows paths. This analysis says the vulnerable code is not
  present; it does not make the finding disappear. **Decision for the operator:** accept it as not reachable (then add
  a documented, dated entry reviewed by the operator, which this workflow does not contain), or build on the hardened
  runtime base the Dockerfile already documents (`dhi.io/python:3.14-alpine`, no pip), or add a build step that removes
  pip from the default runtime image (the runtime stage has no `RUN` by design, so that needs a separate stage).
* **F-2: 47 HIGH findings in Debian 13.8 base packages, none fixed by the distribution at scan time** (the gate, which
  ignores unfixed issues, reports 0 for the OS layer; the full report lists all 192 findings: 0 critical, 47 high,
  61 medium, 70 low, 14 unknown): util-linux family CVE-2026-76642 (`bsdutils`, `libblkid1`, `liblastlog2-2`, `libmount1`,
  `libsmartcols1`, `libuuid1`, `login`, `mount`, `util-linux`), ncurses CVE-2025-69720 (`libncursesw6`, `libtinfo6`,
  `ncurses-base`, `ncurses-bin`), `libacl1` CVE-2026-54369, `libsqlite3-0` CVE-2026-119373, `libsystemd0` and `libudev1`
  CVE-2026-16742, `perl-base` CVE-2026-9538 (fix deferred). They come with the base image and are fixed by a rebuild
  once Debian ships fixes; nothing in this release works around them. Re-run the workflow on the final image.

Python requirements are bounded rather than fully pinned (`starlette>=…`, `anyio>=…`, `boto3>=1.35,<2`), so
the image can resolve newer releases than the ones audited here; the audited set is recorded in
`docs/release/python-resolved-requirements.txt` and the workflow re-resolves it at assessment time. A hash-pinned
lock file is a follow-up, not done here.

**Protected certificate-store backup and restore.** The store is `/var/lib/adguard-admin-agent/certs` on each
*backend* (never on a director). It holds generations (`gen-*`, each with `fullchain.pem`, `privkey.pem` and a
record) and a `live` link. The directory is 0700 and its files 0600; the agent re-tightens the mode when it
opens the store.
* Back up as root with the mode preserved, encrypted at rest and stored separately from the application
  backups: `tar --numeric-owner -C /var/lib/adguard-admin-agent -cpf - certs | age -r <recipient> > certs.tar.age`.
  The manager's own backups do not contain these keys and must not be extended to.
* Restore on the same host with the agent stopped, then decrypt as root into `/var/lib/adguard-admin-agent`
  (`age -d … | tar -C /var/lib/adguard-admin-agent -xpf -`), start the agent. On open it removes interrupted
  temporary work and repairs a damaged `live` link from the newest *intact* generation; a generation counts as
  intact only if its certificate and key match their record, so a corrupted restore falls back to an older
  generation or to none, and the manager then reports the certificate stage as not done.
* A restored key is a copy of key material: treat the backup like the key itself, and prefer re-issuing the
  certificate through NPMplus over restoring when the key may have been exposed.
These steps are documented, not exercised live (`npm-delivery` and `cert-invalid` cover the live store).

**AdGuard Home QUIC amplification and resource limits: outstanding.** Whether AdGuard Home enforces QUIC
address validation, anti-amplification limits and connection or memory limits has **not been verified**
(upstream or here). The DoQ health probe is a protocol-level liveness check; it **does not protect the backend
from UDP flooding** and nothing in this release claims it does. Any network or resource limit (firewall,
connection limits, `ulimit`) must be a deliberate, scoped and documented measure approved by the operator; none
is applied globally. The acceptance check `quic-limits` records an operator measurement; until it is ATTESTED
with evidence the item stays open.

## 10. R6.7 consolidated live acceptance

`docs/design/live-test/r6-acceptance.sh`: one resumable procedure (state in `~/.aa-r6/results.tsv`, evidence in
`~/.aa-r6/evidence/<check>/`) with 18 checks that cover B8, B5, B2 (one scripted failed application plus one
live reboot), the hard VRRP gate failure and recovery, end-to-end DNS/DoT/DoH/DoQ on both VIP families, DoH
admin-exposure rejection from an external client, query-log client identity per protocol, HTTP/2 through real
IPVS, the real systemd gateway and its authenticated renewal socket, NPMplus delivery and renewal, invalid
renewal retention and recovery, the certificate/key generation race and reload, DoQ interoperability, affinity,
timeout, drain and failure, QUIC amplification and resource protection, multi-director failover with an
incompatible standby, multi-backend distribution, and the canary upgrade with a verified rollback. The
extended manual T01-T17 / Phase 4B programme is not reopened; it reuses `r1-acceptance.sh` for the R1 checks.

Result vocabulary, never converted into one another: **PASS**, **FAIL**, **ATTESTED** (an operator
observation the script cannot measure; not a pass), **SKIPPED** (with a reason) and **UNVERIFIED** (the default:
never run, or an input/host/tool missing). `report` exits 0 only when every check is PASS. The framework itself
is tested by `r6-acceptance-selftest.sh` (15 assertions, run in CI): a fresh report is not accepted, missing
inputs are UNVERIFIED, failing tools give FAIL, a PASS is not re-run on resume, an empty attestation is a
failure and a full one is ATTESTED not PASS, a skip needs a reason.

**Executed so far: none of the 18 live checks.** Every one is UNVERIFIED.

## 11. Regression accounting

| | Baseline (R4 checkpoint) | R6 checkpoint | Change |
|---|---|---|---|
| Backend (pytest) | 830 | **929** | +99 |
| Go (`--- PASS` lines in the agent test log, `-race`) | 577 | **610** | +33 |
| **Events** | **1,407** | **1,539** | **+132** |
| Node (new) | n/a | 9 | +9, not counted above |
| Acceptance self-test (new) | n/a | 15 | +15, not counted above |

Counts are from the CI logs of `6402992` (CI 49422357868). The set of test function names was compared
between `5be9ff3` and `HEAD`: **none removed** (997 before, 1075 now). No golden file changed.

Superseded assertions and setups, disclosed:
* `selfupdate_test.go` and `server/server_test.go`: `Apply` now always asks the candidate for its `info`, so
  both harnesses stub `ProbeInfo` (the old fake binaries cannot execute). The assertions are unchanged.
* `tests/test_hosts.py`: the fake agent's `self_update` and one refusal stub accept the new optional
  `arch`/`commit` arguments.
* The agent version is no longer "the last commit touching `agent/`" (the CI `agentver` step and the Dockerfile
  changed); `docs/design/live-test/env.sh` still pins the R4 image and agent version until the operator picks a
  release-candidate image.
* `.gitlab-ci.yml` still derives the version the old way; it is not used by this programme and was not changed.

## 12. Release blocker matrix

| Blocker | State | Evidence / what closes it |
|---|---|---|
| Manager integration (R6.1) | implemented, mocked-host tests only | section 3; live behaviour UNVERIFIED |
| Management interface (R6.2) | implemented | API tests, node tests; not exercised in a browser against a live fleet |
| Activation controls (R6.3) | implemented | tests; live TEST activation UNVERIFIED |
| Versioning and manifest (R6.4) | implemented | image build writes the manifest; `release-security` verifies the shipped files |
| Upgrade and rollback (R6.5) | implemented, simulated hosts | `upgrade-canary` UNVERIFIED |
| Dependency and image security (R6.6) | govulncheck, pip-audit, npm audit clean; image scan pending | section 13 |
| Python lock with hashes | open (follow-up) | requirements are bounded, not hash-pinned |
| AdGuard QUIC amplification and limits | **open, unverified** | `quic-limits` |
| Same-source-port DoQ limitation | accepted by the operator | documented (section 2) |
| Plain DNS loss when every director is ineligible | accepted as fail-closed, reported | section 6; decision on any alternative is the operator's |
| Older binary rewriting the config gate | not protected, stated | section 8 |
| B8, B5, B2 | **UNVERIFIED** | `b8`, `b5`, `b2-rollback`, `b2-reboot` |
| Hard VRRP gate failure and recovery | **UNVERIFIED** | `vrrp-gate` |
| End-to-end DNS/DoT/DoH/DoQ, exposure, identity, HTTP/2, gateway, NPMplus, certificate retention, race | **UNVERIFIED** | `dns-e2e` ... `cert-race` |
| DoQ interop, affinity, timeout, drain, failure | **UNVERIFIED** | `doq-interop` |
| Multi-director failover, incompatible standby, multi-backend | **UNVERIFIED** | `failover`, `multi-backend` |

## 13. Immutable artifacts

Final code commit of the checkpoint: `832c2cad2a9faf19927cb0027b077261958fb4ef` (CI 49428690830: all six jobs passed;
Go 610 `--- PASS`, 0 `--- FAIL`; backend 929 passed; node 9/9; acceptance self-test 15/15; govulncheck clean). The
release-security run 49429218289 on that image (dispatched by hand): python, frontend and agent jobs passed; the image job
is red only on the Trivy gate (F-1), after the artifact and key checks passed.

| Artifact | Identifier |
|---|---|
| Image | `ghcr.io/westridaz/aa@sha256:bbc6f55d187712fb26a8ff82fb4c93157ff6bc84c673e790cca262ef0bfbe352` (image run 49428690848) |
| Agent version | `0.6.0-rc1-dev.9cc85882cbd5` (RELEASE `0.6.0-rc1`, agent tree `9cc85882cbd5…`) |
| Build commit | `832c2cad2a9faf19927cb0027b077261958fb4ef` |
| `adguard-admin-agent-linux-amd64` | sha256 `a589050973a49adc3d45f5db20e4be5f74218688ace5d28286018d09c0039405` |
| `adguard-admin-agent-linux-arm64` | sha256 `e0a6c00d4221cdd8d2db518196d9610d96d2a52ce13503d7d5b05d90c2f0f7fd` |
| `adguard-admin-agent-linux-arm` | sha256 `3f79422d73b43e19faeca7bba03bdb1d69bb73a62d1a78cadefae70436dd8c81` |
| Toolchain, modules | go1.26.12, 5 modules (`agent/go.sum`) |

All three binaries were verified against the manifest inside the pulled image (`OK` for each).

The binary hashes change with every commit, because the build commit is linked in, while the version does not change for a
commit that leaves `agent/` alone (this document's own commit will build a different image with the same version). The pinned
artifact above, built from `832c2ca`, is the one to qualify; `env.sh` pins it. Nothing here is a production release: it is a
release candidate (`0.6.0-rc1`) for operator-controlled TEST qualification, with the open items of section 12 and
the unresolved findings F-1 and F-2 above.
