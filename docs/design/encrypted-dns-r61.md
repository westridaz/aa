# Encrypted DNS, R6.1: final security hardening and release-candidate preparation

Branch `testing/encrypted-dns` of the private `aa` repository. `aa/main` is still
`7f965a56673b7b967e66d7383a2ede9c54f8d722`; nothing was pushed to `origin`, the fork was not touched,
nothing was merged, deployed or activated, and no encrypted protocol was enabled anywhere.
**Every live acceptance check is still UNVERIFIED.** Nothing below is a statement about live behaviour:
the evidence is CI, container inspection and unit tests, which are not substitutes for the live checks.

This document supplements `encrypted-dns-r6.md` (R6 history, still accurate) and does not rewrite it.

## 1. Result in one table

| Item | Outcome |
|---|---|
| F-1 pip and its vendored setuptools | Removed from the runtime filesystem; verified absent; app starts and passes its HEALTHCHECK without pip; Trivy on the immutable image no longer reports the setuptools finding. No suppression. |
| F-2 Debian base findings | Newest compatible base pulled and the whole scan repeated: the same 47 HIGH, 0 CRITICAL, none fixable. Each is recorded per package with fix status, applicability and mitigation; none is waived as a set; the policy gate and the unfiltered report both run. |
| Reproducible inputs | Python dependencies installed from a hashed lock; base images pinned by digest; Go toolchain pinned and used for tests, govulncheck and the shipped binaries; manifest, checksums, commit, version and image identity cross-checked in CI. |
| Same version, different binary | Found and fixed: the updater compares the build commit as well as the version. |
| Activation safety | Reviewed; three real gaps found and fixed with tests (section 6). |
| Acceptance procedure | Reworked: 20 checks, three kinds, binding to the exact candidate and topology, evidence capture and validation, four resumable groups, runbook. A real defect in how four checks were counted was found and fixed. |
| Regression | Go 610 (unchanged), backend 953 (929 + 24 new), frontend 9, acceptance self-test 31 (the original 15 kept, 16 new). |

## 2. The candidate (immutable identities)

| What | Value |
|---|---|
| Code commit | `17a91195f949be2dd99aeba249ac27aef50ad49f` |
| CI | run 49493266747, success, all six jobs (agent tests with `-race`; agent builds linux/amd64, arm64, arm; backend tests; frontend build) |
| Image build | run 49493266725, success |
| Release-security run | 49493266712, success, all four jobs |
| Image | `ghcr.io/westridaz/aa@sha256:177330493c257d4f903e49a898effc35f8ac43c1e39e2c63600335b03a2ba2fc` (Debian 13.8, Python 3.14.11) |
| Agent version | `0.6.0-rc1-dev.05519fd7bc17` (go1.26.12) |
| amd64 sha256 | `599524808e12386a47e15553f5537e033640ac5d9473fd6216de82eb05c5f14f` |
| arm64 sha256 | `df854811b39cea47a8f796498d7991a64783ba51ce35b464b680a2936c29fb11` |
| arm sha256 | `d92339e93c8a3fffb852e2263cd87383f19a2f33ea7b5a0e55c5c7b6a8f44667` |
| Base images | `python@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e`, `golang@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd`, `node@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498` (resolved by the `bases.yml` run) |
| Dependency inventories | `docs/release/image-dependency-inventory.txt` (54 Python distributions as installed in the image, 5 Go modules from the release manifest), `backend/requirements.lock` (56 pins, 1,228 hashes), `docs/release/python-licences.md`, `docs/release/frontend-licences.txt` |

Commits after `17a9119` change documentation only. They produce new images with the **same agent version
and different binaries** (the build commit is linked into each binary), which is the case section 5 handles;
the candidate to qualify is the image above, not the newest one.

### CI history, including the failures

* `c658d33`: CI run 49490325596 failed in one job: `TestBodyAndResourceLimits` in the DoH gateway
  (`chunked oversized: ... connection reset by peer`). The agent code was not touched by that commit; the
  gateway answers 413 and closes while the client is still sending, so the client can see the reset first.
  A pre-existing race in the test, fixed in `862826f` (a reset is accepted as a refusal; a success, or the
  body reaching AdGuard Home, still fails). The same commit's release-security run 49490325556 failed
  because it still ran a pip-based diagnostic step against the now pip-free image; the step was removed.
* `862826f`: release-security run 49491037308 failed: my pip-free filesystem check matched the `WHEEL`
  metadata file every installed distribution carries (54 hits). Fixed in `91c3063`.
* `91c3063`: release-security run 49491626784 failed at "the application starts": the image refuses an
  insecure configuration (placeholder secret, no Fernet key, default password), correctly. The step now
  passes throwaway secrets. This failure is the secure-configuration check working as designed.
* `d5cabf1`: release-security run 49492455528 failed at the register step with 47 unreviewed findings,
  as designed before the register existed. Every other step passed in that run, which also gave the first
  proof that pip is gone.
* `17a9119`: everything green.

## 3. F-1: pip and its vendored components

The finding was never a setuptools install: the base image's pip vendors `pkg_resources`. The fix removes pip,
not the evidence of it.

* The Dockerfile has a **dedicated preparation stage** (`runtime-prepared`) on the same Debian-based Python
  image. It deletes pip, setuptools, pkg_resources, wheel, `_distutils_hack`, `ensurepip` and their launchers,
  then fails the build if any is left or importable. The final stage is `FROM ${RUNTIME_BASE}` and still has
  no `RUN`, so a shell-less hardened base remains selectable with `--build-arg RUNTIME_BASE=runtime-raw`.
  No move to Alpine or another base.
* The dependency stage keeps its own pip: it is a build stage and nothing of it is copied except the
  installed packages.
* The same stage also clears every set-id bit (section 4).

Verified from the published immutable image (release-security run 49493266712): the exported filesystem has
0 entries named pip, setuptools, pkg_resources, wheel or ensurepip, no wheel files; `python -m pip` fails;
none of the five is importable; **the installed distributions equal the lock** (54 installed, 56 locked,
the two missing are the Windows-only markers `colorama` and `sspilib`); every installed distribution's
top-level module imports (0 failures); the container starts with the unchanged entrypoint and command,
`/api/health` answers 200, the image's own HEALTHCHECK command succeeds, the web interface is served and the
agent manifest is served with no rejected binary. Trivy on the image: the setuptools 70.3.0 / CVE-2025-47273
finding is gone; no fixable HIGH or CRITICAL remains (`--ignore-unfixed` gate: 0).

## 4. F-2: Debian base-package findings

Newest compatible base pulled by digest (Debian 13.8, same as the previous run: Debian had published no fix).
Trivy 0.58.1, complete, unfiltered: **194 findings: 0 critical, 47 high, 61 medium, 70 low, 16 unknown**
(was 192; the 2 new ones are UNKNOWN severity). The complete list is printed in the run log and kept as the
run's `release-security-reports` artifact. The policy gate (any fixable HIGH or CRITICAL fails) passes with
0; the register check (below) passes only because every one of the 47 has its own entry.

`docs/release/finding-register.json` has 47 entries, one per (CVE, package), each with installed version,
fix status, applicability, rationale, mitigation, evidence and reviewer. The check
(`.github/scripts/trivy_register.py`) fails on any unregistered finding, on any fixable finding even if
registered, and on an entry whose applicability is not `limited` or `not_applicable`; there is no wildcard and
no package-wide entry. Entries are for **TEST qualification only**.

| Finding | Packages | Fix status | Applicability and mitigation |
|---|---|---|---|
| CVE-2026-76642, -78409, -78410 (mount helper, X-mount options) | bsdutils, libblkid1, libmount1, liblastlog2-2, libsmartcols1, libuuid1, login, mount, util-linux | affected, no fix | limited: needs a local user running the set-uid `mount`. The app never runs it. **All set-id bits are cleared in the image** and the image check fails if one exists (verified: 0). Deploy without `--privileged` and without CAP_SYS_ADMIN. |
| CVE-2026-78408 (nsenter cgroup) | same nine | affected, no fix | limited: needs the privilege to enter another namespace; none is granted to the service. Same deployment condition. |
| CVE-2025-69720 (ncurses overflow) | libncursesw6, libtinfo6, ncurses-base, ncurses-bin | affected, no fix | limited: no terminal, no attacker-supplied terminfo; no set-id program. |
| CVE-2026-54369 (libacl symlink) | libacl1 | affected, no fix | limited: the app calls no libacl function; the privileged entrypoint phase repairs the app's own volume only. |
| CVE-2026-119373, -119374 (SQLite FTS5) | libsqlite3-0 | affected, no fix | limited, **and a code fix**: the one way untrusted SQLite data reaches the library is a backup restore by an administrator. `_check_sqlite` now sets `trusted_schema=OFF` and refuses a file that declares a virtual table before any statement that could touch it (the schema has none). Tested. |
| CVE-2026-119379 (SQLite session changesets) | libsqlite3-0 | affected, no fix | not applicable: Python's `sqlite3` exposes no session extension and the app applies no changeset. |
| CVE-2026-16742 (systemd-homed) | libsystemd0, libudev1 | affected, no fix | not applicable: libraries only; no systemd-homed, homectl or init in the image (verified from the filesystem). |
| CVE-2026-9538 (Archive::Tar DoS) | perl-base | fix deferred | not applicable: `Archive/Tar.pm` is absent from the image (verified); no Perl runs. |

**What is not decided here, and stays open.** The container starts as root for its volume repair and then
runs as uid 10001; the applicability statements assume the deployment does not add privileges. The register
accepts these findings for TEST qualification only; a release needs a fresh scan, and any entry whose
applicability changes becomes a release blocker. The 16 UNKNOWN-severity findings are not covered by the gate
and are reported, not assessed. A Debian fix appearing for any of the 47 makes the run fail until the base
is bumped (the gate then sees a fixable finding).

## 5. Reproducible build inputs

* **Python.** `backend/requirements.lock`, produced by `uv pip compile --generate-hashes --universal` under
  the image's Python 3.14: 56 pins, 1,228 hashes, no pip/setuptools/wheel. The image installs it with
  `--require-hashes --no-deps`, so nothing resolves a newer version; the backend CI job and the release-security
  python job install the same file; `pip-audit` runs on the lock and on what was installed (both clean).
  Tests: every pin has hashes, every direct requirement is locked at a satisfying version, no pip family in
  the lock, the Dockerfile uses the lock and digest-pinned bases.
* **Bases.** The three base images are pinned by digest in the Dockerfile (comment explains how to bump).
* **Go.** `agent/GO_VERSION` (1.26.12) is read by CI and by release-security: `actions/setup-go` installs
  exactly that version, `go version` is asserted, tests (`-race`), `go vet`, `govulncheck` and every build run on it. The
  Dockerfile's digest-pinned `golang` image contains the same toolchain, and release-security fails if the
  release manifest's `go_version` differs from `GO_VERSION` (verified: `go1.26.12`).
* **Consistency checked from the published image:** the manifest names version, commit
  (`17a9119…`, equal to the image's revision), toolchain and 5 modules; `VERSION` equals the manifest
  version; every binary's sha256 and size match the manifest (`OK` for all three architectures).
* **Same version, different binary.** The version is derived from the `agent/` source tree, but the build
  commit is linked into every binary, so a documentation-only commit leaves the version unchanged and
  changes the hashes. The updater used to compare version strings only and would have called two different
  binaries identical. Now `hosts.update_due` also compares the build commit the agent reports
  (`/v1/info` → `build.commit`) with the commit in the release manifest: same version and a different
  commit is an update; same version and **no** reported commit is unproven identity and also an update; no
  release manifest keeps the plain version rule. `_confirm_upgrade_if_verified` refuses to confirm an
  upgrade to the right version but the wrong artifact. The agent already verified the candidate's own
  commit against the manifest before replacing itself. Three tests added.

## 6. Activation safety review

Reviewed `evaluate`, `director_services`, `backend_roles`, `hosts._provision_encrypted` and the agent
activation store against the requirements. Findings and changes:

1. **A temporary regression removed an applied service (gap, fixed).** `director_services` withdrew a
   service whenever any of the first four stages stopped being `done`, so one unreachable backend, one failed
   status poll or a readiness regression silently removed a working encrypted service from the directors.
   Now an already-applied service is **held** (zone reported `degraded`) through temporary conditions; a
   service that was never applied still has to pass the full gate. It is withdrawn only by an explicit act:
   the operator disabling it, revoking, expiry, a scope that no longer covers the zone, or a reachable director
   that no longer offers the capability (withdrawing keeps plain DNS). An unreachable director is *unknown*,
   not a withdrawal.
2. **TEST scope could activate any zone (gap, fixed).** A TEST authorization now covers only a zone the
   operator marked `environment: test`; the default is `production`, so existing zones are covered by release
   authorizations only. Checked in `evaluate` (stage blocked with a message), `backend_roles` and
   `director_services`; moving a serving zone out of `test` withdraws the service. API: `environment` on the
   zone's protocol configuration, validated and audited.
3. **Teardown with a director offline (verified, test added).** Backends keep their roles while any
   director's last known state still lists the service; a director that cannot confirm removal (offline) keeps
   the backends in place until it returns and confirms. This is deliberate and means a permanently lost
   director blocks backend teardown until it is removed from the zone.
4. **Expiry** is treated like revocation: the grant drops from the agent's spec, the directors stop first,
   the backends follow the confirmation; the agent enforces expiry itself (R6.3) even if the manager is
   unreachable. The VRRP eligibility gate and every fail-closed rule are unchanged.

Tests: `backend/tests/test_r61_activation_safety.py` (13), covering offline backend, failed status request,
readiness regression, capability loss, unreachable director, revocation order, expiry, one director offline
unable to confirm, disabling, TEST-scope refusal on a production zone, release scope accepted, environment
change, default and the API.

## 7. Acceptance procedure

`docs/design/live-test/r6-acceptance.sh` (self-test: 31 assertions) and `r6-runbook.md`.

* **The inconsistency** (mandatory checks that could only end ATTESTED while the report demanded PASS) is
  resolved by kind. **T**: required for TEST qualification and release, measured or validated from captured
  evidence, no attestation, can only be PASS / FAIL / UNVERIFIED. **U**: unqualified, observation only, can end
  ATTESTED at best, never gates TEST and never satisfies release. Two checks are U (`doq-behaviour`,
  `quic-limits`): no measurement procedure exists, so their blockers stay open (listed in section 9).
* **20 checks** (was 18): `candidate-identity` added (hosts and manager run the pinned binaries, version
  and commit); `doq-interop` split into the measurable part (T) and `doq-behaviour` (U). Every former
  attestation in a T check became a measurement: DoH client identity (query-log grep), certificate
  renewal (captured before/after fingerprints, must differ, in order), invalid-certificate recovery (the
  manager API must report the renewal failure and the retained last-known-good, then clear), standby refusal
  and the upgrade canary (six bound captures).
* **Binding.** Each result stores a candidate fingerprint (image digest, version, commit, binary hashes) and
  a topology fingerprint (hosts, addresses, names). A result for another candidate or topology is shown as
  stale and counts as UNVERIFIED; no PASS is recordable unless the image is an immutable digest.
* **Evidence.** `capture` stores output with the binding, time and hash; validation fails if the file was
  edited, belongs to another candidate or topology, is missing (UNVERIFIED), or does not match.
* **Reports.** `report` is the TEST verdict (exit 0 only when every T check is PASS); `report release`
  needs all 20. ATTESTED, SKIPPED, UNVERIFIED never count.
* **Defect found:** the five checks delegated to `r1-acceptance.sh` (`b8`, `b5`, `b2-rollback`, `b2-reboot`,
  `vrrp-gate`) print `PASS` without the two-space indent the recount looks for, so they recorded
  "no assertion ran" and could never PASS. Their output is now indented and counted.
* Four execution groups: 1 identity and baseline (3), 2 directors (5), 3 encrypted DNS (9), 4 upgrade canary
  and the two U checks (3).

These scripts remain **written, not executed against hosts**. The self-test exercises the framework with
command shims, not the hosts.

## 8. Regression accounting

Baseline at the R6 checkpoint: 1,539 events (929 backend + 610 Go) + 9 frontend + 15 self-test assertions.

| | R6 checkpoint | R6.1 candidate |
|---|---|---|
| Go `--- PASS` lines (agent tests, `-race`) | 610 | 610 (0 failures) |
| Backend tests | 929 | 953 (+24: lock 4, register 3, activation safety 13, identity 3, backup 1) |
| Frontend tests | 9 | 9 |
| Acceptance self-test assertions | 15 | 31 (the 15 kept, 16 added) |
| Release-security jobs | 4 | 4, all success |

The gateway test change loosens one assertion (a reset is accepted as a refusal) and keeps the one that
matters (the body never reaches AdGuard Home). `tests/test_r6_encrypted.py` helpers now mark their zone
`environment="test"` because TEST-scope grants are what they use; no test was removed or weakened otherwise.

## 9. Release blocker matrix after R6.1

| Blocker | State |
|---|---|
| F-1 pip/setuptools | **Closed** (verified in the immutable image). |
| F-2 Debian findings | **Conditionally accepted for TEST** per the register. Open for release: fresh scan per candidate; review of applicability against the actual deployment (capabilities, privileged flags). |
| Same-version/different-artifact updater | **Closed** in code and tests; the live upgrade canary (check `upgrade-canary`) is UNVERIFIED. |
| Activation safety | Closed in code and tests; behaviour on live hosts UNVERIFIED. |
| All 20 live acceptance checks | **UNVERIFIED** (none executed). |
| `doq-behaviour`, `quic-limits` | **Open, unqualified**: no measurement procedure; cannot reach PASS. |
| 16 UNKNOWN-severity findings | Reported, not assessed. |
| Production | Not authorized, not deployed, not merged. |

## 10. Limitations disclosed

* The register's applicability statements are engineering review, not a penetration test; they hold only
  for the stated deployment conditions.
* A permanently lost director keeps backend roles in place (section 6.3).
* A TEST authorization on a zone later marked `production` withdraws the service; this is intended.
* The acceptance script was reviewed and shell-tested with shims; its commands against real hosts are untested.
* The finding register and gate were written against Trivy 0.58.1 output; a scanner upgrade needs a re-check.

## 11. R6.1.1: Encrypted DNS settings dialog (found in live TEST)

**Defects, from the code.** (1) The "Enabled" checkbox was `:disabled="!canEnable(...) && !enabled"`, so before
authorization it could not be ticked, contradicting the dialog's own text; (2) the settings form had no
environment field although R6.1 added `environment` to the API (the backend half shipped without the UI);
(3) Save was never disabled by a rule, but a server refusal (a hostname is required even for a disabled
setting) was shown in the banner at the top of the page, out of sight, so Save looked dead.

**Changes (frontend only).** Enabled is always selectable and labelled as the desired setting; an
Environment selector (production or test, default production) is in every protocol's dialog; Save is
disabled only while the form is invalid, and the reasons are listed beside it (`validateForm`, mirroring
the server rules); a note says when no authorization, or only a TEST one against a production zone,
covers the setting; server refusals appear inside the dialog; the table shows the environment. Saving never
activates anything. The backend gates are untouched, and the tests prove it.

**Tests.** Unit: 12 frontend tests (the 9 kept, 3 added). Browser: `frontend/e2e/encrypted-dns.e2e.mjs`, a real
Chrome driving the built interface served by the real backend, nothing mocked (CI job `browser e2e`): for
DoT, DoH and DoQ it configures before authorization, saves without activating (server state stays blocked,
nothing serving), chooses `test`, authorizes with TEST scope from the page and checks the gate sees it but
nothing verifies; a TEST grant against a zone saved as production is blocked by the backend; a server
refusal shows in the dialog. Against the previous view the same test cannot even find the controls.

**Agents unchanged.** The updater fix of section 5 would have offered the running agents a "new" artifact
for every commit, because every commit stamped itself into the binaries. `release/AGENT_COMMIT` now names the
commit stamped into the agent binaries, accepted only if that commit's `agent/` tree equals the tree being
built (`release/README.md`). The corrected image's binaries are **byte-identical** to the candidate's
(sha256 below); the agents see the same version and commit and are not touched.

| | |
|---|---|
| Code commit | `2cfda87cdb68224510ade7a80ac8324664417f14` (first push of the frontend fix: `8f8b912`) |
| CI | run 49501083154 attempt 2, all seven jobs success (attempt 1: `agent tests` failed, see below) |
| Image build | 49501083260, success |
| Release-security | 49501083029, success (47 register entries accepted for TEST, 0 fixable, pip absent, 0 set-id files, app healthy) |
| Corrected manager image | `ghcr.io/westridaz/aa@sha256:5e01a5ac36ef8a262b9ac880346c7b9f76e9a1a86a5c0a8b9703069190707bf0` |
| Agent binaries (unchanged) | amd64 `599524808e12…`, arm64 `df854811b39c…`, arm `d92339e93c8a…`, version `0.6.0-rc1-dev.05519fd7bc17`, commit `17a9119…` |

**CI history.** Attempt 1 of run 49501083154 failed in `TestBodyAndResourceLimits` (`EOF` at the handshake of the
next connection: the gateway's per-address limit was still counting the connection the previous step closed),
a second timing flake in the same test, unrelated to this change; attempt 2 passed on the same commit. The test
was **not** edited, because editing anything under `agent/` changes the agent version and would have forced an
agent update; the flake is recorded here and should be fixed in the next agent change. Regression: Go 610,
backend 953, frontend 12 (9+3) plus 5 browser tests, acceptance self-test 31; with the earlier 31 events the
"1,563" baseline (953 + 610) is preserved.
