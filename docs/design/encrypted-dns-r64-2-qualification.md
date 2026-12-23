# R6.4.2 qualification: manager-side certificate import, inventory and explicit host authorization

Branch `testing/r64`. Code candidate: **`7ae4747e6f4ddca02a531830e089a9ea30c148ac`** (first push `5ef552a`; its CI run failed on the ruff lint step before any test ran, see section 4). Base: the R6.3 documentation checkpoint `07d9bbc`. `aa/main` is still `f73bfe5`, `aa/testing/c8` is still `07d9bbc`. Nothing under `agent/`, `release/` or `docs/release/` differs from the base, so the frozen R6.3 candidate (`b611445`, agent `b8923581`, image `b27871b0...`) and its release records are untouched.

**Not done, by instruction:** no certificate delivery to any host, no real wildcard or real key, no contact with NPMplus, no activation grant, no unlock of encrypted DNS, no production change, no firewall change, no change to the FourNine sync, no deployment, no merge. Every certificate and key in tests, fixtures and the browser seed is synthetic (names under the reserved `.invalid` TLD).

## 1. What R6.4.2 contains

| Area | Result |
|---|---|
| Import credential | Per-source single-purpose token, 256 bits, only its SHA-256 stored, shown once, rotate and revoke, constant-time comparison, same 401 for unknown source, wrong token, revoked or disabled |
| Source network allow-list | Mandatory, valid CIDRs, `/0` refused. Uses the existing trusted-proxy logic: forwarded headers count only from a configured trusted proxy, right-most untrusted hop; tests cover spoofed `X-Forwarded-For`, `CF-Connecting-IP`, `X-Real-IP`, `Forwarded`, a prepended allowed address and a non-proxy peer. Failed attempts rate-limit the address (10 in 5 minutes, 5-minute lockout) |
| No hard-coded NPMplus address | Operator input only; a test fails if the old address appears in the product source. Actual NPMplus deployment details remain unconfirmed |
| Validation | PEM chain and key, unencrypted key, RSA 2048+ or ECDSA P-256/384/521, key-pair match, validity window, at least 24 h remaining, every name inside the source's allowed names, chain order, chain to the source's trust anchors or the system store (strict TLS, no skipping). Fixed reason words, no message carries material |
| Generations | Identity is (leaf fingerprint, chain fingerprint). Identical push is a no-op; new leaf is a renewal; **same leaf with a different chain is a new generation (`chain_changed`)**; the public-key fingerprint is recorded |
| Stale versus rollback | A push with an earlier expiry is refused (`stale_generation`, 409) and never changes the current generation, including a known older one. An approved rollback is a separate admin action that needs the typed leaf fingerprint of the target, a target still valid for 24 h and with a retained key; it withdraws newer generations so a later identical push cannot bring them back. Both are audited |
| Key storage | Fernet-encrypted (`FERNET_KEY`, as the CA keys and server passwords); keys kept for the current and two older generations, then nulled. Residual risk as in the design: a full manager-host compromise exposes it like the CA keys |
| Key never exposed | Responses are explicit whitelists (a test checks the code and the OpenAPI schema); the import endpoint reads the body by hand so no validation error echoes input; audit rows carry fingerprints and reason words only; a log filter replaces any PEM private key in any record; canary scans of responses, audit rows and captured logs; the browser test scans the DOM and every API response |
| Inventory and expiry | Per certificate: names, generation, fingerprints, issuer, key type, validity, days left, state ok/warning/critical/expired, renewal window (30 days), source and last import result; per-source thresholds validated (warn greater than critical) |
| Explicit host authorization | Per host and per consumer (`adguard_tls`, `doh_gateway`), admin only, audited, revocable and re-authorisable as a new decision; zones authorise nothing; no host is authorised by default; a host without an agent, a disabled server and **a host whose agent runs an IPVS director are refused** with a reason; delivery state is fixed `not_enabled` and the UI never shows a delivered state |
| UI | New Certificates page (inventory, expiry badge, details with generations, hosts, rollback with typed fingerprint, import sources, token shown once), viewer is read-only, English and Dutch |
| Safeguard on scope | A source test fails if the certificate code imports anything that could reach a host or the network (agent client, HTTP clients, sockets, subprocess) |

## 2. Regression accounting

| Suite | Base | Now | New |
|---|---|---|---|
| Go agent | 1,095 labels | unchanged (no file under `agent/` changed; the Go jobs ran and passed) | 0 |
| Backend | 1,659 | **1,715** (CI run 51409277634, local run also 1,715) | 56 (`test_r642_certificates.py`) |
| Browser e2e | 146 | **153** | 7 (`certificates.e2e.mjs`) |
| Frontend unit | not re-counted | 113 | 8 (`certificates.test.js`) |

No existing assertion was changed. The R6.3 regression events (3,036 in the R6.3 record, with the browser and harness self-test counts tracked as there) are preserved unchanged; the additions above are counted separately and are not added into that figure.

## 3. CI record for `7ae4747`

| Workflow | Run | Result |
|---|---|---|
| CI | 51409277634 | success: agent tests (race), agent builds amd64/arm64/arm, backend tests (ruff, 1,715), frontend build (113), browser e2e (153), real AdGuard Home integration |
| Build and publish image | 51409277687 | success |
| Release security assessment | 51409277845 | **failure, one job: frontend dependencies (`npm audit`)**. Python dependencies, container image and agent modules passed |

## 4. Disclosures

* **Lint failure on the first push.** `5ef552a` failed the backend job at `ruff check` (13 findings in my new code and tests: one unused import, unused variables, ambiguous variable names) before pytest ran, because I had not run ruff locally. The fix `7ae4747` changes only names and unused lines; the 56 tests were re-run locally and in CI. This is a second CI cycle on this branch, caused by my omission, not a product change.
* **Release-security failure is not caused by this change.** `npm audit --audit-level=low` reports **axios 1.7.6 to 1.20.0, severity high, advisory GHSA-6746-99mh-37fc** ("prototype-polluted unsubscribe causes an uncaught exception in fetch signal cleanup"), with a fix available. `frontend/package-lock.json` and the axios dependency are identical to R6.3; the advisory was published after the R6.3 qualification. The same axios version is in the deployed R6.3 production manager's interface bundle. Nothing was waived, nothing was updated, and no register was changed. It needs your decision (section 6).
* Expiry is reported in the API and UI only; no notification-channel event was added (shared alert event list and its tests left untouched).
* The importer script is not written and nothing was imported from a real source; where it runs is the approved Decision O2 and is an implementation step of a later milestone.
* Three of the seven pre-implementation conditions (service-user file permissions, pair consistency/exclusive mirror ownership/served-certificate verification, AdGuard Home upstream trust for the DoT CA) concern delivery and the DoT CA and are scheduled for R6.4.3 and R6.4.4; see section 13 of the design.
* Local Python is 3.13; CI is 3.14. The new tests passed on both.

## 5. Qualification statement

R6.4.2 meets its scope on synthetic data: import authentication, validation, encrypted storage, generation tracking with chain-change detection, separation of stale rejection from approved rollback, inventory, expiry reporting, explicit per-host authorization with director exclusion, and a Certificate Manager UI in English and Dutch. All code checks in CI passed. It is **not** qualified for production and nothing in it touches a host.

## 6. axios decision (operator, 23 December 2026, 20:04): option (a), done

**Final code candidate: `6f6b49d2b0e63749178cb7ef19557dca64889097`.** Sections 3 to 5 describe the earlier candidate `7ae4747` and are kept as the record of that state.

**Change.** axios 1.20.0 -> **1.21.0**, the first fixed version for GHSA-6746-99mh-37fc (CVE-2026-139876). One package in the lockfile; axios 1.21.0 declares the same four dependencies and ranges as 1.20.0, so nothing else moved. The licence inventory line was updated. `npm install axios@^1.21.0` by itself resolved to 1.23.0, published on 22 December 2026, which also drops `proxy-from-env`; it was not taken. 1.21.1 differs from 1.21.0 only in how request duration is timed.

**Local checks before the push** (clean copy, `npm ci`): `npm audit --audit-level=low` 0 vulnerabilities; ruff clean; frontend unit tests 113 of 113; build successful with 1.21.0 in the bundle. The repository has no separate frontend linter. `npm audit signatures` could not run (the sandbox blocks sigstore); package integrity was checked by `npm ci` against the lockfile hash.

**CI, one cycle, first attempt, commit `6f6b49d`:**

| Workflow | Run | Result |
|---|---|---|
| CI | 51421859412 | success, 8 of 8 jobs: backend 1,715, frontend unit 113, browser e2e 153, Go agent tests and three builds, real AdGuard Home integration |
| Build and publish image | 51421859479 | success, `ghcr.io/westridaz/aa@sha256:c42502e95297a416fd23d903a28918504d6d6ec3adc12e3cd0f0bb4acf00f00b` |
| Release security assessment | 51421859372 | **success, 4 of 4 jobs**: npm audit 0, pip-audit none, govulncheck none, image register UNREVIEWED 0 and BLOCKERS 0 |

The three shipped agent binaries have the same SHA-256 as in the frozen R6.3 image (compared with run 51140426758), version `0.6.0-rc1-dev.25f8a3820750`, commit `b8923581`.

**Tests preserved.** The 3,036 historical regression events are unchanged, and all 71 R6.4.2 tests (56 backend, 7 browser, 8 frontend unit) are present and pass. No test was edited for the axios update.

**Disclosed: one unexplained local browser failure.** An extra full local browser run on the 1.21.0 bundle, beyond the requested checks, failed `provisioning advances by itself, without a reload or a click on Refresh` (12 s wait exceeded). That run also hit my 580 s limit after 112 of 153 tests (111 passed, 1 failed). Because polling uses axios, both bundles were compared: the test then passed **17 of 17 on 1.20.0 and 17 of 17 on 1.21.0** (alone, whole file, timed against the backend's 45 s backup job, and after the preceding files). In the failing run the page's polls were sent about on schedule and all returned 200. In one of those comparison runs the **old 1.20.0** bundle failed the neighbouring test `the Overview card agrees with the detail view and links to it` once. Both tests passed in CI. This points away from axios, but the cause of either local failure is **not known**, and neither is called flaky.

## 7. Qualification statement (final)

R6.4.2 is qualified within its scope, on synthetic certificates, at `6f6b49d`: all CI, image and release-security jobs pass with no waiver. This is a development qualification. It is not a production release, nothing was delivered to a host, and encrypted DNS stays locked.
