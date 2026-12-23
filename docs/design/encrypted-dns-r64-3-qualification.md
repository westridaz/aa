# R6.4.3 record: certificate delivery to authorised hosts

**Status: QUALIFIED on synthetic data, 24 December 2026**, at `02edf637b1fc1888f1f7cad7f2909d3402fbe1ef`, by the second CI cycle (section 7), which the operator approved. This is development qualification, not approval to activate or deploy. Sections 3 and 4 keep the record of the first, failed cycle.

Branch `testing/r64`. First candidate `d7797b0b65d7df48ae1a2858d4d27c6455fd7d95`: axios `a207cf4`, implementation `6640073f2a8c78618fbe5eca13c667468484ea7c`, agent stamp `d7797b0`. Base: R6.4.2 code `6f6b49d`.

**Not done, by instruction:** no real wildcard import, no contact with NPMplus, no change to an existing host, the FourNine sync or a firewall, no production activation, deployment or merge. All certificates and keys are synthetic. Activation grants existed only inside isolated fixtures.

## 1. What was built

| Asked | Built |
|---|---|
| Delivery to explicitly authorised hosts | Over the existing mutually authenticated agent connection, only to hosts with an assignment. Off by default: needs `CERTIFICATE_DELIVERY_ENABLED` and the encrypted-DNS release lock off on the manager, and an activation grant on the agent |
| Atomic generations and renewal | Each generation is stored whole, then one link is switched. Identity is leaf plus chain. Renewals can roll out by themselves only if the operator turned that on and chose a canary |
| Verification and last known good | The agent checks the leaf and chain actually served, on the host's IPv4 and IPv6 addresses, plus plain DNS. On failure it returns to the last good generation and reports whether that return was itself proven |
| Offline hosts | Receive only the latest approved generation when they return, with increasing waits |
| Canary and pause | Canary first, then waves; pause, resume, cancel. A failed host stops the rollout and is not retried by itself |
| Notifications | Expiring, renewed, delivery failed, foreign writer |
| Foreign writer and mirror | Mirror to `/etc/adguardhome/certs` is off by default, needs a one-time takeover by typed fingerprint, and stops when something else writes the files |
| Permissions; no directors | Read access of the service account is checked. IPVS directors are refused by both manager and agent |

## 2. Finding: AdGuard Home does not notice a switched link

R5 assumed AdGuard Home reloads by itself. Measured in CI on both pinned versions: **without a reload signal it kept serving the old certificate**, and the delivery was rolled back (`other_certificate`). With SIGHUP after the switch, the new certificate is served without a restart. The agent now sends that signal after every switch and rollback, also for the older receiver path. That path exists in earlier agents without the signal.

## 3. CI record for `d7797b0`

| Workflow | Run | Result |
|---|---|---|
| CI | 51444875063 (attempt 1) | **failure**: browser e2e 156 of 158. Agent tests, three agent builds, backend, frontend and real AdGuard Home integration passed |
| Build and publish image | 51444874919 | success |
| Release security assessment | 51444874921 | success; 0 fixable, 0 unreviewed, 0 blockers |

Image `ghcr.io/westridaz/aa@sha256:f4fc7f9ddd16412cb92020b6ae8479dd010ba59d1079c33084ed633ccd12d50f`, agent `0.6.0-rc1-dev.25acbd889467`. Its 214 scanner findings (53 high, 0 critical) are the same package, CVE and severity set as for the R6.3.1 image. The operator's R6.3 and R6.3.1 acceptances are digest-specific and **do not cover this image**.

| Suite | R6.4.2 | This run | Notes |
|---|---|---|---|
| Go agent (PASS labels) | 1,095 | 1,132 | none missing, none failed |
| Backend | 1,715 | 1,748 | plus 1 real-manager-to-real-agent test in its own step |
| Browser | 153 | 158 run, **156 passed** | 2 historical tests failed |
| Frontend unit | 113 | 117 | counted locally; CI job passed |

The historical browser tests were all kept and run, but two of them did not pass, so "all historical tests pass" is **not** claimed for this run.

## 4. The two failures

1. **`a verified zone is not listed on the card`.** A configuration change makes the manager push to its hosts. The test's hosts do not exist, so the push ends by marking them offline. It can wait behind an earlier slow pass (4.7 s measured) and land after the test wrote its state. The exact timing inside the CI run was not logged; the mechanism was traced locally, where it also failed a neighbouring test once, and writing the same offline status into the R6.4.2 backend gives the same wrong listing.
2. **`the header states ownership, ...`.** The Ownership line is drawn before the host's data arrives and then briefly reads "Operator-owned". The test read it too early. The R6.4.2 build shows the same first value. This is also a small display fault for users; it is recorded, not changed here.

Neither involves the delivery code, which does nothing while delivery is off. Correction, in tests only: the first waits until the manager reports the push finished, the second until the data has arrived. No assertion was changed or removed. With it, the full suite passed locally in one run: 158 of 158. It then passed in CI (section 7).

## 5. Dependency change

`npm audit` began reporting GHSA-26pv-57r2-4g6r (CVE-2026-144616, moderate) for axios below 1.22.0. Under the standing approval for `testing/r64`, axios went from 1.21.0 to **1.22.0**, which also drops `proxy-from-env`. Nothing else moved. **The accepted R6.3.1 candidate contains axios 1.21.0 and is affected by the advisory.** By reading the code, the vulnerable use (a base URL of only slashes) does not occur: the interface uses `/api`. Not dynamically tested. That branch was not touched.

## 6. Limits

* Nothing was run on a real host; IPv6 and real AdGuard Home were exercised only in CI.
* The optional mirror writes two files, so that pair is not replaced in one atomic step.
* Revoking a host stops further delivery; it cannot recall a key the host already has.
* The agent on `testing/r64` has a new identity. Production agents are unchanged.
* Open for R6.4.4: Unbound's own leaf, the private DoT CA for `unbound.fournine.ltd`, and which CA AdGuard Home trusts for its upstream. Until then the older Unbound role can still copy a wildcard supplied by the FourNine receiver; it refuses only managed generations.
* The NPMplus importer script is not written.

## 7. Second CI cycle: green

Candidate `02edf63`: product code identical to `d7797b0`; only the two test waits and documentation differ. Started by manual dispatch, all on the first attempt.

| Workflow | Run | Result |
|---|---|---|
| CI | 51456646908 | success, 8 of 8 jobs |
| Build and publish image | 51456651350 | success |
| Release security assessment | 51456655932 | success; 0 fixable, 0 unreviewed, 0 blockers; `npm audit` 0 |

* **Image:** `ghcr.io/westridaz/aa@sha256:297297d2b89a3b04122b8373decb05f368e01213dbf7f9772b4ac0d18205e882`. Agent `0.6.0-rc1-dev.25acbd889467`, commit `6640073f2a8c78618fbe5eca13c667468484ea7c`.
* **Scan:** 214 findings (53 high, 0 critical), the same set as R6.3.1. Accepted for TEST only; no production decision exists for this image.
* **Originals:** by name, no Go, browser or acceptance self-test of R6.3 or R6.4.2 is missing and none failed. Both browser tests that failed before now pass, with their assertions unchanged.

| Suite | R6.3 | R6.4.2 | R6.4.3 |
|---|---|---|---|
| Go agent | 1,095 | 1,095 | 1,132 |
| Backend | 1,659 | 1,715 | 1,748 |
| Browser | 146 | 153 | 158 |
| Frontend unit | 105 | 113 | 117 |
| Acceptance self-test | 31 | 31 | 31 |

The 3,036 R6.3 events and the 71 of R6.4.2 are preserved; R6.4.3 adds 79 (37 + 33 + 5 + 4). The real-manager-to-real-agent test is one more, in its own step.
