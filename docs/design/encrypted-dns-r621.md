# Encrypted DNS R6.2.1: runtime evidence for legacy plain DNS

**Status: corrected release candidate `0.6.0-rc1-dev.aa5258d86fd1`, supersedes the R6.2 candidate. Nothing is deployed, activated or merged. Main is still `7f965a56673b7b967e66d7383a2ede9c54f8d722`. All R6.2 release blockers stay open (`encrypted-dns-r62.md` section 8).**

## 1. Live finding (as observed)

Both TEST agents ran `0.6.0-rc1-dev.158811f14eb5`, every encrypted protocol disabled. On the TEST-LB: `verify-services` exited 0, both VIPs present, four plain IPVS services present, all weights 1, keepalived running. An authenticated mTLS `GET /v1/keepalived` returned `state: ready`, `vip_owner: true`, `vip6_owner: true`, four IPVS services, `keepalived_running: true`, matching hashes, and **no `runtime`, `service_model` or `applied_services`**. The page showed eligibility unknown, VRRP state stale, ownership unknown and the yellow plain-DNS warning; Refresh did not help, because there was nothing fresh to read.

## 2. Cause (confirmed in source)

In agent commit `6aff908f…`, `Role.Status()` assigned `out["runtime"]` inside `if s.IPVS.Explicit`. The legacy plain-DNS configuration is not explicit, so it never emitted runtime evidence, while the R6.2 manager correctly requires that evidence. This was my omission: R6.2's tests drove the explicit model and the manager with synthetic observations, and no test asked the real status function for a legacy configuration.

## 3. Correction

* `Role.Status()` now reports `runtime` for **every enabled configuration that has a VIP**, legacy plain-DNS IPVS included, gathered fresh on each status request: the standalone `verify-services` result (run as a separate process, as keepalived runs it), per-family VIP ownership read from the interfaces, and the derived VRRP state. It does not depend on any encrypted protocol being activated. `service_model`, `applied_services` and `service_verification` stay explicit-model-only.
* Manager: a director's `eligible` is taken from the standalone result whenever runtime evidence exists (it was reported only for the explicit model).
* **Conservative behaviour is unchanged.** An older agent that sends no `runtime` stays *unknown*: cached `vip_owner` / `vip6_owner` flags are never promoted to ownership, and stale observations (older than 180 s) are unknown. The false-convergence protection is intact; an encrypted zone in FAULT is still an outage and never Verified.
* The rendered keepalived configuration is **unchanged**.

## 4. Tests

Agent (`runtime_status_test.go`, driving `Role.Status`, the function behind `GET /v1/keepalived`): legacy plain DNS with both VIPs held (and no explicit-model fields); neither VIP held; healthy backup; IPv4-only and IPv6-only ownership; stopped keepalived; missing IPVS services (gate fails, FAULT); fresh evidence on every collection with recovery reported on the next one; explicit encrypted configuration; plain → encrypted → plain transitions; a disabled role reports none.

Manager (`test_r621_legacy_runtime.py`, through `observe()` and the API the page reads): legacy plain DNS available with the warning gone; neither VIP held is a confirmed outage; healthy master with healthy backup; stopped keepalived; missing services; partial ownership; an older agent without runtime evidence stays unknown with its cached flags ignored; a stale observation is unknown and a fresh one clears the warning; repeated refreshes never invent freshness; plain → encrypted → plain keeps the evidence and verdict; the encrypted-zone-in-FAULT protection.

*Refresh* only re-reads what the last status collection stored (the manager collects on its sync interval); it never fabricates freshness, so a director that stops reporting turns unknown within 180 s.

## 5. Disclosed changes to existing tests and goldens

* **Three legacy status goldens changed**: `status-owner-dual-stack.json`, `status-standby-dual-stack.json`, `status-drained-dual-stack.json` each gain the `runtime` object (21 added lines each, **nothing removed or altered**). They are the status of the legacy configuration, which now reports runtime evidence by design. No rendered-configuration golden changed.
* No test assertion was edited. Local note: packages that need the real YAML module (`roles/adguard`, `aghyaml`) cannot pass in the local scratch toolchain; CI runs them.

## 6. Artifact and CI record

| | |
|---|---|
| Agent source commit | `cfa62ee2398db21940b25ba61aa532fe5bec4fd9` |
| Implementation commit (manager, tests, `release/AGENT_COMMIT`) | `279c435962433f5dc4d82c3d7ed3458d674eefa9` |
| Agent version / source tree | `0.6.0-rc1-dev.aa5258d86fd1` / `aa5258d86fd10cbde08ac75793e26777f46f2309` |
| Agent build commit stamp | `cfa62ee2398db21940b25ba61aa532fe5bec4fd9` |
| Toolchain | `go1.26.12` |
| Manager image | `ghcr.io/westridaz/aa@sha256:1b7e453f30d28fe51bd15d6ec6337f7e66b5c997749830fab0054c3961b70b92` |
| SHA-256 linux/amd64 | `a8cb7a7e3d7b80ff390796b8cdbec2378e37f0bd16057ac1c6689db27453597b` |
| SHA-256 linux/arm64 | `753b3a85e3a9de6103568f0362283b8f9b157ecf2e67c480ddd505a105d1bd32` |
| SHA-256 linux/arm | `c20e4ead962895f0f80c9ece602786ce9aaae0e1f75a86628ef1af7ffd8de79e` |
| CI (7 jobs, all success, first attempt) | `49515983795` |
| Image build | `49515983965` (success) |
| Release security (dispatched manually: it triggers on push only when its own workflow file changes) | `49516744724`, 4 jobs, all success, including the shipped-binary gate check |

Regression accounting: backend **1,006** (995 + 11); Go **631** `--- PASS` (622 + 9); combined **1,637** (R6.2 baseline 1,617); frontend unit **22**; browser **13**; acceptance self-test **31** (unchanged). All R6.2 tests are present and pass.

## 7. Retest

Update the TEST agents to `0.6.0-rc1-dev.aa5258d86fd1` and the DEV manager to the image above. With every encrypted protocol disabled the page should show the director eligible, MASTER (derived), IPv4 and IPv6 held, reachability *VIPs owned* and no plain-DNS warning, from a status no older than 180 s. If it does not, capture `GET /v1/keepalived` first: it must contain `runtime`. Acceptance evidence recorded against earlier candidates carries no PASS.
