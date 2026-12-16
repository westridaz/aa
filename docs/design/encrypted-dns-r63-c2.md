# R6.3 C2: automated native Unbound installation on fresh agent-managed hosts

Status: implemented and **qualified in CI and on disposable real hosts (sections 8 to 10)**. **Not accepted live.** It awaits the operator's
fresh-host acceptance (section 13). Authorized scope: C2 only. C3 (adoption), C4 (editing), C5 (upstream integration), C6 (DoT certificates),
C7 (update lifecycle) and C8 do not exist. Nothing is merged, deployed or activated. The ten formal production release blockers stay open, the
49 TEST-only acceptances are unchanged (CVE-2026-91094 and CVE-2026-119586 still expire 2027-01-15), no acceptance was added, and `aa/main`
is still `7f965a56673b7b967e66d7383a2ede9c54f8d722`. Unbound was never installed or modified on the existing TEST-DNS.

## 1. What C2 adds

| Layer | Addition |
|---|---|
| Agent (Go) | role `unbound` (`internal/roles/unbound`), capability `resolver.unbound.install.v1`, routes `PUT/GET /v1/unbound` and `POST /v1/unbound/retry` |
| Manager | `app/unbound_install.py` (intent, plan, approval, phases), column `unboundconfig.install`, `provisioningtoken.unbound`, routes under `/api/servers/{id}/unbound/install` (GET/PUT/DELETE, `approve`, `retry`), reconcile hook, Active operations entry |
| Frontend | optional Unbound section in Provision (off by default); install panel; Resolver page with Overview, Configuration and DNSSEC & TLS sub-sections; managed versus discovered-unmanaged display; English and Dutch |

It replaces only the first part of `install-unbound.sh`: package install, initial loopback configuration, service start and runtime verification.

## 2. Flow and what "Ready" means

1. **Intent** (default off; optional at provisioning; recorded only, nothing is sent). Never offered for load balancers or the dnsdist role.
2. **Plan**, computed from the memory the agent reports. Message cache and RRset cache are memory aware (reference profile 128 MiB and 256 MiB,
   not an unconditional default). Combined allocation beyond the safe share of host memory is refused. The plan has a hash.
3. **Approval** by an administrator, bound to that plan hash. The hash is recomputed when sent; a changed plan, host or an unqualified platform makes
   the approval stale. Viewers can read, never change.
4. **Spec** goes only to an agent that lists `resolver.unbound.install.v1`. Older agents never receive the route or the spec.
5. **Agent install**: preflight refusals, `apt-get update` (retried), package closure (any upgrade or removal of another package refuses), download,
   `dpkg --unpack` (no postinst, so nothing can start or bind), write `/etc/unbound/unbound.conf.d/90-adguard-admin.conf`, verify trust anchor,
   staged `unbound-checkconf`, `dpkg --configure`, disable `unbound-resolvconf.service`, start, verify.
6. **Verify**, fact by fact: package, configuration (`unbound-checkconf`), process, sockets (127.0.0.1 and ::1, TCP and UDP 5335; no port 53; no
   non-loopback listener), recursive resolution, a DNSSEC-authenticated answer (`ad` flag), rejection of a deliberately invalid DNSSEC name, trust
   anchor and root hints, ownership, startup enablement.

**Ready** is shown only when the agent state is ready and every fact verified. Installed and started but not verified is `not_verified` (kept,
retried, never ready). A structural failure rolls back what this install created.

Initial configuration (fixed, validated, agent-owned): listeners 127.0.0.1 and ::1 (IPv6 `auto` skips ::1 when the host has no IPv6), port 5335, TCP and
UDP, threads 2 (configurable), DNSSEC, prefetch, prefetch-key, qname-minimisation on, no query logging, no DoT, no external listener, no upstream
changes, no automatic updates. Golden plan hash for the defaults is `dbef1691e51b7c9d252e78784a2da60626c35dfcb7bf201de71034194f12ca58` (pinned by a Go and a Python test).

## 3. Refusals (all tested)

Load balancer host; any existing Unbound (package, files, process or unit; never overwritten or adopted); something other than Unbound already listening on the Unbound ports (5335 and the control port 8953 on loopback or a wildcard address; **port 53 is not a conflict**); the
`resolvconf` package present (it would redirect the OS resolver); package manager not usable; closure needs an upgrade or removal; platform not
qualified; memory plan unsafe; older agent; no approval or stale approval. `systemd-resolved`, `/etc/resolv.conf`, `policy-rc.d` and AppArmor
files are never changed. 
**Port 53 and systemd-resolved.** Fresh installation is supported beside an existing AdGuard Home on port 53 and beside the normal systemd-resolved stub
(127.0.0.53 and 127.0.0.54, port 53), **without disabling or changing either**. Preflight looks only at 5335 and 8953; Unbound itself uses 127.0.0.1 and
::1 port 5335 and so never competes for port 53. Verification fails the install if an Unbound socket appears on port 53 or off loopback, but ignores other
programs' listeners; the agent only reads systemd-resolved (`systemctl is-active`) and checks `/etc/resolv.conf` is byte-identical afterwards.
(AdGuard Home and the stub cannot both bind the same address; that is your existing host setup and C2 never changes it.)

Hosts must be up to date: the installer never upgrades other packages, so a host that needs, for example, a newer `libevent` is refused with the package named.

## 4. Recovery

Interrupted installs resume from the state file `/var/lib/adguard-admin-agent/unbound/install.json`; a held dpkg or apt lock is waited for; a failed
start or invalid configuration is rolled back to the pre-install state; a retry (`POST .../install/retry`) never reinstalls packages that verified.
Steady state sends nothing and restarts nothing (tested).

## 5. Platform support matrix (real machine evidence only)

Managed installation is allowed only where a real VM (own kernel and systemd) passed the full live suite on that platform and architecture.
Containers are informational and never qualify a platform.

| Platform | Arch | Tier | Managed install | Evidence (run `49864217674`, head `844495271a57`) |
|---|---|---|---|---|
| Ubuntu 26.04 | amd64 | real VM (QEMU, reboot) | **supported** | job 153657276598 success |
| Ubuntu 24.04 | amd64 | real VM (QEMU, reboot) + runner VM with real AdGuard Home | **supported** | jobs 153657276772, 153657276599 success |
| Ubuntu 22.04 | amd64 | real VM (QEMU, reboot) + runner VM with real AdGuard Home | **supported** | jobs 153657276634 success; runner job 153657276275 see note |
| Debian 13 | amd64 | real VM (QEMU, reboot) | **supported** | job 153657276553 success |
| Debian 12 | amd64 | real VM (QEMU, reboot) | **supported** | job 153657276587 success |
| Debian 12/13, Ubuntu 22.04/24.04/26.04 containers | amd64 | container (NOT a real host) | informational only | jobs 153657276642, 153657276479, 153657276570, 153657276725, 153657276653 success |
| any arm64 / armhf | arm64, arm | none | **refused (unverified)**: no real-VM infrastructure was available. The agent binaries are built for them but managed Unbound install is not claimed | - |

Note on the 22.04 runner job: its first attempt hung in the live-installation step for about 42 minutes with no test output (its log holds none
beyond the step header) and I cancelled it; the root cause is **not known**. Attempt 2 of the same job (job 153689565755, same commit, same
inputs) passed all tests and the AdGuard Home continuity check (0 failures). The Ubuntu 22.04 QEMU guest passed in the first attempt, and the 22.04
runner passed in the earlier iteration `49856459644`. Treat the hang as an open observation; if it reappears in a repeat, the 22.04 runner path
needs investigation.

Earlier iteration `49856459644` (before the final fixes) is superseded; its failures (ephemeral-port listener comparison on the 24.04 runner,
Ubuntu container image mirror) are described in section 11.

## 6. Live suite (real packages, real daemons, disposable hosts)

Fresh install ready and quiet; policy-rc.d preserved and nothing started early; existing installation refused untouched; port-53 conflict refused
before any change; package-manager lock waited for; interrupted install resumes; invalid configuration rejected and rolled back; failed start rolled
back; local signed-zone DNSSEC (valid answer authenticated, invalid refused); real reboot persistence (`TestLiveInstallForReboot` then
`TestLiveAfterReboot`); resolv.conf and systemd-resolved unchanged; real AdGuard Home (current and 0.107.73) answered every query and never
restarted during the install on the runner VMs.

## 7. Manager, frontend and e2e tests

`backend/tests/test_c2_unbound_install.py` (42 tests): golden hash, cache planning, refusals, approval and stale approval, older agent, ready proof,
authorization (viewer read-only), zone isolation, default-off provisioning, operations, migration from a pre-C2 database, unqualified platform.
Frontend: 3 new unit tests and `e2e/unbound-install.e2e.mjs` (7 browser tests: offer, plan and approval, installing, not verified, failed,
ready, Dutch, light/dark, desktop/mobile, provisioning form, Active operations).

## 8. Qualification (CI head `844495271a57f2318c5c261ee7cfdd3909c128ee`)

| Item | Value |
|---|---|
| Tested implementation commit | `37d3cde9b251d9803af60fd73354bcf81712ffc8` |
| Docs and screenshots commit | `da0c2675dcb5b3f4635bafacea6163b6eaeeabbd` |
| Stamp commit (head) | `844495271a57f2318c5c261ee7cfdd3909c128ee` (changes only `release/AGENT_COMMIT`) |
| CI | `49864217677` success (all 8 jobs) |
| Image build | `49864217961` success |
| Release security | `49864217665` success: FIXABLE 0, UNREVIEWED 0, RELEASE BLOCKERS 0, ACCEPTED FOR TEST ONLY 49 |
| C2 live workflow | `49864217674` (attempt 1 hung and cancelled on one job, rerun of that job succeeded; section 5) |
| Manager image (digest) | `ghcr.io/westridaz/aa@sha256:2c85f00be8f5df3267b03fbb75871dc1f80cceea4721aba4ae441543e577676e` |
| Agent version | `0.6.0-rc1-dev.88f82f6e47ee` |
| Agent source commit | `37d3cde9b251d9803af60fd73354bcf81712ffc8` |
| Agent source tree | `88f82f6e47ee8e751e8c5449870307d3a8865ea7` |
| Toolchain | go1.26.12 (5 modules) |
| SHA-256 linux/amd64 | `951ed150b2fcbbf382463902c5b6e80ecc790191f77e22a8dda34cc91b8d7073` |
| SHA-256 linux/arm64 | `7b47c929af68686a56725d282d4449603f512a2dffbc998392716c62b4732280` |
| SHA-256 linux/arm | `ba1aa464988391a1989b59656fe0edb9bfa637a61cd2f6a7320a16cc1ca00e82` |

### Reconciled counts

| Suite | C1 baseline | C2 | Change |
|---|---:|---:|---:|
| Backend | 1,243 | 1,284 | +41 |
| Go PASS events | 736 | 773 | +37 |
| Frontend unit | 63 | 66 | +3 |
| Browser e2e | 72 | 79 | +7 |
| Acceptance self-test | 31 | 31 | 0 |
| **Total** | **2,145** | **2,233** | **+88** |

Backend 1,284 passed, 0 skipped (CI forbids skips); Go count is the CI `--- PASS` count including `internal/dnsprobe`; e2e 79 pass, 0 fail. The real-Unbound
live suite is separate and not part of these counts.

## 9. Modified historical tests (disclosed)

1. `agent/internal/server/server_test.go` `TestMTLSPolicy`: capability list extended (C1: 4 to 5; C2: 6, adds `resolver.unbound.install.v1`).
2. `backend/tests/test_c1_unbound.py::test_no_route_can_change_unbound_configuration`: allowed route set extended with GET/PUT/DELETE `/install`, POST `/install/approve`,
   POST `/install/retry`; `/install` removed from the list of tails expected to 404/405.
3. `frontend/e2e/unbound.e2e.mjs` first test: now opens the Configuration, DNSSEC and Overview sub-tabs before reading facts (tabbed layout).
C1 `actions.install` stays `false`; the C2 flow is reported separately as `install_flow`. No assertion was weakened otherwise.

## 10. Screenshots

Synthetic fixtures labelled "SYNTHETIC FIXTURE", in `docs/design/screenshots/r63-c2/`: offer, plan awaiting approval, installing, not verified,
failed, ready (light desktop and dark mobile where listed), existing installation refused, provisioning form, Active operations, Dutch, discovered
unmanaged Resolver. They are not captures of a real host.

## 11. Problems found and fixed during qualification

Staged `unbound-checkconf` needed the remote-control key (stage config disables it); installer correctly refused upgrades (harness prepares hosts);
postinst may not start Unbound in containers (explicit start added with journal diagnostics); QEMU/SLIRP DNS timeouts (warm-up retries, 20 s query timeout);
duplicate `provisioningtoken` migration key caught by ruff F601; ephemeral-port listener comparison on runners now ignores ports of 32768 and above;
`/tmp` is cleared on reboot (test binary kept in `/usr/local/bin`); Ubuntu container image mirror flakiness (retried; informational tier only).

## 12. Upgrade and rollback

Upgrade (when you decide; nothing is done automatically): pull the manager image by the digest above, restart the manager (the new nullable columns are
added automatically; no data is rewritten), then update agents to `0.6.0-rc1-dev.88f82f6e47ee` through the existing agent update path. The feature is **off**
everywhere until an administrator enables it per host, and older agents keep working without receiving anything.

Rollback of the software: redeploy the C1 image `ghcr.io/westridaz/aa@sha256:28df6d474033c9f5a1bcc3ceaebdaa2820c1c2f3dd0e0e872054cec67357ffda` and agent
`0.6.0-rc1-dev.f25320a8b9a7`. The added columns are ignored by C1.

Removing an Unbound that C2 installed (agent-side removal is out of scope, so manual and only on a host you chose for the test):
`systemctl disable --now unbound`; remove `/etc/unbound/unbound.conf.d/90-adguard-admin.conf`; purge only the packages listed under `installed` in
`/var/lib/adguard-admin-agent/unbound/install.json`; remove `/var/lib/adguard-admin-agent/unbound`; in the manager delete the install intent (DELETE `.../unbound/install`).
Check that `/etc/resolv.conf` and systemd-resolved were never changed (they are not touched by C2).

## 13. Fresh-host live acceptance runbook

**Recommended host:** an isolated, fresh **Ubuntu 26.04 amd64 VM** (not CLEAN-DNS, not CLEAN-LB, not TEST-DNS), network-reachable by the manager,
fully up to date (`apt-get update && apt-get full-upgrade`, reboot), no Unbound, no resolvconf, nothing on 5335. Using CLEAN-DNS is possible only after
its predecessor-version and isolation requirements are done **and** you separately authorize its reinstallation; I will not wipe or repurpose it.

1. Deploy the candidate manager and enroll the VM through Provision with the DNS and AdGuard Home role, Unbound section **off**. AdGuard Home may listen on port 53 and the systemd-resolved stub may stay enabled; record `ss -lntup | grep ':53 '` and `sha256sum /etc/resolv.conf` now, for the comparison in step 4. Expect: no Unbound, no
   Resolver install offer sent, agent shows capability `resolver.unbound.install.v1`.
2. Enable Unbound on the host. Expect the plan (hash, cache sizes, ports) and `awaiting_approval`; nothing installed (check `dpkg -l unbound`).
3. Approve. Expect phases in Active operations: packages, configuration, start, verification, then Ready only after all facts verify.
4. On the VM: `ss -lntup | grep -E ':(53|5335)\b'` shows only 127.0.0.1 and ::1 on 5335 (plus the unchanged AdGuard Home and resolved-stub listeners on 53);
   `dig @127.0.0.1 -p 5335 cloudflare.com +dnssec` has `ad`; `dig @127.0.0.1 -p 5335 dnssec-failed.org` is SERVFAIL; `cat /etc/resolv.conf` and
   `resolvectl status` unchanged from before; `systemctl is-enabled unbound` enabled; `unbound-checkconf` OK.
5. Resolver page: shows Managed (not Discovered, unmanaged); light/dark, desktop/mobile, English/Dutch.
6. Reconcile repeatedly and restart the agent: no new package install, no Unbound restart (`systemctl show unbound -p ActiveEnterTimestamp` unchanged).
7. Reboot the VM: Unbound active again, same sockets, manager still Ready after reconnect.
8. Negative cases (on the same or a second throwaway VM): enable on a host with an existing Unbound (refused, untouched); a load balancer (not offered, refused);
   an older agent (capability absent, awaiting capability, nothing sent); viewer cannot enable or approve.
9. Report each result as operator-supplied; I will record them as such without inventing output.

## 14. Boundaries preserved

All ten formal production blockers open; finding register and expiry enforcement preserved; 49 TEST-only acceptances unchanged; no new acceptance; strict
validation, script security, verification window, rollback protections, last-known-good, drain preservation, durable applied-service verification, R1.1
VRRP gate, 180 s runtime freshness and false-convergence protection untouched. Live-accepted C1 pins in `docs/design/live-test/env.sh` stay on the C1
candidate; the C2 candidate above is **not** pinned until live acceptance. CLEAN-DNS, CLEAN-LB and TEST-DNS were not touched. `origin` and the frozen fork were not touched.
