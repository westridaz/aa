# R6.3 C2: automated native Unbound installation on fresh agent-managed hosts

Status: implemented and **qualified in CI and on disposable real hosts (sections 8 to 10)**; revised on 16 December 2026 after the port-53 review (section 3, 15). The first candidate (head `844495271a57`, agent `0.6.0-rc1-dev.0cdaa3a3c2d3`, image `sha256:2c85f00b...`) is **superseded** and must not be used for live acceptance. **Not accepted live.** It awaits the operator's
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

| Platform | Arch | Tier | Managed install | Evidence (QEMU: run `49876550207`, head `8400b3212`; runners: dispatch run `49881794994`, harness head `cbd8f1331`, same agent tree) |
|---|---|---|---|---|
| Ubuntu 26.04 | amd64 | real VM (QEMU, reboot) | **supported** | job 153700947475 success |
| Ubuntu 24.04 | amd64 | real VM (QEMU, reboot) + runner VM with real AdGuard Home | **supported** | jobs 153700947398 (QEMU), 153719498812 (runner, AdGuard Home on real port 53) success |
| Ubuntu 22.04 | amd64 | real VM (QEMU, reboot) + runner VM with real AdGuard Home | **supported** | jobs 153700947528 (QEMU), 153719498897 (runner, AdGuard Home on real port 53) success; see note |
| Debian 13 | amd64 | real VM (QEMU, reboot) | **supported** | job 153700947328 success |
| Debian 12 | amd64 | real VM (QEMU, reboot) | **supported** | job 153700947564 success |
| Debian 12/13, Ubuntu 22.04/24.04/26.04 containers | amd64 | container (NOT a real host) | informational only | jobs 153700947442, 153700947382, 153700947365, 153700947346, 153700947330 success |
| any arm64 / armhf | arm64, arm | none | **refused (unverified)**: no real-VM infrastructure was available. The agent binaries are built for them but managed Unbound install is not claimed | - |

Note on the Ubuntu 22.04 runner job (an **open observation**): in 2 of the 4 workflow runs on candidate code (`49864217674` attempt 1 and
`49876550207`) this job stalled in the live-installation step for 15 to 42 minutes with no test output, and I cancelled it. No log survived, so the cause
is **unknown**. It was suspected to be the unbounded host-preparation `apt-get upgrade` (its output went to /dev/null), so the harness now bounds and logs
every preparation step (timeout 900 s, 300 s lock wait, per-test timeout 1800 s, step timeout 40 min). In the logged runs afterwards, preparation took 2 min and
all 9 tests passed (one run failed only in my own final shutdown step, a harness bug: on 22.04 `sudo` does not relay SIGTERM; fixed by signalling the monitor
directly). Passing runs of this job: attempt 2 of `49864217674` (job 153689565755), and `49881794994`. The stall was not reproduced after the
harness change, but it was not explained either. The Ubuntu 22.04 QEMU guest passed in every run.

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
| Tested implementation commit | `f0df6a800ebefa3b614b3d4cb45598070c61220e` (adds the port-53 regression tests; C2 code unchanged from `37d3cde`) |
| Earlier docs and screenshots commit | `da0c2675dcb5b3f4635bafacea6163b6eaeeabbd` (superseded candidate) |
| Stamp commit (CI-tested head) | `8400b32125d03554a6ed79b9b718156b7c27d780` (changes only `release/AGENT_COMMIT`); later commits are docs and live-harness only and leave the agent tree unchanged (`git rev-parse HEAD:agent` identical) |
| CI | `49876550672` success (all 8 jobs) |
| Image build | `49876550370` success |
| Release security | `49876550464` success: FIXABLE 0, UNREVIEWED 0, RELEASE BLOCKERS 0, ACCEPTED FOR TEST ONLY 49 |
| C2 live workflow | `49876550207` (QEMU guests and containers all passed; its 22.04 runner job stalled and was cancelled) plus dispatch `49881794994` (both native runners passed); section 5 |
| Manager image (digest) | `ghcr.io/westridaz/aa@sha256:9feb4305c33b91c27f506f5852c1c03e8910128b4541de54b3892cf1bf7d78d9` |
| Agent version | `0.6.0-rc1-dev.0cdaa3a3c2d3` |
| Agent source commit | `f0df6a800ebefa3b614b3d4cb45598070c61220e` |
| Agent source tree | `0cdaa3a3c2d3da69a587571bde35b54893c344a8` |
| Toolchain | go1.26.12 (5 modules) |
| SHA-256 linux/amd64 | `b98934c21a2027cd63058cc8de45c078bf1a59f5a04b603171aa16f97e2040d7` |
| SHA-256 linux/arm64 | `a79ad2b38b5427686e4c717ff07157abd71669d289da1100abad55203391447b` |
| SHA-256 linux/arm | `daaa3a9a13258c4a6fdd2354e44987ca173e93a487da6f6d2a35f505df0b7559` |

### Reconciled counts

| Suite | C1 baseline | C2 | Change |
|---|---:|---:|---:|
| Backend | 1,243 | 1,284 | +41 |
| Go PASS events | 736 | 781 | +45 |
| Frontend unit | 63 | 66 | +3 |
| Browser e2e | 72 | 79 | +7 |
| Acceptance self-test | 31 | 31 | 0 |
| **Total** | **2,145** | **2,241** | **+96** |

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
added automatically; no data is rewritten), then update agents to `0.6.0-rc1-dev.0cdaa3a3c2d3` through the existing agent update path. The feature is **off**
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

## 15. Port 53, systemd-resolved and the C1 digest (review of 16 December 2026)

**Port 53.** Confirmed from the code (`facts.go`, `plan.go`): the preflight conflict test looks only at the Unbound ports (5335 and the control port 8953,
on loopback or a wildcard address). A listener on port 53 is not a conflict. The earlier wording "port 53 or 5335 already bound" in section 3 was wrong and
is corrected. The runbook order (AdGuard Home first, then Unbound) is supported, with AdGuard Home on port 53 and the normal systemd-resolved stub left
enabled. Nothing disables or reconfigures either service, and Unbound never takes port 53.
Coverage added (agent tree changed, hence the new candidate): `agent/internal/roles/unbound/port53_test.go` (+8 Go PASS events): real `ss` format
including `127.0.0.53%lo`; AdGuard Home on `0.0.0.0:53` and `[::]:53` plus the stub, each combination and AdGuard Home on `127.0.0.1:53` are not conflicts;
a full install beside them reaches Ready, leaves `resolv.conf` byte-identical, runs nothing that stops, restarts, disables or masks systemd-resolved or touches AdGuard Home,
and leaves all eight port-53 listeners in place; a foreign listener on `127.0.0.1:5335` is still refused beside them.
Live: the two native runner jobs now run the real AdGuard Home on `127.0.0.1:53` while the real stub holds `127.0.0.53` and `127.0.0.54` port 53, fail if
that precondition is not true, and compare afterwards: `systemd-resolved` still active, `/etc/resolv.conf` hash unchanged, AdGuard Home PID unchanged,
0 failures over 7,185 queries (24.04) and 5,536 queries (22.04). All QEMU guests (default Ubuntu and Debian cloud images) also ran with the stock stub.
Limits of this evidence: AdGuard Home on port 53 was bound to 127.0.0.1 (the stub occupies 127.0.0.53/.54, so a wildcard `0.0.0.0:53` AdGuard Home cannot
coexist with an active stub; hosts with such an AdGuard Home have the stub disabled, a configuration covered by the unit tests only, not by a real VM run).

**C1 rollback digest.** Verified against the previously qualified artifact: release-security run `49804774108` (job "container image") and image run
`49804774358` both log `ghcr.io/westridaz/aa@sha256:28df6d474033c9f5a1bcc3ceaebdaa2820c1c2f3dd0e0e872054cec67357ffda` with agent
`0.6.0-rc1-dev.f25320a8b9a7`, commit `4e1e103dc532cf7d03c0186f30ba18b4bf8acaec`. This equals `encrypted-dns-r63-c1.md` and `env.sh`. The discrepancy was a transcription
error in section 12 of this document (`...6d473033...` instead of `...6d474033...`), now corrected; `env.sh` was never wrong and is unchanged.
