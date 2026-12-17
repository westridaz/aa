# R6.3 C2: automated native Unbound installation on fresh agent-managed hosts

Status: implemented and **qualified in CI and on disposable real hosts (sections 8 to 10)**; revised on 16 December 2026 after the port-53 review (section 3, 15). **The third candidate (image `sha256:da9ee665...`, section 16) is ALSO superseded by the fourth candidate of section 17 (manager reconciliation fix; same agent). Use only the section 17 image.** **The second candidate (agent `0.6.0-rc1-dev.0cdaa3a3c2d3`, image `sha256:9feb4305...`) is ALSO superseded** by the third candidate of section 16 (fresh-host AdGuard Home provisioning beside the systemd-resolved stub); use only the section 16 artifacts. The first candidate (head `844495271a57`, agent `0.6.0-rc1-dev.0cdaa3a3c2d3`, image `sha256:2c85f00b...`) is **superseded** and must not be used for live acceptance. **Not accepted live.** It awaits the operator's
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


## 16. Fresh-host AdGuard Home provisioning beside the systemd-resolved stub (live finding of 16 December 2026)

### 16.1 The finding and how it is recorded

Operator-measured (supplied by the operator, **not independently captured by us**) on TEST-UNBOUND: a fresh, fully updated Ubuntu Server 26.04.1 LTS amd64 VM (IPv4 10.0.1.200/24, IPv6 2a02:a469:614a:1001::200/64, isolated UNBOUND-TEST zone, no load balancer, agent `0.6.0-rc1-dev.0cdaa3a3c2d3`, AdGuard Home v1.0.2, Unbound disabled). Agent install and enrollment succeeded; AdGuard Home installed and started, but first-run configuration failed repeatedly with `first-run configuration rejected: HTTP 400 listen udp 0.0.0.0:53: bind: address already in use`. AdGuard Home stayed on the port-3000 setup page. systemd-resolved was active on 127.0.0.53:53 and 127.0.0.54:53, `/etc/resolv.conf` pointed at the stub, no Unbound packages were installed. C2 live acceptance therefore stays PENDING and the second candidate must not be used.

### 16.2 Relation to blocker B5

B5 ("fresh port-3000 provisioning") was fixed for the web wizard port in R0, but its live check (`r1-acceptance.sh fresh3000`) had never been executed on a stock host. This finding is a different defect in the same area (the **DNS bind** on :53, not the web port) and it was only visible on a stock host with the resolver stub. B5 therefore **stays open**, and its acceptance criteria are widened to a fresh host with the stock resolver stub. The number of formal production release blockers is unchanged (ten); no new blocker identifier was invented.

### 16.3 Root cause

The manager sends the standalone AdGuard spec `dns_bind ["0.0.0.0"]`, `dns_port 53` (IPVS backends also `0.0.0.0:53`). The agent's first-run wizard body asked AdGuard Home to bind `0.0.0.0:53`. Linux refuses a wildcard bind while another socket holds 127.0.0.53:53 or 127.0.0.54:53. Earlier tests passed because they used a pre-configured AdGuard Home on a different port or on a host without the stub. Reproduced against the real pinned AdGuard Home on real systemd hosts (exact operator error, HTTP 400, same text).

### 16.4 Bind policy (`agent/internal/roles/adguard/binds.go`)

- Nothing foreign on the DNS port: the spec is unchanged and the wildcard stays. Existing hosts are unaffected.
- Only loopback aliases (127.x other than 127.0.0.1, that is the resolver stub) in the way: AdGuard Home gets an explicit list: the host's stable IPv4 addresses (including VIPs held on `lo`), 127.0.0.1, stable global IPv6 addresses (not temporary, deprecated, tentative or DAD-failed; including VIPs on `lo`) and ::1. Container and VM bridge interfaces (docker, br-, veth, virbr, cni, flannel, cali, cilium, kube, lxcbr, lxdbr, podman) are excluded. Because AdGuard Home's `0.0.0.0` is dual stack, the explicit list always includes IPv6.
- A foreign wildcard listener, or a foreign listener on an address AdGuard Home would use (including 127.0.0.1 and ::1): a genuine conflict. The agent refuses with an actionable error naming the program and the address, leaves AdGuard Home unchanged, and records a held failure (`ClassRejected`, `dns_port`). The fingerprint includes the port holders, so it retries when the holder changes.
- `ss` failing or empty: behaviour unchanged.
- systemd-resolved and `/etc/resolv.conf` are never touched (asserted by tests and by the real hosts).
- IPVS: the VIP addresses held on `lo` are part of the list. A not-yet-assigned VIP makes real AdGuard Home exit ("cannot assign requested address"). A drop-in (`/etc/systemd/system/AdGuardHome.service.d/10-adguard-admin-network.conf`, written only when binds are explicit, one `daemon-reload`) sets `Wants/After=network-online.target`, `Restart=always`, `RestartSec=5`; the 30 s converge loop re-plans the list, so a late VIP heals.

### 16.5 Setup page and `/opt/AdGuardHome` review

The AdGuard Home setup wizard listens on `0.0.0.0:3000`, unauthenticated, from the first start; the upstream installer starts the service immediately. Mitigations now: a failed first run stops AdGuard Home (the setup page is closed) and records a held failure; a port conflict stops an **unconfigured** running instance, never a configured one. Residual: a window of seconds during installation that the upstream installer makes unavoidable (version-specific flags such as `--web-addr` exist in v1.0.2 but not in v0.107, so they are not used). Provision on an isolated network, as in the TEST-UNBOUND zone. The `permcheck` warning for `/opt/AdGuardHome` (0755, wants 0700) is produced once by the upstream installer's first start, before the agent can tighten it; the agent now chmods the directory to 0700 at the start of every converge, and live tests show no new warning after a restart.

### 16.6 Evidence (independently captured, disposable real hosts)

Workflow `c2-unbound-live.yml`, jobs `firstrun-native` and `firstrun-qemu` (real pinned AdGuard Home, current v1.0.2 and legacy v0.107.73, as a real systemd service, six tests each): stock stub host first run, recovery of a host left on the setup page (exact old request reproduced, then recovery without reinstall), real port conflict refused and recovered, IPVS VIPs on `lo`, a late VIP, and a host without the stub (wildcard kept). IPv4 and IPv6 UDP and TCP answers, resolved and resolv.conf unchanged. QEMU guests (Ubuntu 26.04.1, 24.04, 22.04; Debian 13, 12) were rebooted and AdGuard Home answered UDP and TCP after the reboot. Run `49921237084`: all 7 jobs green. Limits: IPVS evidence is a host-local VIP on `lo` (no real director or DR packet path); the real TEST-UNBOUND host was not accessible, recovery was proved on an equivalent state on disposable hosts.

Full run `49924742284` on the final agent tree: attempt 1 had three failures that are **not code regressions**: (a) the ubuntu:24.04 container tier hit an Ubuntu security mirror 404 for python3.12 `0.19` (the installer correctly refused to upgrade other packages); (b) on the ubuntu-22.04 runner the no-stub first-run test saw an unexplained `dns-resolver` listener on 127.0.0.100:53 (the planner correctly chose explicit binds, the test expected the wildcard); (c) the same runner's Unbound test saw `other_listeners_unchanged` fail. Attempt 2 of the same run: **all 20 jobs succeeded**. The 127.0.0.100 listener is an open runner observation; the no-stub test assumes no other loopback-alias listener and is therefore fragile on that runner image (test-only; not changed, to keep the agent tree).

### 16.7 Qualified candidate (third)

- Impl commit `9ca0b3b80be16891218bd7a338ea8cbe7082c46e`; stamp commit `e9f5a948531c551af3bb94d742c1dc71bd41a86f`; qualified head `da7f19576c2caae70507505b13fe82d0b7fb36f3`.
- Agent `0.6.0-rc1-dev.5cd90573562e` (agent tree `5cd90573562eb06407d41425695ea0d8124a3418`, go1.26.12). SHA-256: amd64 `79170c7f3afb785f01e3ee4c7590346765c39898d510e3e115be3783f886c6f5`, arm `17c42b65b1074d1870bcac3fb4899f21f3e579afe9e23dd7e29e4ce0b20c39c8`, arm64 `a07fd265047eed4580bfbc6a8425367b6f471b852ea4aca48ad511b5bce92990`.
- Manager image `ghcr.io/westridaz/aa@sha256:da9ee665d9e2e58e8d538dae5668159c5dd3389df87ca9c21e5e1a629e15dedd`. CI `49927233957` (8 of 8 jobs), image `49927233763`, release-security `49927233774`: FIXABLE 0, UNREVIEWED 0, RELEASE BLOCKERS 0, ACCEPTED FOR TEST ONLY 49 (CVE-2026-91094 and CVE-2026-119586 still expire 2027-01-15; nothing accepted, extended or broadened).
- Release-security on the earlier head `e9f5a948` (run `49923690646`) **failed** on a newly published npm advisory: `vite` 8.3.0 to 8.3.6, GHSA-p4f5-76q4-ffq7 (critical, dev-server remote code execution; build tool only). It was **fixed, not accepted**: lockfile and `package.json` move to `vite` 8.3.8 (rolldown and postcss bumped transitively). Nothing under `agent/` changed, so the agent version is unchanged. `npm audit` reports 0 vulnerabilities; frontend unit 66/66 and browser e2e 79/79 pass on the bumped toolchain.
- Counts: 2,262 = 2,241 + 21 (Backend 1,284; Go 802 PASS events, +21 new; Frontend unit 66; browser e2e 79; acceptance self-test 31). Real-host first-run tests are additional (build tag `aghfirstrun`) and not in this count.
- Modified historical tests: none. The new test fake (answering `systemctl is-active` with an error, temporary `BareDir`) lives in the new `binds_test.go`.
- Superseded: candidates one and two (section header). Release-blocker list, 49 acceptances, `env.sh` (still on C1 pins), `aa/main` (`7f965a56673b7b967e66d7383a2ede9c54f8d722`) unchanged.

### 16.8 Recovering TEST-UNBOUND without reinstalling the VM

1. Update the agent to `0.6.0-rc1-dev.5cd90573562e` through the manager's agent update path (verify the SHA-256 for amd64 above), and run the third-candidate manager image.
2. Press retry on the AdGuard Home role (or wait for the fingerprint change). AdGuard Home, left on the port-3000 setup page, is reconfigured; no VM reinstall.
3. Expected end state: AdGuard Home bound to `10.0.1.200, 127.0.0.1, 2a02:a469:614a:1001::200, ::1` on port 53 (check `ss -lntup | grep ':53 '`); systemd-resolved still active on 127.0.0.53/54; `/etc/resolv.conf` unchanged; Unbound still disabled; `dig @10.0.1.200` and `dig @2a02:a469:614a:1001::200` answer over UDP and TCP.
4. Rollback: re-install the previous agent. AdGuard Home keeps its configuration.

### 16.9 Revised fresh-host acceptance additions (section 13)

Before enabling Unbound: verify the explicit binds above, UDP and TCP on IPv4 and IPv6, host DNS continuity (`resolvectl query`), loopback management access, no `permcheck` warning after a restart, reboot persistence (AdGuard Home answers after reboot), a retry that changes nothing, and that port 3000 is closed after provisioning. IPVS backends: the VIP stays in the bind list. A genuine conflict (any non-resolved program on :53) must show the actionable error and a stopped, unconfigured AdGuard Home.


## 17. Manager reconciliation of a finished installation (live finding of 17 December 2026)

### 17.1 Operator-measured live results (recorded as operator-supplied evidence, not independently captured by us)

On TEST-UNBOUND (Ubuntu Server 26.04.1 LTS amd64, VMware, 10.0.1.200 / 2a02:a469:614a:1001::200, zone UNBOUND-TEST, Agent ID 5, AdGuard Home v1.0.2, no load balancer):

- **First-run correction passed (section 16).** The earlier port-53 failure was recovered by updating the agent, with no VM reinstall and no manual resolver change. Agent SHA-256 matched `79170c7f...c6f5`. AdGuard Home provisioned itself and listens on 10.0.1.200, 127.0.0.1, 2a02:a469:614a:1001::200 and ::1; all eight TCP/UDP DNS tests passed; systemd-resolved stayed active on 127.0.0.53/54; port 3000 is restricted to 127.0.0.1; `/opt/AdGuardHome` is root:root 0700; OS resolution works; `/etc/resolv.conf` unchanged; Unbound not installed at that point. The original failure and its recovery both stay recorded as operator-measured. **B5 is NOT closed**: its remaining acceptance requirements are still open.
- **C2 approval passed.** The Resolver page offered the installation; discovery confirmed Unbound absent; the plan showed Ubuntu 26.04.1 amd64 (qualified), 1641 MiB, 2 CPUs, 2 threads, caches 32/64 MiB (memory-aware), port 5335, IPv6 automatic, loopback-only IPv4 and IPv6, DNSSEC, prefetch, QNAME minimisation, DoT off, no automatic upstream or update changes, no conflicts. dpkg confirmed nothing was installed before approval.
- **The agent installed Unbound in six seconds.** `install.json`: phase `ready`, started 2026-12-16T23:56:07Z, ready 23:56:13Z, plan hash `4a4d5e4c...5b3b`, fragment SHA-256 `effd6e6b...7fd3`, IPv6 true, resolvconf unit disabled, last DNS check 23:56:12Z; seven packages (dns-root-data, libevent-2.1-7t64, libhiredis1.1.0, libprotobuf-c1, libunbound8, unbound, unbound-anchor); no apt or dpkg process left.
- **Live DNS and service verification passed.** `unbound-checkconf` clean; Unbound active and enabled; TCP and UDP on 127.0.0.1:5335 and [::1]:5335 with two sockets each (two threads); nothing on port 53 and nothing non-loopback; cloudflare.com NOERROR with AD over IPv4/IPv6 UDP and TCP; dnssec-failed.org SERVFAIL over IPv4 and IPv6; cached answers 0 to 1 ms. PIDs before and after: AdGuard Home 2666 and 2666, systemd-resolved 598 and 598, Unbound 7255 (new). Activation times: AdGuard Home 23:25:03, systemd-resolved 21:47:25, Unbound 23:56:12 (UTC). `/etc/resolv.conf` symlink and SHA-256 `ebdf5602...7ab8` unchanged. The installation restarted neither AdGuard Home nor systemd-resolved.
- **New defect (this section).** The manager did not recognise the completion: Overview showed "Unbound installation, Provisioning, 2 of 7 stages, Packages downloaded"; the Resolver page said Installing, showed DNS and DNSSEC as Not checked, called Unbound operator-installed and unmanaged, and said nothing is managed by AdGuard Admin.

### 17.2 Root cause (confirmed from the route handlers and by real reproduction)

`drive_server()` read the agent with `GET /v1/unbound`, saved it, sent the spec with `PUT /v1/unbound`, and then judged the phase from the **PUT response**. The agent's `putRole` answers HTTP 202 with `{"accepted": true, "hash": ...}` and nothing else (`agent/internal/server/server.go`; the state is only available from `GET`). `phase_of()` of that body fell through to "installing", and `_trim()` of it replaced the saved agent record by an empty one, so every pass ended in `installing` with `agent: {}`: no `install` stage (hence 2 of 7), no report (hence Not checked), and `managed` never set (hence "operator-installed and unmanaged"). Active operations treats every phase except `ready` as active. The agent was correct; the durable record was correct. The Unbound `install.json` plan hash, desired and applied hashes and report were all consistent.

Why the tests missed it: the C2 manager tests used a `FakeAgent` whose `put_role` returned a full status, a contract the agent never had; and no test ran the manager code against the real agent. Both are corrected below.

### 17.3 Corrected behaviour (`backend/app/unbound_install.py`, `operations.py`)

1. **GET is the only source of agent state.** The PUT acknowledgement is validated (`accepted` true and `hash` equal to the manager's own canonical hash of the spec, which also proves both sides hash alike) and nothing else is read from it; a bad acknowledgement promotes nothing.
2. **The spec is sent only when the agent does not already hold it** (`desired_hash` differs from the manager's hash). An installed host that already holds it receives no PUT at all; a host that lost it receives it once. Reconciliation is therefore idempotent: no package operation, no restart.
3. **Ready needs all of:** agent state `ready` and record phase `ready`; the record's plan hash equals the plan the operator approved; the agent's desired and applied hashes agree (and equal the approved spec); a report exists, is passing, has no unsafe listener, and is not older than 300 seconds. Missing report: Installing (waiting for the first verification). Mismatched record: Not verified. Stale or failing report: Not verified. The durable installation record alone is never trusted.
4. **Ownership** (`managed`, state `managed`) is established only at the moment all of the above hold. It is sticky (it records that this manager installed it), and the phase keeps telling the truth afterwards. An installed host is judged against the plan that was approved, not a re-plan, so a later memory change does not turn it into "approval stale".
5. **States:** Installing, Retrying, Ready, Not verified, Failed (held failure), **Blocked** (new: the agent refuses by policy), **Unavailable** (new: the agent cannot be reached; earlier facts stay visible with `unavailable_since`). Before approval, an unreachable agent still leaves the phase as it was.
6. **No regression from thin or stale answers:** the saved agent record is merged, so a status that lacks the host facts or the installation record does not erase them (`install_stale` is set), and progress never goes backwards.
7. **Active operations** clear only after verified Ready, and show Blocked and Unavailable.
8. **Verification is shown apart from discovery:** the install view carries a `verification` block (ready, checked_at, age, stale, DNS checked, unsafe) and the report; read-only discovery is unchanged and never writes `managed`, `desired` or `desired_hash`.
9. Frontend: labels and help for Blocked and Unavailable (Dutch included). Nothing in the agent changed.

Not weakened: approval binding, plan hash, refusal rules, drift detection, readiness checks.

### 17.4 Tests

- **Backend contract tests** (`tests/test_c2_reconcile.py`, 23 events): the acknowledgement is never read as state; a mismatched acknowledgement promotes nothing; recovery of an installed-but-unconfirmed record without resending; five repeated passes send nothing; a host that lost the spec gets it once; Active operations clear only after verified completion; ten incomplete or mismatched evidence cases (other plan, no plan hash, desired/applied differ, another spec, no report, stale report, failing report, unsafe listener, agent error, agent not ready) are never Ready or managed; Blocked versus Failed; ownership survives later failure while the phase tells the truth, including Unavailable and recovery; a managed host is judged by the approved plan; a thin status erases nothing; restart from the database alone; discovery never overwrites ownership. Mutation check: against the previous `unbound_install.py` they fail.
- **Real manager, real agent, real Unbound** (`docs/design/live-test/reconcile/`, job group `reconcile`): the manager is the real application driven in-process without its sync loop (so nothing but Unbound is ever sent), over real mutual TLS to the **real agent binary** enrolled with a certificate the manager's CA signed and run as a systemd service, installing real distribution packages. Phases (each a new manager process): setup; install (intent only installs nothing, no spec before approval, explicit approval, asynchronous completion, Active operations while it runs and cleared after); reconcile (ownership found in the database alone; six passes; no change to Unbound PID, dpkg log, apt history, fragment, resolver, systemd-resolved); recover (the exact live symptom is recreated by resetting the manager record to installing and unmanaged; the corrected manager recognises the healthy installation without touching the host); agent restart; negative (a stopped Unbound is never Ready and ownership is kept; restarting it restores Ready; a mismatched approved plan is never Ready); and, in QEMU guests only, a real reboot (boot id changed, Unbound back by itself, no package operation, agent recorded the new boot).
- Run `49944024045` (workflow `c2-unbound-live.yml`, jobs `reconcile`): **all 7 jobs passed** on the final harness: runner VMs ubuntu-24.04 `153939612798` and ubuntu-22.04 `153939613131` (real systemd, no reboot), QEMU guests ubuntu-26.04 (26.04.1, kernel 7.0.0-48) `153939612886`, ubuntu-24.04 `153939612982`, ubuntu-22.04 `153939612813`, debian-13 `153939613531`, debian-12 `153939612917` (real reboot). Two earlier runs failed on harness defects only (module path; a prep-script exit status; then a baseline that did not move after the operator's own stop/start); none of them showed a manager defect.
- Limits, stated plainly: the harness does not run the manager's background sync loop or any AdGuard Home role; the previous manager was **not** run against the real stack (the failing behaviour is shown by the unit mutation check and by the live observation); immediately after a reboot the manager briefly reports Retrying until Unbound answers, then Ready; the runner-VM jobs have no reboot; only amd64.
- **Historical tests modified (disclosed):** in `backend/tests/test_c2_unbound_install.py`, (a) `FakeAgent.put_role` now returns the real contract (HTTP 202 body) and records the hash, where it used to return a full status; (b) `test_ready_marks_the_server_managed_and_stops_resending` and `test_active_operations_show_the_installation_without_inventing_progress` now give the fake agent a consistent ready state (`_applies`) because Ready now requires matching plan, hashes and a fresh passing report; (c) helper `fresh_report` and imports were added. No assertion was weakened, no test was removed, and every other historical test is unchanged.

### 17.5 Qualified fourth candidate

- Qualified head `689083e381ef54fe313aad4d153360196068a7e5` (an empty commit on `a756fe47dcf2`; the fix itself is commit `da7d4e76`, followed by three test-harness-only commits up to `a756fe47`). **The agent is unchanged**: agent tree `5cd90573562eb06407d41425695ea0d8124a3418`, version `0.6.0-rc1-dev.5cd90573562e`, impl commit `9ca0b3b8`, stamp `e9f5a948`, SHA-256 amd64 `79170c7f3afb785f01e3ee4c7590346765c39898d510e3e115be3783f886c6f5`, arm `17c42b65b1074d1870bcac3fb4899f21f3e579afe9e23dd7e29e4ce0b20c39c8`, arm64 `a07fd265047eed4580bfbc6a8425367b6f471b852ea4aca48ad511b5bce92990` (verified again by release-security).
- Manager image `ghcr.io/westridaz/aa@sha256:2aac083bca8bd31c173e24bca5272205908acd0024ca49f0c9f299e80b27a5e1`. CI `49949420539` (8 of 8 jobs), image `49949420545`, release-security `49951679567` (dispatched by hand: the head is an empty commit and the workflow's path filter did not fire): FIXABLE 0, UNREVIEWED 0, RELEASE BLOCKERS 0, ACCEPTED FOR TEST ONLY 49; CVE-2026-91094 and CVE-2026-119586 still expire 2027-01-15; nothing accepted, extended or broadened.
- Counts: **2,286 = 2,262 + 24** (Backend 1,307 = 1,284 + 23; Go 802 unchanged; Frontend unit 67 = 66 + 1; browser e2e 79; acceptance self-test 31). All 2,262 earlier events are preserved.
- Superseded: the third candidate (image `sha256:da9ee665...`). `aa/main` stays `7f965a56673b7b967e66d7383a2ede9c54f8d722`; no merge, no deployment; the ten blockers and C3 to C8 are untouched.

### 17.6 Recovering TEST-UNBOUND (only the manager changes; nothing on the host is touched)

The host is healthy and stays as it is. **The agent does not change** (version `0.6.0-rc1-dev.5cd90573562e`); only the manager image is replaced. No VM reinstall, no package work, no removal of Unbound, no agent recreation, no new approval, no database editing, and systemd-resolved stays enabled. There is no schema change (the state lives in existing JSON columns).

1. Take your usual manager backup, then run the manager from `ghcr.io/westridaz/aa@sha256:2aac083bca8bd31c173e24bca5272205908acd0024ca49f0c9f299e80b27a5e1`.
2. Wait one reconcile pass (the sync interval, 60 seconds by default). The manager reads the agent with GET; the agent already holds the approved spec, so **no PUT is sent**. Expected: Overview, Active operations clears; Resolver shows **Managed** and **Ready** with the checks from the agent's own report; the verification block shows a fresh time. If the agent no longer held the spec it would receive it once and, because the host record already matches, change nothing.
3. Verify on the host that nothing moved: `systemctl show -p MainPID --value unbound` is still `7255`, AdGuard Home `2666`, systemd-resolved `598`; `wc -c /var/log/dpkg.log` unchanged; `sha256sum /etc/resolv.conf` is still `ebdf5602...7ab8`.
4. If the page still says Installing, press Retry on the install panel (a plain re-read); do not re-approve. If it says "approval stale", the host's memory changed since the approval; that is the only case that needs a new approval, and it should not apply here (1641 MiB was approved).
5. Rollback: run the previous manager image again. Ownership recorded as managed and Ready stays and the previous manager keeps that state; the host is untouched either way.

### 17.7 What stays pending

C2 live acceptance stays PENDING until: agent restart persistence, manager restart persistence and VM reboot persistence are accepted on TEST-UNBOUND, and the remaining negative and authorization cases are done. Do these after step 2 above shows Managed and Ready with PID 7255. B5 and the other nine blockers stay open. C3 to C8 are not started. TEST-DNS, TEST-LB, CLEAN-DNS, CLEAN-LB and NPMplus are untouched.

## 18. Final live acceptance of C2 (17 December 2026): CLOSED

Candidate accepted: the **fourth** candidate, qualified head `689083e381ef54fe313aad4d153360196068a7e5`, agent `0.6.0-rc1-dev.5cd90573562e`, manager image `ghcr.io/westridaz/aa@sha256:2aac083bca8bd31c173e24bca5272205908acd0024ca49f0c9f299e80b27a5e1` (section 17.5). Environment: TEST-UNBOUND, Ubuntu Server 26.04.1 LTS amd64 on VMware, IPv4 `10.0.1.200`, IPv6 `2a02:a469:614a:1001::200`, zone UNBOUND-TEST, Agent ID 5, no VIP and no load balancer.

### 18.1 How each result is classified

Three kinds of evidence are kept apart, because they are not the same thing:

- **Operator-measured**: the operator ran the commands on TEST-UNBOUND and supplied the values (PIDs, timestamps, checksums, query results). Recorded exactly as supplied.
- **Operator-confirmed**: the operator reports that a case was completed and passed; no output was supplied. Recorded as a confirmation and nothing more. No detail has been added here.
- **Independently captured**: produced by our own CI and live harness on disposable hosts (section 17.4). This is *not* evidence about TEST-UNBOUND.

### 18.2 Results on TEST-UNBOUND

| Case | Result | Class |
|---|---|---|
| Fourth candidate deployed to the isolated DEV manager; the existing TEST-UNBOUND installation reconciled with **no VM reinstall, no package reinstall, no new approval, no agent replacement and no database modification** | Passed | Operator-confirmed |
| Manager reconciliation correction: before and after snapshots of the host have an **empty diff**. Unbound PID `7255`, AdGuard Home PID `2666` and systemd-resolved PID `598` unchanged; every service activation timestamp unchanged; the package installation log, the managed Unbound configuration and the system resolver unchanged | Passed | Operator-measured (snapshots supplied) |
| Resolver page shows **Managed by AdGuard Admin** and **Installation Ready**; all managed verification checks passed; the stuck *Active operations* entry is gone | Passed | Operator-measured |
| Agent restart and manager restart: before and after snapshots preserve the PIDs, the activation timestamps and the file checksums; the page stayed Managed and Ready | Passed | Operator-confirmed (completion reported; the individual values were not supplied) |
| **Real VM reboot** at 2026-12-17 02:16:15 UTC: `adguard-admin-agent`, `AdGuardHome`, `unbound` and `systemd-resolved` all returned by themselves, active and enabled. Post-reboot PIDs: agent `1243`, AdGuard Home `1242`, Unbound `1126`, systemd-resolved `604` | Passed | Operator-measured |
| After the reboot: `unbound-checkconf` reports no errors; Unbound's IPv4 and IPv6 loopback TCP and UDP listeners are back; **no** non-loopback Unbound listener; AdGuard Home's IPv4 and IPv6 TCP and UDP port 53 listeners are back; its management port 3000 is loopback only | Passed | Operator-measured |
| After the reboot, DNS: `cloudflare.com` NOERROR with AD over all four Unbound transport and address-family combinations; `dnssec-failed.org` SERVFAIL over IPv4 and IPv6; AdGuard Home answers IPv4 and IPv6 over UDP and TCP | Passed | Operator-measured |
| After the reboot: managed configuration unchanged; no package reinstall; system resolver unchanged | Passed | Operator-measured |
| Preserved SHA-256 across the reboot: `/var/log/dpkg.log` `4567b1b43588154bef6e03e418af1138ad684c71e9836689a5bc2e04782a1ecf`; `/etc/resolv.conf` `ebdf560272a77357195c39e98340b77e18c8a8ce2025ee950e9e0c7b01467ab8`; `/etc/unbound/unbound.conf.d/90-adguard-admin.conf` `effd6e6b163c880ab7d761c1a049c3cacad663d507688c93456d36b2ca937fd3` | Unchanged | Operator-measured |
| Managed and Ready after the reboot | Passed | Operator-confirmed |
| Protection of an existing unmanaged Unbound installation (refused untouched) | Passed | Operator-confirmed |
| Load balancer installation restrictions | Passed | Operator-confirmed |
| Older-agent capability protection | Passed | Operator-confirmed |
| Viewer authorization restrictions | Passed | Operator-confirmed |

Not recorded because nothing was supplied: screenshots, raw terminal output for the operator-confirmed rows, and the exact times of the agent and manager restarts. None is implied.

### 18.3 What the independent evidence adds, and what it does not

Our own harness (run `49944024045`, section 17.4) exercised the same reconciliation, restarts and a real reboot with the real manager code, the real agent binary and a real Unbound on two runner VMs and five QEMU guests. That is evidence about the code and about those disposable hosts. It is **not** evidence about TEST-UNBOUND, and the TEST-UNBOUND results above are not evidence about other platforms. Only amd64 and the platforms in the support matrix are claimed.

### 18.4 History preserved

Two defects were found in live use and are recorded in full, with their causes, fixes and recoveries, in this document and not rewritten: the fresh-host AdGuard Home first run beside the systemd-resolved stub (section 16; candidate 3) and the manager's failure to recognise a finished installation (section 17; candidate 4). Candidates 1, 2 and 3 are superseded. TEST-UNBOUND was recovered both times without reinstalling the VM.

### 18.5 Closure

**C2 is CLOSED** as live-accepted on TEST-UNBOUND with the fourth candidate. The live-accepted pins in `docs/design/live-test/env.sh` are updated to it (image digest, agent version, commit and the three agent SHA-256 values). This is acceptance of the C2 feature on an isolated TEST host. It is **not production qualification**: all ten formal production release blockers stay open (B5 with the widened criteria of section 16.2), the 49 TEST-only acceptances and the two 2027-01-15 expiries are unchanged, `aa/main` is unchanged, and nothing was merged or deployed by us. TEST-DNS, TEST-LB, CLEAN-DNS, CLEAN-LB and NPMplus are untouched. A genuinely fresh reinstall of the CLEAN servers is not part of C2 and needs its own operator authorization.

