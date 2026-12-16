# R6.3 C1: Unbound data model, capability negotiation and read-only discovery

Status: implemented and qualified in CI (section 9); **live acceptance on TEST-DNS is complete (section 14): the core results are operator-supplied terminal and browser evidence, the remaining cases are operator-confirmed.** Scope is exactly the checkpoint the
operator authorised: C1 only. Nothing in C2 to C8 exists. Nothing is merged, deployed or activated. The ten formal production release
blockers of the Encrypted DNS work stay open, the 49 TEST-only acceptances are unchanged (CVE-2026-91094 and CVE-2026-119586 still
expire 2027-01-15), and no acceptance was added.

## 1. What C1 adds

| Layer | Addition |
|---|---|
| Agent (Go) | package `internal/unbounddisc`: allow-listed, bounded, read-only discovery of an existing Unbound; route `GET /v1/resolver/unbound`; capability `resolver.unbound.discovery.v1` |
| Manager (Python) | tables `unboundconfig` and `unboundobservation` (new tables only, created idempotently); module `app/unbound.py`; router `/api/servers/{id}/unbound` (read, preview, observations, discover); audit action `unbound.discover` |
| Frontend | new server details page `/servers/:id` (there was none) with tabs Overview and, for agent-managed servers, Resolver (Unbound); English and Dutch |

Discovery states: `not_installed`, `discovered_unmanaged`, `existing_unsupported`, `unreachable`, `unknown`. The managed states are
reserved and **nothing in C1 can set them**. There is no install, adopt, apply, restart, PUT, PATCH or DELETE endpoint; the view reports
`mode: read_only` and every action other than `discover` as `false`.

## 2. Observed versus desired

`observed` is what the agent saw, sanitized by the manager. `desired` is never written in C1 (it stays null) and `managed` stays false.
Differences from the fresh-install defaults in the proposal are **not** drift and are not reported as such: an existing installation is
shown as found. The preview model exists but reports `available: false`, `would_change: []`, `defaults_applied: false`, and is bound to
the discovery hash so a later adoption preview can refuse a host that changed.

## 3. Discovery safeguards (as implemented, each with a test)

* Fixed command allow-list (`dpkg-query` for fixed patterns, `dpkg -S /usr/sbin/unbound`, `systemctl show` for two units and fixed properties,
  `ss -H -lntup`, `unbound-checkconf` on the fixed main config and with allow-listed `-o` options, `unbound-control status`). Anything else is
  refused with `ErrNotAllowed`. No API input reaches a command or a path; the route takes no query string.
* 6 s per command, 25 s per discovery, 256 KiB per command output, overall payload cap in the manager (192 KiB); truncation is reported.
* Includes: depth 4, 64 files, 256 KiB each, only inside `/etc/unbound`; symlinks leading outside the tree are not read; a file that
  contains private-key material is neither parsed nor hashed. Config content is never returned; only file facts and a hash.
* Certificates: only `CERTIFICATE` blocks are parsed; the private key is `stat`ed (owner, group, mode, size, readable-by-unbound). It is
  never opened, hashed or compared, so `key_match` is always `not_verified`.
* The manager refuses (and does not store) an observation containing key or certificate PEM markers, drops unknown fields and bounds sizes.
* No package-manager mutation, no trust-anchor maintenance command, no reload, restart or enablement change, no DNS queries.
* Only one discovery runs at a time on an agent (a second gets 429); the manager throttles to one per 3 s per server (429).
* A failed discovery keeps the last good observation and is shown as a failed attempt; it never touches AdGuard Home, Unbound or IPVS.
* Authorization: reading needs sign-in; running a discovery needs the `servers` capability (a viewer gets 403). The audit entry holds only
  state, ok, reason and the first characters of the hash.

## 4. Six separate statements

The interface keeps these apart and never lets one stand for another: configuration valid; process running; expected sockets listening;
transport and certificate verified; DNS resolution successful; DNSSEC validation demonstrated. Discovery sends no DNS queries, so the last
two are always **Not checked**. A verified TLS handshake to the loopback listener is reported as exactly that; it does not show that
AdGuard Home trusts the issuer.

## 5. Capability negotiation

The manager calls the route only when the agent's fresh `/v1/info` lists `resolver.unbound.discovery.v1`. An older agent is never asked; the
record is `unknown / agent_lacks_capability` and the tab says so. The capability is not in the keepalived `Supported()` list, so no
keepalived, IPVS or encrypted-DNS capability decision changes.

## 6. Distribution matrix (tested versus planned)

| Platform | Status in C1 | Evidence | Not verified |
|---|---|---|---|
| Ubuntu 26.04.1 LTS amd64 (TEST-DNS) | reference host, observed | operator-supplied read-only observation; contract fixture built from it | package installation, trust-anchor package set, fresh-install systemd behaviour, reboot persistence, ARM/armhf |
| Debian 12, Debian 13 | tested partially (C0) | real packages in CI containers | installation behaviour under real systemd, ARM/armhf |
| Ubuntu 22.04, 24.04 | tested partially (C0) | real packages, runner VMs | 22.04 real-root DNSSEC, local signed-zone harness, reliable certificate reload on 24.04 |
| anything else | unsupported (`existing_unsupported`) | | |

Package dependencies of earlier distributions are not assumed for 26.04. The C0 workflow now also runs Ubuntu 22.04, 24.04 and 26.04
containers (with and without systemd as PID 1) through a new `distro` section that records candidate packages, dependencies, the
trust-anchor provisioning, the shipped includes and the output of the exact read-only commands discovery uses. Results are in section 9.
Items that CI cannot establish (reboot persistence, ARM, a real-root DNSSEC run on 22.04, a signed-zone harness) stay listed as open and
are to be resolved before C2 installation qualification.

## 7. Existing TEST-DNS (observed by the operator, not changed)

Ubuntu 26.04.1 LTS, Unbound 1.24.2 (`1.24.2-1ubuntu2.4`), `dns-root-data`, loopback only (`127.0.0.1` and `::1`, ports 5335 and 8535), two
threads with `reuseport` (several sockets per address), caches 128 MiB and 256 MiB, prefetch, prefetch-key, serve-expired and
qname-minimisation on, trust anchor `/var/lib/unbound/root.key`, root hints `/usr/share/dns/root.hints`, DoT with a private local CA
("FourNine Unbound Local CA") and a server certificate for `localhost`, `127.0.0.1`, `::1`. `/etc/resolv.conf` is a symlink to the
`systemd-resolved` file and stays so. The operator's earlier live TLS and DoT measurements are **not** evidence for C1; C1 reports what
discovery itself observes. The CA is private: it is not the Agent, Management or Hop CA, no CA is generated in C1, and no trust store is
changed. Certificate sources the later design supports: an existing operator-managed local CA certificate, an existing external
certificate with a receiver, and (architecture only) a future per-host Unbound CA. IP-literal upstreams (`tls://127.0.0.1:8535`,
`tls://[::1]:8535`) avoid hostname resolution. C6 remains independently gated and plain DNS never depends on it.

## 8. Disclosures

* **Modified historical test:** `agent/internal/server/server_test.go` `TestMTLSPolicy` asserted the agent lists four capabilities; it now
  asserts five (adds `resolver.unbound.discovery.v1`). Nothing else was weakened.
* **New page:** there was no server details page; `/servers/:id` is new (row menu gets a "Resolver (Unbound)" link).
* **Defect found by the new browser test and fixed before commit:** the tab raised a script error on a `not_installed` observation whose
  lists were absent; the component now tolerates missing lists. A regression case is in `e2e/unbound.e2e.mjs`.
* **Layout fix** found in screenshots: the details page used a wrapper class with no styling; it now uses the same header structure as the
  other pages.
* The Go test `TestStatusFileIsAtomicAndHoldsNoSecrets` (dohgw) failed once in the local sandbox with a temp-dir cleanup race while other
  jobs ran, and passed 3 of 3 times on rerun; CI is the authority.
* TLS probe in the Go fixture is run against `127.0.0.1` because the sandbox has no IPv6; the `::1` probe is exercised in CI only where IPv6
  exists and by the live checklist.

## 9. Qualification evidence

### 9.1 What was qualified

| Item | Value |
|---|---|
| Tested implementation commit | `4e1e103dc532cf7d03c0186f30ba18b4bf8acaec` (C1 code, tests, docs). Pushed together with `1fd674a7e11a51bd5f50ed0b92d8b2f04b3102fe`, which changes only `release/AGENT_COMMIT` (the build refuses an image unless the stamp's `agent/` tree equals the built tree) |
| CI | run `49804774258`: **8/8 jobs success** (backend tests, frontend build, agent tests, agent build amd64, arm64, arm, browser e2e, real AdGuard Home integration) |
| Image build | run `49804774358`: success |
| Release security | run `49804774108`: **4/4 jobs success**; **FIXABLE 0, RELEASE BLOCKERS 0, ACCEPTED FOR TEST ONLY 49** (unchanged: no acceptance added, CVE-2026-91094 and CVE-2026-119586 still expire 2027-01-15) |
| C0 workflow (distribution evidence) | run `49804774324`: 16/16 jobs success |
| Manager image | `ghcr.io/westridaz/aa@sha256:28df6d474033c9f5a1bcc3ceaebdaa2820c1c2f3dd0e0e872054cec67357ffda` |
| Agent version | `0.6.0-rc1-dev.f25320a8b9a7` |
| Agent source commit (`release/AGENT_COMMIT`) | `4e1e103dc532cf7d03c0186f30ba18b4bf8acaec` |
| Agent source-tree hash | `f25320a8b9a7770decb524329bc519ce133601e3` (`git rev-parse HEAD:agent`) |
| Toolchain | go1.26.12, 5 modules (unchanged set) |
| Agent SHA-256, linux/amd64 | `69890bd717d3c5214ea63dc10defff0e3f2219b4bf91aa02432116695b38f79d` |
| Agent SHA-256, linux/arm64 | `f2cfef1fe355bc70180a7095f80e3ec0912a510f85f49b9ae8f641f1ae90810f` |
| Agent SHA-256, linux/arm | `58508b1a4690cd76146c6221d26e221b0d9ecc1c96a66b608e13a53407310283` |
| `aa/main` | unchanged at `7f965a56673b7b967e66d7383a2ede9c54f8d722` |

Superseded: the R6.2.7 candidate (image `fae884a8...`, agent `0.6.0-rc1-dev.1f8bd9f2f2f7`) remains the live-accepted TEST release; C1 does not
replace it until the operator upgrades.

### 9.2 Reconciled counts

| Suite | R6.2.7 baseline | C1 | Change |
|---|---|---|---|
| Backend | 1,217 | **1,243** (0 skipped) | +26 (`tests/test_c1_unbound.py`) |
| Go (PASS events, 0 FAIL) | 710 | **736** | +26 PASS events (new tests in `internal/unbounddisc` and `internal/server/unbound_test.go`, subtests included; the `TestMTLSPolicy` assertion is a changed test, not a new one); 2 skips |
| Frontend unit | 55 | **63** | +8 (`utils/unbound.test.js`) |
| Browser e2e | 68 | **72** | +4 (`e2e/unbound.e2e.mjs`) |
| Acceptance self-test | 31 | 31 | unchanged |
| **Total** | **2,081** | **2,145** | **+64**, nothing removed |

The local sandbox could not complete `internal/dnsprobe` (QUIC tests run for tens of minutes there); every other Go package passed locally
(445 top-level PASS, 0 FAIL) and the whole suite, including `dnsprobe`, with `-race`, passed in CI. That package is untouched by C1.

### 9.3 Distribution evidence from the C0 workflow (new `distro` section)

Ubuntu 26.04.1 LTS (resolute), amd64, in a container. Package set that a plain install of `unbound` pulls: `unbound`, **`unbound-anchor`**,
**`libunbound8`** (all `1.24.2-1ubuntu2.4`) and `dns-root-data 2025080400build1` (a Recommends). `unbound-host` is a separate, uninstalled
package; discovery treats its absence as normal. The package ships `/etc/unbound/unbound.conf` with includes `remote-control.conf` and
`root-auto-trust-anchor-file.conf` (`auto-trust-anchor-file: /var/lib/unbound/root.key`); `/usr/share/dns/root.key`, `root.ds` and
`root.hints` come from `dns-root-data`; `/var/lib/unbound/root.key` is created at install and owned by `unbound` (not by a package). The
unit is `/usr/lib/systemd/system/unbound.service`, enabled after install (it was inactive in the container because the harness suppresses
service start). `unbound-checkconf` accepts the shipped configuration. The operator's TEST-DNS lists fewer packages (`unbound` and
`dns-root-data` only); the discovery code reads the package list it finds and assumes no particular set. The manager's support-matrix
entry for 26.04 is deliberately left conservative in code (`reference_host`); promoting it needs a code change and belongs to C2.
Ubuntu 22.04 and 24.04 and Debian 12 and 13 containers (with and without systemd) also ran, plus the two Ubuntu runner VMs.

Still **not verified** and open before C2 installation qualification: Ubuntu 22.04 real-root DNSSEC; a local signed-zone DNSSEC harness;
Debian installation behaviour with a real systemd (containers boot systemd, but CI containers are not a real host); ARM and armhf;
reboot persistence; reliable certificate reload on Ubuntu 24.04. They are not reported as passed.


## 10. Screenshots (synthetic)

`docs/design/screenshots/r63-c1/`. **Every image is a synthetic fixture** (a fake agent and an observation derived from the Ubuntu 26.04
contract sample, written into a throwaway database); each carries a banner saying so. They show light and dark, desktop and mobile, Dutch,
and the not-installed, unsupported, failed-attempt and older-agent states. The listening TLS port in the fixture is a random test port,
not 8535.

## 11. Read-only live acceptance checklist for TEST-DNS (operator runs; Claude does not touch the host)

Before: record (a) `sha256sum` and `stat -c '%U:%G %a %n'` of `/etc/unbound/unbound.conf`, `/etc/unbound/unbound.conf.d/*`,
`/etc/unbound/certs/*` (do not hash the two key files; record their owner, group, mode and size only); (b) `systemctl show unbound -p MainPID
-p ActiveEnterTimestamp`; (c) `ss -H -lntup | grep unbound`; (d) the AdGuard Home upstream list; (e) `readlink -f /etc/resolv.conf` and
`resolvectl status` summary; (f) `dpkg-query -W | sha256sum`.

1. Upgrade the TEST-DNS agent to the C1 agent version (section 9). The capability list from `/v1/info` shows `resolver.unbound.discovery.v1`.
2. Open Servers, TEST-DNS, Resolver (Unbound). State reads **Discovered, unmanaged**; no adopt, install, apply or restart control exists.
3. Press Discover now three times. Each ends successfully; the discovery hash is identical every time.
4. The page shows Ubuntu 26.04.1, Unbound 1.24.2, loopback listeners on 5335 and 8535 for both families with two sockets each, two threads,
   128 MiB and 256 MiB caches, `root.key` and `root.hints` present, control available, the certificate subject, issuer, validity, SAN
   (`localhost`, `127.0.0.1`, `::1`) and fingerprint, and the key file as `root:unbound 0640`.
5. Six statements: configuration valid, process running, sockets listening and transport verified are **Passed** or an honest failure;
   DNS resolution and DNSSEC are **Not checked**. A passed transport check is not shown as AdGuard Home trusting the CA.
6. No private key content, no config file content and no credential appears anywhere on the page, in the API answer
   (`GET /api/servers/<id>/unbound`) or in the audit log.
7. After: repeat (a) to (f). **Every value is identical**: files, hashes, owners, modes, certificates, MainPID, ActiveEnterTimestamp, sockets,
   AdGuard Home upstreams, resolver configuration and package inventory.
8. AdGuard Home keeps answering throughout; Unbound was not restarted or reloaded (same MainPID).
9. Sign in as a viewer: the tab is readable, **Discover now** is absent and the API refuses it (403).
10. Stop the agent service briefly (operator action): the tab keeps the last observation, marks the new attempt as failed and never claims a
    current state; start it again and discover once more.

Report any difference in step 7 as a failure of C1.

## 12. Upgrade and rollback

Upgrade: deploy the C1 manager image (database change is two new tables, created on start; nothing existing is altered), then upgrade
agents through the normal agent upgrade path. A manager can run with old agents: they are never asked and show *agent lacks capability*.
Rollback: redeploy the previous manager image (the two tables are simply ignored) and the previous agent version through the normal agent
path; the tables may stay. Rolling the agent back removes the route and capability, and the manager then reports
*agent lacks capability* without error. No configuration, certificate, package or service on any host is changed by C1, so there is nothing
on a host to undo.

## 13. Not in C1

Package installation, adoption, configuration generation or application, certificate handling beyond reading public metadata, AdGuard Home
upstream management, startup or restart of Unbound, DNSSEC or resolution probes, ARM verification, and every C2 to C8 item. C2 needs its own approval.

## 14. Live acceptance on TEST-DNS (operator-supplied)

Recorded from the operator's message of 16 December 2026, 17:20 (Europe/Paris), using the qualified manager image and C1 agent in section 9.1
(`sha256:28df6d47...`, agent `0.6.0-rc1-dev.f25320a8b9a7`). This is **operator-supplied terminal and browser evidence, not independently
captured by Claude**. No implementation change and no new image were needed for these results.

### 14.1 Core read-only invariants: PASSED

The before and after snapshot comparison showed **no differences** in: Unbound configuration checksums; public certificate checksums; file
owners, permissions and sizes (private key metadata included); MainPID 4064; ActiveEnterTimestamp 2026-12-13 21:03:42 CET; listening
sockets; the system resolver symlink and configuration checksum; the package inventory checksum. Unbound stayed active; no restart, reload,
installation, adoption or configuration change was requested.

### 14.2 Live discovery results: PASSED

The interface reported correctly: Ubuntu 26.04.1 LTS amd64; Unbound 1.24.2 from the distribution package; service active and enabled; IPv4 and
IPv6 loopback listeners on 5335 and 8535; two worker threads with the matching multiple sockets; message cache 128 MiB, RRset cache 256 MiB;
prefetch, prefetch-key, serve-expired and QNAME minimisation on; trust anchor and root hints present; control interface available; the
existing FourNine Unbound Local CA with the right fingerprint, validity and loopback SAN coverage; certificate and key file permissions;
**IPv4 and IPv6 TLS verification probes passed**; no conflicts. Classification **Discovered, unmanaged**; desired configuration unset;
observed discovery hash `a21717e27118`. Configuration valid, process running, sockets listening and verified TLS transport are shown apart
from DNS resolution and DNSSEC validation, which correctly read **Not checked** (discovery sends no queries). The expanded "Not verified on
this platform" section lists package installation, trust-anchor package set, systemd behaviour of a fresh install, reboot persistence, and
ARM and armhf, and works as designed; an earlier remark about empty bullets was a copy-and-paste artefact of a collapsed section, so no
frontend correction is needed. The operator found the live Resolver page good.

### 14.3 Remaining acceptance checks: CLOSED (operator-confirmed)

On 16 December 2026 (17:27, Europe/Paris) the operator confirmed that the remaining C1 checks completed successfully: repeated discovery hash
stability; AdGuard Home upstream preservation; DNS continuity across all ten IPv4 and IPv6 transport combinations; a failed discovery
preserving the previous observation; agent recovery; Unbound process preservation; viewer authorization; discovery authorization restrictions.

**Evidence class.** These eight results are **operator-confirmed**. They are *not* independently captured terminal or browser evidence, and no
command output, screenshot or measurement was supplied for them or invented here. They are recorded separately from sections 14.1 and 14.2,
whose terminal snapshots and browser observations remain the live-measured (operator-supplied) evidence and are preserved as they were.

### 14.4 Future layout requirement (design only, not a C1 change)

As R6.3 grows the Resolver page must not become one long page. Later checkpoints should group it into tabs: Overview, Configuration, DNSSEC
and TLS, Statistics, Logs, Management. The main health summary stays visible; detailed technical information moves into the relevant tab. Reuse
the existing AdGuard Admin visual language and the scalable Encrypted DNS layout patterns. C1 is not redesigned now.

### 14.5 Unchanged

Qualified C1 artifacts and the regression baseline of 2,145 events (section 9.2) are preserved. All 49 TEST-only acceptances, both expiry
dates (2027-01-15), all ten production blockers, CLEAN-LB and CLEAN-DNS are unchanged. No merge, deployment or activation.
