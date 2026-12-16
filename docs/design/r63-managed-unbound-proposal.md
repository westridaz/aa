# R6.3 design proposal: optional managed Unbound role

**Status: PROPOSAL ONLY, for operator review. No implementation, deployment, merge or production activation.** Nothing in this document has been built or run.
Statements about Unbound and Debian/Ubuntu packaging behaviour come from general knowledge and are marked **[verify]** where checkpoint C0 (real-binary spikes) must confirm them before any code depends on them.
The R6.2.7 checkpoint is preserved: tested head `0ebc107`, regression baseline **2,081**, manager `sha256:fae884a8…`, agent `0.6.0-rc1-dev.1f8bd9f2f2f7`, operator-confirmed live acceptance recorded in `encrypted-dns-r627.md` section 14.1.
All ten formal production release blockers stay open; the security register (49 TEST-only acceptances, expiries 2027-01-15) is untouched; `aa/main` stays at `7f965a56673b7b967e66d7383a2ede9c54f8d722`.

## 1. Goal and non-goals

**Goal:** a fresh Linux DNS backend can be provisioned end to end from AdGuard Admin with native AdGuard Home and, optionally, native Unbound as a local validating recursive resolver (loopback, default 5335), and an existing, manually built Unbound can be adopted safely.

**Non-goals for R6.3:** a non-loopback (network-facing) recursive resolver; Unbound on a pure load balancer unless asked; replacing the existing certificate receiver; managing Unbound zones/RPZ/views beyond a documented, small set; Docker-based Unbound; any change to IPVS, encrypted-DNS activation, management access or zone isolation.

## 2. What the current architecture gives us (reviewed)

* **Roles.** The agent's `roles.Role` interface (`Name`, `Decode`, `Converge`, `Status`) with a `roles.Manager` that persists the desired spec, re-converges every 30 s, holds deterministic failures with retry/backoff, and supports prerequisites (`SetPrereq`). Existing roles: `adguard`, `keepalived`, `dnsdist`, `ipvsbackend`, `certificates`, `dohgateway`, `adminaccess`, `activation`. Unbound fits as one more role; nothing in the Manager needs to change.
* **Capabilities.** `capabilities.go` lists features; a spec carries `requires`, the agent refuses a spec that needs an unlisted capability **before** storing it (last working config is never replaced), and the manager strips or withholds fields for agents that lack the capability (as done for `probe_client_id`, R6.2.7).
* **Provisioning.** `ProvisioningToken.roles` (default `["adguard"]`) selects the roles; the install script installs only the agent and roles converge afterwards. AdGuard Home is installed natively (`installBare` under `/opt/AdGuardHome`) or via Docker.
* **Narrow, validated edits of third-party config.** `aghyaml.ApplyFile` edits only named keys of `AdGuardHome.yaml`. This is the model for "configuration ownership boundaries".
* **Certificates.** `certstore` + the `certificates` role read the receiver's files (`/etc/adguardhome/certs/{fullchain,privkey}.pem`) as untrusted candidates, validate, keep generations and last known good, and publish to consumers (DoH gateway hot reload; AdGuard Home by path). The receiver itself (`adguard-cert-deploy`, restricted SSH) is never written by the agent. The `certificates` role is **locked** in production builds until the R5 activation requirements are met.
* **Transactions and honesty.** Staged candidate, validation, atomic rename, last known good, a ten-second verification window, no false convergence, drain/state persistence across restart and reboot (keepalived/IPVS pattern).
* **Manager.** Models `Server`, `Agent`, `EncryptedZoneConfig`, `ProvisioningToken`, `AppSetting`; per-host status stored on the agent/settings; the Active operations card; `sync.py` plans and pushes role specs; status collection; audit; `nl.js` for Dutch; `Hosts.vue`, `Provision.vue`, `Servers.vue`, `ServerSettings.vue`, `EncZone.vue`.
* **Existing TEST-DNS Unbound.** TEST-DNS runs a manually installed Unbound (it appears in the Phase 4B procedure as listening on 5335 next to AdGuard Home, with `/etc/unbound`, unit drop-ins and `unbound-checkconf` saved by `host-backup.sh`). Its actual configuration (DoT listener, certificate source, forwarding, access-control) has **not** been read for this proposal; discovery (section 7) must read it.

## 3. Agent role and capability design

* New role `unbound` (package `agent/internal/roles/unbound`), implementing `roles.Role`. Disabled unless a spec with `enabled: true` is stored; absent spec = role not registered as desired = nothing happens on the host.
* New capabilities, listed only by builds that implement them: `unbound.v1` (install, configure, health, stats, rollback), `unbound.adopt.v1` (discovery, preview, adoption), `unbound.dot.v1` (local DoT listener). The manager sends nothing needing a capability to an agent that lacks it (blocked state with the reason, as for `admin-access.v2`).
* Platform gate: Debian 12/13 and Ubuntu 22.04/24.04 on amd64/arm64/armhf **[verify the supported matrix in C0 against package availability]**; anything else yields a blocked prerequisite, not a failed install.
* Prerequisites checked before any change: root, apt available, no other process on the target ports, port 53 not touched, `systemd-resolved`/other resolver interplay reported.
* Separate **actions** (not converge): `discover`, `preview`, `backup`, `adopt`, `release`, `check-updates`, `update`, `logs`. Actions are explicit manager requests with an audit record; converge never performs them.

## 4. Desired-state schema (agent spec, `unbound` role)

```json
{
  "enabled": true,
  "requires": ["unbound.v1"],
  "mode": "managed",                      // managed (agent installed it) | adopted (fragment only) | observe (read-only, never writes)
  "listen": { "port": 5335, "ipv4": "127.0.0.1", "ipv6": "::1" },   // loopback only in R6.3; anything else is refused by Decode
  "access": { "allow": ["127.0.0.0/8", "::1/128"], "default": "refuse" },
  "dnssec": { "validate": true, "trust_anchor": "auto", "root_hints": "package" },   // auto = unbound-anchor managed root.key (RFC 5011), package = dns-root-data
  "performance": { "num_threads": 2, "msg_cache_size": "50m", "rrset_cache_size": "100m", "prefetch": true, "prefetch_key": true, "cache_min_ttl": 0, "cache_max_ttl": 86400, "serve_expired": false },
  "privacy": { "qname_minimisation": true, "hide_identity": true, "hide_version": true, "aggressive_nsec": true, "harden": ["glue","dnssec-stripped","referral-path"] },
  "logging": { "verbosity": 1, "log_queries": false, "log_replies": false, "use_syslog": true },
  "dot": { "enabled": false, "port": 8535, "cert_source": { "kind": "store", "name": "unbound-local" }, "min_tls": "1.2" },
  "adguard_upstream": { "mode": "off" },  // off | add | replace (section 9); never "replace" without an explicit operator confirmation recorded in the spec
  "stats": { "extended": true },
  "updates": { "policy": "operator" }     // operator | report-only; never automatic
}
```

Rules: strict decoding (unknown fields rejected); every enumerated value validated; sizes parsed to bytes with caps; ports 1024–65535 and distinct from 53/853/443/3000 and every other managed listener; `listen` addresses must be loopback (`127.0.0.0/8`, `::1`) in R6.3, so a network-facing resolver cannot be created by a spec at all; `access.default` must stay `refuse`; unknown trust-anchor sources refused; the spec hash covers the whole document so any change is a new transaction. Rendered output is deterministic (sorted, no timestamps) so the hash comparison and the "no false convergence" check are exact.

## 5. Manager API and database model

* Table `UnboundConfig` (one row per server, `server_id` unique): `enabled`, `mode`, `settings` (JSON, validated by the same rules as the agent), `adguard_upstream_mode`, `adopted_at`, `adoption_backup_ref`, `updated_at`. Per-host observed status in the existing per-host status mechanism (like `health_identity_status:<server_id>`): state, version, listen sockets, DNSSEC check result, cache/stat counters, last apply, last known good hash, update availability.
* `ProvisioningToken` gains `unbound` (JSON, default off) and `roles` may include `"unbound"` only together with `"adguard"`, or on an LB only with the explicit flag `allow_unbound_on_lb` and a confirmation (default false; the API refuses otherwise).
* Endpoints (admin, audited, capability-gated like `load_balancers`): `GET/PUT /api/servers/{id}/unbound` (settings), `POST …/unbound/discover`, `…/preview`, `…/backup`, `…/adopt`, `…/release`, `…/check-updates`, `…/update`, `GET …/unbound/logs?lines=`, `GET …/unbound/status`. Every mutating call records who/what/when; destructive ones need a typed confirmation, like backup restore.
* Sync: a `ServerPlan.unbound` section; the manager pushes the role spec only when the agent lists the capability; reconcile is independent of the AdGuard role so a failure of one never blocks the other.

## 6. Installation lifecycle (fresh host)

1. Token with roles `["adguard","unbound"]` plus the Unbound settings; the install script still installs only the agent (unchanged trust and transport).
2. Role converge, reported step by step to the manager (Active operations / provisioning progress): `checking prerequisites` → `installing package` → `writing configuration` → `validating` → `starting` → `verifying` → `ready`.
3. **Package start-up hazard [verify]:** Debian/Ubuntu `unbound` post-install normally starts the service on port 53, which would collide with AdGuard Home. The agent must install with service start suppressed (`policy-rc.d` returning 101 for `unbound` only, or equivalent), write the managed configuration first, run `unbound-checkconf`, then start. It must also deal with `unbound-resolvconf`/`resolvconf` hooks and `systemd-resolved` so `/etc/resolv.conf` is never changed.
4. Trust anchor: `unbound-anchor` creates/updates `root.key`; root hints from the package (`dns-root-data`) or `root.hints` fetched? **Decision needed:** R6.3 proposes the package copies only (no download by the agent), reported with their age.
5. Verification window (ten seconds, as existing roles): query `127.0.0.1:<port>` and `[::1]:<port>` for the root `DNSKEY` with DO set and require the `ad` flag; one query to a known-bogus signed zone only if an operator-chosen test name is configured (default: none, no external dependency in the verdict). Failing = rollback (section 10), role state `error`, nothing reported ready.

## 7. Adoption of an existing Unbound (TEST-DNS)

Principles: read-only until the operator says otherwise; never overwrite configuration, replace certificates, change upstreams, or restart an unmanaged Unbound automatically.

1. **Discover (read-only).** Detect binary and version, unit state and drop-ins, the effective configuration via `unbound-checkconf` and per-option reads (`unbound-checkconf -o <option>`), the tree under `/etc/unbound` with SHA-256 per file and package ownership (`dpkg -S`/`dpkg -V`), listening sockets (`ss`), referenced certificates/keys (path, subject, SANs, expiry, permissions, never contents), `unbound-control` availability, whether AdGuard Home's upstreams point at it, `unattended-upgrades` involvement. Output is a report with findings, no change. Mode `observe` can stay at this level indefinitely (status and statistics only, via the read-only control interface if enabled).
2. **Preview.** The manager shows (a) the proposed managed fragment, (b) a per-option diff of effective configuration before and after, (c) conflicts (options the operator already sets; Unbound treats some duplicates as errors, others as last-wins **[verify per option in C0]**), (d) whether applying needs a **restart** (listener, port, certificate, thread changes) or only a **reload**, (e) what will not be touched. Conflicts are never auto-resolved: the operator chooses to keep their value (the option is then not managed) or to move it into the managed fragment.
3. **Backup.** A verified, encrypted archive of `/etc/unbound`, `/var/lib/unbound`, unit drop-ins, `/etc/default/unbound` (same mechanism and handling as `host-backup.sh`, with `unbound-checkconf` output and hashes); adoption refuses to proceed without a recorded backup reference.
4. **Adopt.** Two levels: **observe** (nothing written); **fragment** (the agent owns exactly one file, `/etc/unbound/unbound.conf.d/aa-managed.conf`, and only the options the operator accepted in the preview; the operator's files stay byte-identical). A third level, full takeover, is **not** proposed for R6.3. Apply = stage, `unbound-checkconf` on the full candidate, atomic rename, **reload** (`unbound-control reload` or SIGHUP). If the diff needs a restart, the manager shows "restart required" and nothing happens until the operator presses a separate, audited "restart Unbound now"; the existing instance is never restarted by converge.
5. **Release.** Withdraws management: default leaves the service and the fragment running as plain files (the agent stops managing, status says unmanaged); optionally removes the fragment and reloads. Uninstalling the package is possible only for an instance the agent itself installed, with a typed confirmation.
6. **Certificates on adopted instances:** never replaced. The role reports paths, expiry and validation status of what is configured; replacing is a separate operator action in the DoT step (section 8).

## 8. TLS (local DoT on 8535)

* Off by default. It is useful mainly when the AdGuard Home that consumes Unbound is not on the same host; on loopback it adds little security, so the default and recommended path stays plain 5335.
* Server certificate comes from a named source in `certstore`, never from the receiver's files directly: `kind: store` (a generation the `certificates` role or a dedicated store entry validated: chain, key match, SANs, not-expired, key permissions). Options for the **client side validation** that must be settled by the operator (**decision needed**): (A) a private CA from the manager (as `mgmtcert` does) and trust installed for AdGuard Home only (its own trust configuration, not the system store); (B) the existing public/enterprise certificate and a hostname that resolves to loopback for AdGuard Home's upstream (`tls://<name>:8535`, validated against the system store). AdGuard Admin never sets "insecure skip verify".
* Lifecycle: validate the new generation (parse, chain, key match, SAN covers the name AdGuard uses, expiry margin) → stage → `unbound-checkconf` → atomic publish → reload → verify a DoT handshake with certificate validation → on failure restore the previous generation. Expiry is reported (warning at a configurable margin); a renewal race is handled by generation numbers as in `certstore`. The `certificates` role lock (R5 activation) is **not** lifted by this proposal; until it is, `dot.enabled` with `kind: store` is a blocked prerequisite and the DoT step is shipped as the last, separately approved checkpoint.
* DoT listens on loopback only in R6.3. A DoT listener on a non-loopback address would be an externally reachable service and would fall under the encrypted-DNS activation gate; it is out of scope.

### 8.1 Where a future managed external certificate receiver fits (not implemented in R6.3)

As a **certificate source** behind the same abstraction: `cert_source: { kind: "receiver" | "store" | "managed-receiver", name }`. A future managed receiver would deliver validated generations into `certstore` (same untrusted-candidate rules, generations, last known good), and every consumer (DoH gateway, AdGuard Home, Unbound DoT, management listeners) subscribes to the store through a publish hook rather than reading a path. R6.3 only defines the `cert_source` field and consumes `kind: store`; no receiver code, no SSH authorisation changes, no new trust root.

## 9. AdGuard Home upstream integration (optional)

* `adguard_upstream.mode`: `off` (default), `add`, `replace`. Today upstreams live in the manager's `Upstream` model and per-server AdGuard config; the managed entry is tagged (a marker comment/identity in the manager record) so it can be found and removed exactly.
* `add` appends `127.0.0.1:5335` (and the IPv6 form if wanted) to the server's upstreams with a preview; `replace` is allowed only with an explicit confirmation stored in the spec, shows the full before/after list, and records the previous list for rollback. Existing operator upstreams are never edited silently; on withdrawal the previous list is restored.
* Ordering and readiness: AdGuard upstream is configured only after Unbound reports `ready` (health check passed); if Unbound later fails, the manager reports it and **does not** silently change AdGuard Home's upstreams (failover policy is an explicit operator setting, not implied). For TEST-DNS adoption, upstream mode stays `off` unless the operator chooses otherwise after the preview.

## 10. Transactions, rollback, persistence

* **Apply:** stage into `/var/lib/adguard-admin-agent/unbound/stage/`; `unbound-checkconf` on the **full effective candidate** (for managed installs the agent assembles a staged tree; for adopted ones the staged fragment is checked together with the unmanaged files **[verify in C0 how to check a candidate without placing it in the live include path]**); fail closed on any non-zero exit or warning classes we choose to refuse; atomic rename; keep the previous file as last known good (`lkg`, with hash) on disk; reload; ten-second verification (sockets listening, DNSSEC `ad` check, no `unbound-control status` error); on failure restore LKG, reload, re-verify, report `rolled_back` with the reason. A failed candidate is never recorded as applied; the deterministic-failure hold of `roles.Manager` applies.
* **Reload vs restart:** option changes classified in the schema (reloadable / needs restart). Managed installs may restart as part of apply (state `restarting`); adopted ones never without the explicit action.
* **Persistence:** unit enabled (`systemctl enable`) for managed installs only; agent restart changes nothing about Unbound (not a child of the agent); after reboot the agent re-verifies before reporting ready; applied state is read from the file hash plus live probe, never from a memory flag.
* **Withdrawal:** `release` (stop managing, keep running), `remove-config` (delete the fragment, reload), `uninstall` (managed installs only, typed confirmation, backup first).
* **Updates:** operator-controlled. `check-updates` runs `apt-get update` only when asked and reports installed vs candidate versions and whether the candidate is a security update; `update` upgrades only the `unbound` packages (exact version shown in the confirmation, `--only-upgrade`, no general upgrade), then validate → reload/restart → verify → rollback to the previous package version **[verify availability of the previous version for apt downgrade; otherwise rollback is config-only and stated honestly]**. No unattended upgrades are enabled or disabled by AdGuard Admin; their presence is reported.

## 11. Health, statistics, logs

* Health: process and sockets, DNSSEC `ad` check, optional configured test query, cache hit ratio and error rates from `unbound-control stats_noreset` (control socket `/run/unbound.ctl`, unix, root-only; no TCP control port, no extra keys to manage), config hash vs applied hash, certificate expiry. A successful transport/response is reported as exactly that (same semantics statement as the DoH probe: a response is not proof of correct resolution beyond what the check verifies).
* Statistics: counters stored like other metrics (`MetricSample`), charted in a compact card; query logging is **off** by default (`log_queries: false`) because it records client activity; enabling it shows a privacy notice.
* Logs: `journalctl -u unbound` tail (bounded lines, secrets-free) fetched through an agent action, never streamed unauthenticated; the agent redacts nothing it does not need to, but never returns files from `/etc/unbound` other than the managed fragment and reports.

## 12. Isolation and security properties (must hold, each with a test)

1. Disabled by default; no `unbound` role in any existing token or host. 2. Dedicated load balancers get no Unbound unless `allow_unbound_on_lb` and a confirmation. 3. Listen addresses loopback-only in R6.3, `access-control` default refuse; Decode rejects anything else. 4. Port 53 is never bound by Unbound; AdGuard Home keeps it. 5. AdGuard Home, encrypted DNS, IPVS, management access, certificate management and zone isolation behave byte-for-byte as before when the role is off (no change to their specs, hashes or listeners; regression suites unchanged). 6. Existing security gates unchanged: the encrypted-DNS activation lock, script security, strict decoding, the ten-second verification window, last known good, false-convergence protection, capability gating. 7. No TLS verification is ever disabled. 8. Secrets: no private keys in specs, logs, status or the backup manifests (only paths and fingerprints); backups encrypted. 9. The manager image and its Trivy gate are not affected (Unbound is installed on managed hosts, not in the image); host-side CVE exposure is reported as installed-vs-candidate version, and the proposal does not claim host scanning.

## 13. Frontend structure (wireframes only; no screenshots exist yet)

Placement: a new **Resolver (Unbound)** tab in Server details (agent-managed servers only), a step in **Provision** (optional, off), progress in Active operations, and a status chip in Hosts. All texts through `nl.js` with a new header "R6.3 Unbound"; both themes via existing tokens; layouts collapse to one column under 720 px.

```
Provision, step "Resolver"                          Server > Resolver (managed)
+------------------------------------------+        +--------------------------------------------------------+
| [ ] Install a local validating resolver  |        | Unbound 1.xx.x   ● Ready   Applied a1b2c3  LKG a1b2c3  |
|     (Unbound, loopback only)             |        | [Check updates] [Restart*] [Release]  *managed only    |
|  Port        [5335]   Threads [2]        |        +--------------------------------------------------------+
|  Cache       [Balanced v]  Prefetch [x]  |        | Health: sockets 127.0.0.1:5335 ✓  [::1]:5335 ✓          |
|  Privacy     [Standard v] Logging [Off v]|        |         DNSSEC (ad flag) ✓   Cert: n/a                 |
|  [ ] Local DoT 8535 (needs a certificate)|        | Stats: 12.4k q  hit 71%  servfail 0.3%   [mini chart]  |
|  [ ] Use as AdGuard upstream  (add v)    |        +--------------------------------------------------------+
|  This host is a load balancer: not offered|       | Settings (Basic | Advanced | DoT | Upstream)   [Preview]|
+------------------------------------------+        |  ... form grouped as in the schema, inline validation  |
                                                    +--------------------------------------------------------+
Adoption wizard (existing Unbound)                  | Logs (last 200 lines)   [Refresh] [Download]            |
 1 Discover -> report: version, files+owner, ports, +--------------------------------------------------------+
   certs (expiry), conflicts, AdGuard upstreams     Mobile: cards stack; Settings becomes an accordion; the
 2 Preview  -> fragment, per-option diff, reload vs  Preview diff scrolls horizontally inside its own box.
   restart, what is NOT touched
 3 Backup   -> verified archive ref (required)
 4 Adopt    -> typed confirmation; [Restart now] is a separate button
```

## 14. Tests

* **Unit (Go/Python):** strict Decode (every rejected field, loopback rule, port clashes, LB gating), deterministic rendering/hashing, transaction state machine with injected failures, capability gating and field stripping, schema parity between manager and agent decoder (the existing `agent_decode` boundary pattern), Query-free manager API tests, nl.js completeness, Vue e2e for provisioning step, settings, preview, adoption wizard, light/dark, desktop/mobile.
* **Real Unbound (CI, like the real AdGuard job; no Internet dependency):** a `realunbound` job installs pinned distro Unbound packages (Debian 13 and Ubuntu 24.04 containers/runner, versions pinned and printed **[verify]**), runs the role against them: checkconf failure refuses before write; apply/reload/rollback with an injected bad option; `policy-rc.d` start suppression; both loopback families answer; DNSSEC with a local signed test zone (generated with ldns tools, test trust anchor, Unbound or NSD as local authoritative) proves validate-ok (`ad`), bogus → SERVFAIL, root hints/anchor files used; extended statistics parse; DoT with a test CA proves handshake validation and rollback of a bad certificate; reload-vs-restart classification per option; adoption against a fixture "manual" install (discovery output exact, preview diff, conflict reporting, fragment adopt leaves operator files byte-identical, release); update path with a held-back version.
* **Regression:** the 2,081 baseline must not shrink and no historical test may be weakened; any modified historical test is disclosed as in R6.2.7.
* **Live acceptance:** (a) **fresh install** on a new Debian 13 or Ubuntu 24.04 VM, provisioned entirely from the manager with AdGuard Home + Unbound (steps, expected `ss`/`dig +dnssec`/`unbound-control` output, reboot persistence, withdrawal, rollback with an injected bad option); (b) **existing install** on TEST-DNS: discovery only (nothing changes: hashes, `MainPID`, `ActiveEnterTimestamp` identical), preview, backup, observe, then fragment adoption in a separate approved step; evidence classes as before.

## 15. Incremental checkpoints (each CI-qualified; live steps only after review)

* **C0 spikes (document only, real Unbound):** package start behaviour and `policy-rc.d`; duplicate-option behaviour of `unbound-checkconf` and per-option reload/restart classes; checking a candidate without placing it live; trust-anchor/root-hints paths on both distros; reload of a changed DoT certificate; downgrade availability; supported distro/version matrix. Output: a findings file that amends this proposal.
* **C1 agent role, fresh managed install, loopback plain DNS, transactions/rollback, restart and reboot behaviour, status; capability and decoder parity.**
* **C2 manager model/API/provisioning token, sync, audit, Active operations progress, minimal UI.**
* **C3 health, DNSSEC check, statistics, logs, full UI (Dutch/English, themes, mobile).**
* **C4 discovery, preview, backup, observe and fragment adoption (no certificate or upstream change).**
* **C5 AdGuard upstream integration (add/replace/restore).**
* **C6 DoT + certificate sources (depends on the certificate-activation decision above; may be deferred).**
* **C7 operator-controlled updates, release/remove/uninstall.**
* **C8 qualification, docs, fresh-install and existing-install live acceptance checklists.**

Budget: one CI push per checkpoint, as in R6.2.x.

## 16. Risks

Distro package behaviour differs (service auto-start, resolvconf hooks, systemd-resolved); duplicate/ordering semantics of Unbound options inside includes; adoption previews can be wrong for exotic configs (mitigated: observe level, conflicts never auto-resolved); DoT trust model needs an operator decision; an unmanaged unattended-upgrade can change Unbound under us (reported, not blocked); `apt` needs network from the host (a limitation stated in the UI); host-side CVE status of Unbound is not covered by the manager image's scan.

## 17. Decisions requested from the operator

1. Confirm loopback-only scope for R6.3 (non-loopback resolver excluded). 2. Adoption levels: observe + fragment only (no full takeover). 3. Root hints and trust anchor from distro packages only (no agent download). 4. DoT trust model A (private CA, AdGuard-only trust) or B (existing certificate and loopback-resolving name), and whether C6 waits for the `certificates` role lock to be lifted. 5. `adguard_upstream` default `off`, with `add`/`replace` as explicit actions. 6. Supported distributions (proposed: Debian 12/13, Ubuntu 22.04/24.04). 7. Update policy: operator-triggered only. 8. Whether the two preparatory items (plan for the R6.2.6 gaps and B2, `encrypted-dns-next-acceptance-plan.md`) run before C0 or in parallel.

## 18. Explicit statements

No implementation was started. R6.2.7 stays qualified and unchanged; the 2,081-test baseline, all ten production blockers, the readiness-semantics and multi-director upgrade limitations remain open; no merge, deployment or production activation; `main` unchanged.

## 19. Amendment (16 December 2026): operator decisions and C0 findings

**Operator decisions on section 17 (approval in principle, C0 only authorised):** (1) loopback-only Unbound, no externally reachable recursive resolver; (2) observe-only and managed-fragment adoption, no full takeover; (3) distribution root hints and trust-anchor bootstrap, RFC 5011 maintenance preserved, no frozen anchors, no independent downloader in the agent; (4) DoT trust model B (existing certificates, certificate-validated local hostname resolution), no new private CA, C6 respects the `certificates` activation lock and may be deferred, plain DNS on 5335 must not depend on C6; (5) AdGuard upstream integration off by default, add/replace only on explicit operator action; (6) support matrix Debian 12/13 and Ubuntu 22.04/24.04 subject to real verification; (7) operator-triggered updates only, existing OS update policies preserved and reported; (8) C0 may run in parallel with preparation for the remaining acceptance tests, in isolated environments, without simultaneous mutation of live TEST hosts.

**Safeguards adopted as requirements:** package installation never exposes Unbound on port 53 or a non-loopback interface; `/etc/resolv.conf`, systemd-resolved and any existing `policy-rc.d` are preserved; locks, interrupted installs and resolver conflicts are handled safely; no silent disabling of resolver services; adoption discovery is read-only, approval is bound to the discovered configuration hash and exact preview, stale previews are refused, unmanaged files stay byte-identical, options that would need edits to unmanaged files are refused, private keys are never read or exported; no automatic restart or certificate replacement of adopted installs; configuration validity, process readiness, recursive resolution and DNSSEC validation are reported separately and an unverified Unbound is never marked ready for upstream integration; AdGuard to Unbound to AdGuard loops are detected; upstream restoration preserves later operator edits; the system hosts file, trust store and global DNS settings are never edited silently; no general distribution upgrades; package rollback is not advertised as guaranteed. Standalone Unbound on a load balancer without a server record is **deferred**.

**C0 outcome:** see `encrypted-dns-r63-c0-findings.md`. Changes to this proposal: the install package set must include `unbound-anchor` and `dns-root-data`; unpack-then-configure is the preferred start-suppression method; a managed fragment cannot remove operator interfaces, so effective interfaces are verified after staging; DoT is a separate step with full certificate/key/name/readability/AppArmor pre-validation; listener changes need a restart verified with `ss`; package rollback is conditional. The revised C1 plan is section 12 of the findings document and awaits operator approval.
