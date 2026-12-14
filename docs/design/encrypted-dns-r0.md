# Encrypted DNS release roadmap: R0 checkpoint (known findings)

Scope: the four R0 items of `encrypted-dns-release-roadmap.md`. Encrypted services stay refused; strict configuration validation, script security, last-known-good rollback, drain
preservation and the ten-second verification window are unchanged. `main` stays at `7f965a56`.

## 1. Fresh AdGuard Home provisioning on web port 3000 — corrected in the agent

**Symptom (operator):** fresh provisioning with web port 3000 failed; web port 80 worked.

**Live evidence (operator, CLEAN-DNS journal):** `starting plain server server=plain addr=0.0.0.0:3000`, then repeated `request_uri=/control/install/configure status=400 err="checking address 127.0.0.1:3000: listen tcp 127.0.0.1:3000: bind: address already in use"`. After the web port was changed to 80, the *same* AdGuard Home process (PID 2238) started TCP/UDP 53 and answered DNS. This **confirms the bind conflict** and strongly supports the diagnosis below. It does **not** establish that the R0 correction works live: that fix was never run on a host (release blocker B5, see the scripted check in `live-test/r1-acceptance.sh`).

**Cause (from the source, now consistent with the journal above):**
1. A fresh AdGuard Home serves its first-run wizard on `0.0.0.0:3000`.
2. The agent posted the spec's web address to the wizard: `web.ip = web_bind`, `web.port = web_port`. The default spec is `127.0.0.1:3000` (the web UI is not exposed).
3. To my understanding of AdGuard Home's install handler (not verified against its source in this environment), it accepts the wizard's address without a check only when it equals the address it already listens on. Otherwise it first verifies that the new address can be bound. `127.0.0.1:3000` cannot be bound while the wildcard listener
   `0.0.0.0:3000` holds the port, so the wizard refuses (HTTP 4xx, "port … is not available") and the agent reports *first-run configuration rejected*.
4. Any other web port passes the check, which is why port 80 worked. Web port 3000 with `expose_web_ui = true` (`0.0.0.0:3000`) also passes.
Both fresh-install paths were affected: bare metal and docker host-network. The docker bridge path always sends `0.0.0.0:3000` inside the container and was not.

**Correction (`agent/internal/roles/adguard`):** when the spec's web port equals the wizard's port, the wizard is given the wizard's own address (`0.0.0.0:<port>`). The bind fix that already followed every wizard run
(`sameBinds`, stop, `aghyaml.ApplyFile`, start) then moves `http.address` to the spec's address, so the end state is unchanged; for a bare install the web UI is on the wildcard address only for the seconds between the wizard and that
restart (it is already on the wildcard address while the wizard runs). Every other port still sends the spec's address as before. The bare first run was moved into `bareFirstRun` so it can be tested without systemd, and it now uses the configurable `WizardBase`.
Existing, configured hosts are not affected: the wizard branch is not entered when the instance is already configured (TEST-DNS migration is unchanged).

**Tests:** `TestWizardBodyKeepsTheSpecAddressOffTheWizardPort` (table: 3000 with loopback and wildcard, 80, 8080); `TestFreshHostNetworkOnTheWizardPortWithLoopbackBindConverges` and
`TestBareFirstRunOnTheWizardPortSendsTheWizardAddress`, which run against a mock that **refuses** a non-wildcard address on the wizard port exactly as described (the old behaviour fails them). One existing assertion changed intentionally:
`TestHostNetworkConvergeRunsWizardWithRealBindsAndFixesYAML` expected the wizard to receive `127.0.0.1` on the shared test port; it now expects `0.0.0.0` (that mock's port is the wizard's port) and still asserts that the yaml ends at `127.0.0.1`.

**Not live-verified.** The next fresh provisioning on port 3000 is the verification; until then port 80 remains the documented workaround. If the live failure text differs from the diagnosis above, this item reopens.

## 2. IPVS "synchronization daemon already running" warning on reload — Keepalived behaviour, no agent correction

Exact text (operator journal): `IPVS cmd IP_VS_SO_SET_STARTDAEMON(1163) error: Daemon has already run(17)`.

- The agent never starts or stops the IPVS sync daemon. It renders `lvs_sync_daemon <iface> <name> id <router_id>` in `global_defs` and reloads with `ExecReload=/bin/kill -HUP $MAINPID`.
- On SIGHUP Keepalived re-reads its configuration and re-runs its sync daemon setup; the kernel daemon is already running from the first start, so the kernel/ipvs library answers "already running" and Keepalived logs it. The message is Keepalived's own log text.
- The agent already treats `global_defs` as restart-class (`classify`), so a reload only happens when `global_defs` is identical: the sync daemon configuration did not change.
- Observed effects (operator): zero DNS failures, preserved TCP connections and counters, one reload and no restart (T04). Nothing indicates harm.
- **No code change.** Suppressing or hiding the line, or restarting instead, would remove information or cause the VIP interruption the reload exists to avoid.
- **Verification added to the R1 live recovery tests** (scripted, not a new manual programme): before and after a reload record `ipvsadm -Ln --daemon` (daemon role, syncid, interface) and `sysctl net.ipv4.vs.backup_only`; they must be identical. A difference reopens this item.
- Open point for the multi-director lab (R6): confirm the master/backup daemon follow VRRP state after a reload on a *standby*, which T04 on a single director cannot show.

## 3. IPv6 VRRP link-local warning — documented, no rendering change

- The IPv6 instance has a global/unique-local first VIP (`2a02:…::165/64`). Keepalived warns that the first VIP of an IPv6 instance is expected to be link-local (RFC 5798 style). The operator observed no functional effect; dual-stack failover addresses worked.
- The correction (a link-local VIP in `virtual_ipaddress`, or an alternative per Keepalived's IPv6 options) changes the set of addresses a director owns, the golden files for every IPv6 configuration, and the failover behaviour on the segment. It cannot be validated here (no IPv6 stack in the sandbox) and live recovery is not qualified.
- **Decision: documented and accepted for the first release, with a gate:** the warning must stay non-fatal under `--config-test` (exit 0) on the supported Keepalived versions (2.3.x on Ubuntu 26.04 verified live). If a supported Keepalived turns it into an error, the correction becomes a blocker. Exact warning text (operator journal): `(adguard_admin6_165) the first IPv6 VIP address should be link local`.
- Existing goldens already record this rendering (`golden_test.go` notes the global first IPv6 VIP on purpose); no test changes.

## 4. Development manager network isolation (release blocker B8)

Facts as reported are in `encrypted-dns-phase4b-closure.md`, finding 5. What can and cannot be claimed:
- **Cannot claim:** that no production agent was ever contacted, or that the container was isolated. Isolation rules were removed; the effective reachability was never tested.
- **What limits the exposure by design:** a manager only calls agents recorded in its **own** database, and a production agent accepts only certificates from its own CA. The dev manager contains **four** provisioned hosts, not two: TEST-LB `10.0.1.170`, TEST-DNS `10.0.1.175`, CLEAN-LB `10.0.1.180` and CLEAN-DNS `10.0.1.185` (operator). The isolation allow-list, the probes and the audit must cover all four. That is a mechanism, not evidence.
- **Evidence to collect (read-only, no change to the production manager or NPMplus):**
  1. dev manager: list of all Agents/Servers/Hosts in its database (expected: exactly the four above); `docker logs aa-dev-manager` for every outbound target address/port over the whole run;
  2. KMS: conntrack or flow logs for the source `172.22.0.0/16` if retained; otherwise state that none exist;
  3. production agents (read-only journal query on the few agents reachable from KMS): TLS handshake rejections or connection attempts from `10.0.10.30` for the run window;
  4. the journals of all four dev agents: only the dev manager connected.
  If any item cannot be produced, the report says so; the claim stays "not verified".
- **Re-establishing isolation before any further live run** (to be done by the operator on KMS; I did not run or change anything): rules only in Docker's `DOCKER-USER` chain, in this order, scoped to the bridge subnet: (1) accept `ESTABLISHED,RELATED`; (2) accept TCP from `10.0.10.115` to `172.22.0.0/16` port 8082 (NPMplus to the published port); (3) accept from the container to the four agents' `:8443` and the resolver/registry it needs; (4) drop everything else from or to `172.22.0.0/16`.
  The earlier ruleset blocked the web UI; the likely cause is a missing rule (1) or (2), since published-port traffic is forwarded to the container and replies must be allowed — unconfirmed. The script must be idempotent, tested with `iptables -C`, reversible, and followed by **negative probes from inside the container** to a production agent address and to the internet (must fail) and positive probes to the TEST agents and from NPMplus (must succeed). Record the probe output.
- Until this is done and recorded, any live run against the dev manager is **not isolation-verified**.

## 5. Document corrections

`encrypted-dns-phase4b-closure.md` now uses the operator's test mapping (T01 passed; T02 incomplete evidence; T03 passed; T04 functional pass; T05 partial; T06 waived; T07–T17 not executed), "Artifact under test", and the isolation facts above.
`encrypted-dns-release-roadmap.md` records the operator decisions (live recovery minimum, DoH on backends, DoQ resets, order) and the R0 outcome.

## 6. Artifact and CI

| | |
|---|---|
| R0 agent commit (agent version) | `e8042baac5e8eb3954a20d1773070fb1e4cf833a` (changes only `agent/internal/roles/adguard` and `agent/README.md`) |
| CI run | `49345760831`, six jobs green; image run `49345760648`, green |
| Image digest | `ghcr.io/westridaz/aa@sha256:a39c2caf2715b19bfefaa9759737e3f5ed7308092633429f79cb2dfb80889701` (from the image job log; step A1 of the procedure re-verifies it from the registry) |
| Regression accounting | backend 790 passed; Go 288 `--- PASS`, 0 FAIL, 0 SKIP = 285 previous + 3 new; combined **1,078**. The 1,075 earlier events are all still present; one existing assertion was intentionally changed (section 1) |
| Live-tested artifact | still `ca4115d578bf47cbbd78a0239878cf9942e1ba37` (Phase 4A.1). The R0 artifact above has **not** been run on any server |


## 7. DOCKER-USER rules must match what Docker has already translated (R1 correction)

`DOCKER-USER` is evaluated in `FORWARD`, **after** destination NAT. A packet for the published port `10.0.10.30:8082` is therefore seen with the **container address and container port**, so a rule that matches `8082` as a destination port, or the host address, never matches and the default drop blocks the web UI. This is the most likely reason the earlier `AA-DNS-DEV` ruleset blocked access (still unconfirmed). Consequences for the ruleset:
- inspect the real mapping first (`docker port aa-dev-manager`, `docker inspect`), match `-d <container IP> --dport <container port>` and, if used, `-m conntrack --ctorigdstport 8082`;
- IPv6: check `ip6tables -S DOCKER-USER`, the network's IPv6 setting and any `[::]:8082` published binding; a v4-only drop leaves a v6 path open;
- `ESTABLISHED,RELATED` first, in both directions; replies from the container to NPMplus are forwarded traffic too;
- dependencies the container really uses (DNS resolver, registry for updates) are explicit allow rules or are consciously denied.

`live-test/dev-isolation-inspect.sh` is **read-only** (no rule is added, changed or removed; it never touches the production manager, NPMplus or the live KMS firewall). It prints the mapping, the relevant chains, and a generated *proposed* ruleset for review. `live-test/r1-acceptance.sh isolation` runs the negative and positive probes **after the operator applies** a reviewed ruleset. Neither has been executed.
