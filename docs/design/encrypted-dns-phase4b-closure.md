# Encrypted DNS load balancing: Phase 4B closure (operator-approved exceptions)

Status: **closed with waivers. Phase 4B is NOT fully qualified.** Phase 4B live acceptance stops here; the manual programme is not
expanded. Everything below is recorded as reported by the operator from live runs; I did not run or reproduce any of it.

Artifact under test: agent `ca4115d578bf47cbbd78a0239878cf9942e1ba37`, image
`ghcr.io/westridaz/aa@sha256:4e3cbaa5db0e841bbdf77e3aec4d470cc3cddc1d253979a65a7b26c62572e582` (see `encrypted-dns-phase4b-live-test-procedure.md`, 0.1, 9.6).
`main` is unchanged at `7f965a56673b7b967e66d7383a2ede9c54f8d722`. No encrypted service was activated; the encrypted-service refusal is untouched.

## 1. What the live runs demonstrated

Environment: Ubuntu 26.04.1 LTS (amd64), Keepalived 2.3.4, Linux IPVS, dual-stack (IPv4 and IPv6) TEST-LB, TEST-DNS backend.

| Area | Result reported by the operator |
|---|---|
| Automatic installation (T02) | Agent installed and configured Keepalived/ipvsadm automatically and the backend worked: **demonstrated; formal transaction and continuous isolation evidence incomplete** |
| Dual-stack DNS load balancing | IPv4 and IPv6 DNS through the VIPs: **succeeded** |
| Configuration validation | `keepalived --config-test` gate exercised live, including the unicast defect that led to Phase 4A.1: **succeeded after the fix** |
| Identical reconciliation | Re-applying an identical configuration made no change: **succeeded** |
| Live scheduler reloads | Reload-class changes applied without restart: **succeeded** |
| Persistent TCP connections | Established TCP connections survived the reloads: **succeeded** |
| IPVS counters | Counters were preserved across the reloads: **succeeded** |
| DNS query failures during the tested reloads | **Zero observed** |

## 2. Status of the programme (operator-corrected mapping)

| Test | Status |
|---|---|
| T01 | **Passed** |
| T02 | Automatic installation and backend functionality demonstrated. **Formal transaction evidence and continuous isolation evidence remain incomplete** (not a clean pass) |
| T03 | **Passed**: 130-second observation, unchanged Keepalived PID, preserved IPVS counters, zero reported DNS failures, structured transaction result `unchanged` |
| T04 | **Functional pass**: 7,656 successful DNS queries, zero failures, one reload, zero restarts, both persistent TCP connections preserved, both VIPs retained, IPVS counters preserved, matching active and last-known-good checksums. The original structured `verified` / `reload` transaction evidence was **not captured** |
| T05 | **Partially tested**: one measured reload of about 64.7 ms. The remaining 14 measurements are **waived** |
| T06 | **Waived** |
| T07–T17 | **Not executed** |

Nothing in T06–T17 may be cited as live evidence in release notes. The unexecuted set includes live rollback, recovery after failure, verification timeouts, drains, agent restart and host reboot, durable last-known-good, and the return-to-stable procedure. Phase 4B is **not** fully qualified.

## 3. Outstanding findings (R0 status in each item)

1. **Fresh AdGuard Home provisioning fails with web port 3000.** Workaround verified live: web port 80. **R0 status: corrected in the agent, not yet live-verified.** Probable cause from the source and AdGuard's documented first-run behaviour (the live journal line was not available to me, so this is not confirmed): the wizard listens on `0.0.0.0:3000`; the agent asked it for `127.0.0.1:3000` (the default, expose-web-UI off); AdGuard cannot bind the new address while the wildcard listener holds the port and refuses ("port is not available"). Any other port is unaffected. See `encrypted-dns-r0.md`.
2. **IPv6 link-local VRRP warning.** Keepalived warns about the IPv6 VRRP instance (the first VIP is global, not link-local). **R0 decision: documented, not changed** (`encrypted-dns-r0.md`).
3. **"IPVS synchronization daemon already running" warning during reload.** **R0 finding: emitted by Keepalived itself on SIGHUP, not by the agent; no agent correction is possible or needed.** Observed effects were nil. Verification added to the R1 live recovery tests (`encrypted-dns-r0.md`).
4. **Incomplete live transaction evidence.** The Phase 4A safe-apply transaction (candidate, config-test, atomic replace, reload/restart, IPVS runtime verification, last-known-good) was exercised on its happy path only. The recorded journal/status evidence for the transaction is incomplete; automated tests remain the evidence for the other paths.
5. **Development manager network isolation deviation (release blocker B8).** The dev manager ran on KMS at `10.0.10.30:8082`, container `aa-dev-manager`, on a separate Docker bridge `br-aa-dns-dev` (172.22.0.0/16), hostname `aa-dns-dev.fournine.cloud` behind NPMplus `10.0.10.115`, with its own database, CA, credentials and volume; automatic agent updates and pruning were disabled. Custom iptables rules (chain `AA-DNS-DEV`) were installed first but blocked access to the dev web interface; **at the operator's request they were removed and the firewall script disabled.** Therefore **strict inbound and outbound isolation was not established, and the effective reachability of the dev container was not exhaustively tested.** The positive and negative mTLS tests passed, but mTLS is not network isolation. **It must not be claimed that production agents were never contacted** without audit and log evidence. Resolution plan (no change to the production manager or NPMplus): `encrypted-dns-r0.md`, section 4.
6. **Live rollback and recovery scenarios remain unqualified.** Rollback after a failed apply, recovery after agent restart/host reboot, and verification-timeout behaviour were never exercised live. They are covered only by mocked tests, which do not prove live behaviour.

## 4. Operator-approved exceptions and what they cost

| Waiver | Accepted risk | Compensation required before a release candidate |
|---|---|---|
| T06–T17 not run | Unknown live behaviour of failure paths | Automated fault-injection tests for rollback, recovery and verification timeout; release notes state they are not live-qualified |
| Dev isolation deviation | The dev container could reach whatever the KMS host could; mTLS only limits who is *served*, not who is *contacted* | Audit evidence per `encrypted-dns-r0.md` section 4; re-establish isolation before any further live run |
| Incomplete transaction evidence | Failure-path journal wording unobserved | Tests assert status fields; first release deployment is canary-only (single director) |

Unchanged on purpose: the **ten-second runtime verification window**, `enable_script_security`, strict config validation (non-zero exit is always a failure), the encrypted-service refusal, drains, rollback and capability negotiation. All 1,075 regression events (790 backend + 285 Go) stay in force.

## 5. Next work

Stop manual acceptance expansion. Continue with `encrypted-dns-release-roadmap.md`.
