# Encrypted DNS load balancing: Phase 4B closure (operator-approved exceptions)

Status: **closed with waivers. This is NOT a full qualification.** Phase 4B live acceptance stops here; the manual programme is not
expanded. Everything below is recorded as reported by the operator from live runs; I did not run or reproduce any of it.

Qualified artifact: agent `ca4115d578bf47cbbd78a0239878cf9942e1ba37`, image
`ghcr.io/westridaz/aa@sha256:4e3cbaa5db0e841bbdf77e3aec4d470cc3cddc1d253979a65a7b26c62572e582` (see `encrypted-dns-phase4b-live-test-procedure.md`, 0.1, 9.6).
`main` is unchanged at `7f965a56673b7b967e66d7383a2ede9c54f8d722`. No encrypted service was activated; the encrypted-service refusal is untouched.

## 1. What the live runs demonstrated

Environment: Ubuntu 26.04.1 LTS (amd64), Keepalived 2.3.4, Linux IPVS, dual-stack (IPv4 and IPv6) TEST-LB, TEST-DNS backend.

| Area | Result reported by the operator |
|---|---|
| Automatic installation | Agent installed and configured Keepalived/ipvsadm automatically: **succeeded** |
| Dual-stack DNS load balancing | IPv4 and IPv6 DNS through the VIPs: **succeeded** |
| Configuration validation | `keepalived --config-test` gate exercised live, including the unicast defect that led to Phase 4A.1: **succeeded after the fix** |
| Identical reconciliation | Re-applying an identical configuration made no change: **succeeded** |
| Live scheduler reloads | Reload-class changes applied without restart: **succeeded** |
| Persistent TCP connections | Established TCP connections survived the reloads: **succeeded** |
| IPVS counters | Counters were preserved across the reloads: **succeeded** |
| DNS query failures during the tested reloads | **Zero observed** |

My reading of the programme's test numbering (the operator should correct it if wrong): the installation evidence corresponds to T02, validation and identical
reconciliation to T01/T03, and the reload evidence to the first part of T05. The operator's closing statement, not this mapping, is authoritative.

## 2. Status of the programme

| Item | Status |
|---|---|
| Evidence in section 1 | **Passed** as reported |
| T05 (reload under continuous traffic) | **Partially tested**: the scheduler-reload scenario above only; its remaining measurements were **not executed** |
| T06–T17 | **Waived / not executed** by operator decision. Not "passed", not "failed": unknown |

Nothing in T06–T17 may be cited as live evidence in release notes. The set includes, among others, live rollback, recovery after failure, verification
timeouts, drains, agent restart and host reboot, durable last-known-good, and the return-to-stable procedure.

## 3. Outstanding findings (carried forward, none fixed here)

1. **Fresh AdGuard Home provisioning fails with web port 3000.** On a freshly provisioned host the agent's AdGuard Home setup does not complete when the web port is 3000.
   **Workaround verified live: web port 80.** Root cause not investigated in this checkpoint. Until fixed, document port 80 for fresh installs (the TEST-DNS migration already uses 80);
   the token/Server default of 3000 is therefore a known trap. Needs a root-cause analysis and a regression test.
2. **IPv6 link-local VRRP warning.** Keepalived warns about the IPv6 VRRP instance (link-local VIP handling). The optional link-local VIP correction was explicitly **not** implemented. Non-fatal as observed; risk is a future Keepalived version tightening it.
3. **"IPVS synchronization daemon already running" warning during reload.** Observed on reload. Not investigated; harmless as observed, but it must be understood before sync daemon behaviour is relied on for multi-director failover.
4. **Incomplete live transaction evidence.** The Phase 4A safe-apply transaction (candidate, config-test, atomic replace, reload/restart, IPVS runtime verification, last-known-good) was exercised on its happy path only. The recorded journal/status evidence for the transaction is incomplete; automated tests remain the evidence for the other paths.
5. **Development manager network isolation deviation.** The isolation rules of the procedure (2.3: dev manager reachable only through NPMplus, restricted inbound/outbound) were not fully applied as written. The exact deviation and what the dev manager could reach must be added by the operator; until recorded, treat the dev run as **not isolation-verified**.
6. **Live rollback and recovery scenarios remain unqualified.** Rollback after a failed apply, recovery after agent restart/host reboot, and verification-timeout behaviour were never exercised live. They are covered only by mocked tests, which do not prove live behaviour.

## 4. Operator-approved exceptions and what they cost

| Waiver | Accepted risk | Compensation required before a release candidate |
|---|---|---|
| T06–T17 not run | Unknown live behaviour of failure paths | Automated fault-injection tests for rollback, recovery and verification timeout; release notes state they are not live-qualified |
| Dev isolation deviation | A dev manager may have had reach beyond the TEST hosts | Operator records the deviation; confirm no production agent was contacted (agent logs / production manager audit) |
| Incomplete transaction evidence | Failure-path journal wording unobserved | Tests assert status fields; first release deployment is canary-only (single director) |

Unchanged on purpose: the **ten-second runtime verification window**, `enable_script_security`, strict config validation (non-zero exit is always a failure), the encrypted-service refusal, drains, rollback and capability negotiation. All 1,075 regression events (790 backend + 285 Go) stay in force.

## 5. Next work

Stop manual acceptance expansion. Continue with `encrypted-dns-release-roadmap.md`.
