# Encrypted DNS — Phase 4A: safe Keepalived configuration application

Branch `testing/encrypted-dns`, continuing from `d3c09ed`. `main` is unchanged
(`7f965a56`). Nothing here is merged, deployed or activated, and encrypted
services stay locked off (`encryptedKindsAvailable=false`, `ipvs.dot-probe.v1`
never advertised).

## What changed

Before, `Converge` wrote `keepalived.conf`, ran `systemctl enable --now` and
`systemctl restart`, then re-applied drains. A bad file broke the running
director and a restart happened on every change. Now the agent applies the
configuration as a transaction (`agent/internal/roles/keepalived/apply.go`,
classifier in `confmodel.go`).

## Transaction

1. Recover anything an earlier, interrupted run left behind.
2. Classify the rendered candidate against the active file.
3. Write the candidate to a private temp file (`.candidate-*`, mode 0600) in the
   same directory as the active file; copy mode and owner from the active file.
4. Validate: `keepalived --use-file=<candidate> --config-test` under
   `ValidateTimeout` (15 s). Validation is never skipped: a missing binary, a
   timeout, a permission failure or a keepalived too old to know the option all
   refuse the change, with a distinct message.
5. Journal `validated`; atomically rename the candidate over the active file
   (fsync file and directory); journal `replaced`.
6. Apply the class operation (below); journal `applied`.
7. Verify the runtime against the kernel, bounded by `VerifyTimeout` (10 s,
   polling every 500 ms).
8. Commit: the verified file becomes the last known good (`lkg.conf` + sha),
   journal removed.
9. Any failure after step 5 triggers rollback to the last known good, with the
   rollback itself verified.

State lives in `<state>/keepalived/`: `txn.json` (journal), `lkg.conf`,
`lkg.json`, `prev.conf` (previous active file when no LKG exists yet),
`failed.json` (retry memo). All 0600, all written temp+fsync+rename. A written
file is never treated as an applied configuration: only step 8 makes it the
last known good.

## Change classes

| Change | Class | Operation |
|---|---|---|
| Rendered text identical | identical | none (read-only verification; commits LKG only if it passes) |
| Identical but service stopped | start | `systemctl enable --now` |
| No active file | start | `systemctl enable --now` (no restart) |
| Only `virtual_server` blocks differ: scheduler, forwarding, health-check arguments, ports, protocols, real-server membership, weights | reload | `systemctl reload keepalived` |
| Anything outside `virtual_server` blocks: `vrrp_instance`, priority, auth, VIPs, track scripts, sync daemon, global definitions | restart | `systemctl restart keepalived` |
| Unbalanced braces, missing fields, unparseable active or candidate file | refused | nothing; active file untouched |

The restart list is deliberately conservative: anything not proven to be a
`virtual_server` change is a restart. There is no silent reload→restart
fallback when applying. The one place a restart can replace a reload is
rollback: if the reload that restores the last known good cannot be verified,
the agent escalates to a restart, logs it, and reports the outcome.

## Runtime verification

The service is active; `ipvsadm -Ln` shows every expected service (family,
protocol, port), scheduler, `Route` forwarding for direct routing, exact
real-server membership, and no stale services on our VIPs. Weights equal the
configured weight, or 0 for an unhealthy backend; an administratively drained
backend must be 0 (drains are re-applied on every poll, so a reload that resets
them does not fail the transaction). After a reload, a VIP the host owned
before must still be owned. Standby nodes are never promoted: the agent runs no
command that changes VRRP state.

Outcomes are reported distinctly in `config_transaction`: `verified`,
`unchanged`, `rejected` (candidate refused before touching anything),
`rolled_back`, `rollback_failed` (critical). `Converge` returns an error for
every one except `verified`/`unchanged`, so a failure is never reported as
convergence.

## Recovery, concurrency, storms

- **Crash recovery**: on the next converge after an agent restart, journal phase
  `validated` is dropped; `replaced`, `applied`, `rolling_back`,
  `rollback_failed` or an unreadable journal roll back to the last known good
  (or `prev.conf`); stale `.candidate-*` files are removed. A damaged LKG
  (sha mismatch) is not used as a rollback target.
- **Serialisation**: one mutex covers the whole converge (package install,
  modprobe, sysctl, config transaction) and `SetDrained`, so reconcile, updates
  and drains cannot interleave.
- **Obsolete completions** (`roles/manager.go`): if the desired spec changed
  while a converge ran, the finished result records the hash it applied but
  never marks the newer spec ready, and the loop is woken again.
- **Backoff**: a candidate that fails is remembered by sha; it is not
  re-validated or re-applied until a window passes (1 min, doubling to 15 min).
  A different spec is not held back. The failed config is not retried every
  30 s reconcile.

## Evidence and its limits

All Phase 4A tests run against `txnsim_test.go`, a deterministic fake of
systemctl, `keepalived --config-test` and `ipvsadm`. **This is mocked
service-manager evidence.** It proves the agent's decisions, ordering, file
handling and recovery. It does not prove how real Keepalived behaves. Unproven
assumptions, all to be settled by the live TEST acceptance
(`encrypted-dns-phase4a-live-acceptance.md`):

- `--config-test` exists and is faithful on the Keepalived versions deployed.
- `systemctl reload` (SIGHUP) preserves VRRP state, existing IPVS connections
  and counters, and applies asynchronously within `VerifyTimeout`.
- Whether a reload resets drained weights (the agent assumes it may).
- `ipvsadm -Ln` text parsing across versions and IPv6 formatting.

Other limitations: LXC hosts without `ip_vs` cannot be verified (identical
configs on a running service never turn into errors, but a real change fails
verification and rolls back); `--config-test` cannot see runtime-only failures
such as a missing interface; unicast peers and IPv6 link-local warnings are out
of scope; DoT ALPN compatibility with real AdGuard Home remains a future TEST
requirement.

## Release gates (carried forward, unchanged)

All previous gates remain open, plus: live TEST qualification of Phase 4A
(config-test and reload behaviour on real Keepalived/IPVS) is required before
any production agent update. DoH/DoQ probes, QUIC dependencies, artifact-based
agent versioning, resolver-readiness policy and encrypted-service activation
are not part of this phase.
