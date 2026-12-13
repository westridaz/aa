# Phase 4A live TEST-LB acceptance procedure (NOT executed)

> Superseded for the real TEST environment by `encrypted-dns-phase4b-live-test-procedure.md`, which has the exact
> hosts, commands, fault injection and recovery steps. This file keeps the original outline.

Prepared for a separate, explicitly approved checkpoint. Run only on TEST load
balancers (an active/standby pair with real Keepalived and IPVS and a TEST
backend pair), never production. Record host, Keepalived version, kernel, agent
commit and timestamps for every step.

## Preconditions
- Agent built from the Phase 4A commit under test, installed on both TEST LBs.
- Dual-stack VIPs; at least two backends; a client host that can send DNS to the
  VIPs over IPv4 and IPv6 and capture results.
- `main` unchanged; encrypted services not enabled.

## Steps
1. **Config-test support.** `keepalived --version`; run
   `keepalived --use-file=<current conf> --config-test` and with a deliberately
   broken copy. Record exit codes and output. Pass: exit 0 for good, non-zero
   with a readable message for bad. If unsupported, the agent must refuse
   changes (expected, verify it does).
2. **Baseline.** Start continuous dual-stack UDP and TCP DNS queries (e.g. 50
   qps each, 10 min runs) and log failures with timestamps. Save `ipvsadm -Ln
   --stats`, `ipvsadm -Lnc | wc -l`, `ip -br a` (VIP ownership) on both nodes.
3. **Service-only reload.** Change the scheduler. Pass: exactly one
   `systemctl reload`, no restart (`systemctl show -p NRestarts,ActiveEnterTimestamp`
   unchanged), zero failed queries, VIP owner unchanged, counters not reset,
   established connections (long TCP session) survive.
4. **Membership reload.** Remove then re-add a backend. Same checks; the removed
   backend leaves the table and receives no new traffic.
5. **Drain preservation.** Drain a backend, repeat steps 3 and 4, and a rollback
   (step 8). Pass: weight stays 0 throughout; record any momentary non-zero
   weight (this decides whether a reload resets drains).
6. **Explicit restart.** Change VRRP priority on the standby only. Pass: one
   restart on that node, the master keeps the VIPs, no promotion of the standby.
   Never restart the master during client traffic unless the window is accepted.
7. **Invalid config rejection.** Push a spec the renderer accepts but
   `--config-test` rejects (hand-edited candidate hook in a TEST build, or an
   invalid value). Pass: active file byte-identical, no reload/restart, status
   `rejected`, one validation per backoff window.
8. **Failed application recovery.** Force a failed reload (e.g. make
   `systemctl reload` fail with a TEST drop-in) and a failed verification
   (block a backend address). Pass: file restored, service healthy, status
   `rolled_back`, traffic unaffected.
9. **Rollback failure.** On a throwaway node only, break both reload and restart.
   Pass: status `rollback_failed`, critical error visible in the manager, recovery
   after the fault is removed.
10. **Agent restart mid-transaction.** `kill -9` the agent at each journal phase
    (use a slow `ExecStartPre` shim or `SIGSTOP` the agent during validation or
    after reload). Pass: next start recovers to the last known good, journal and
    `.candidate-*` files cleaned up.
11. **Host reboot.** Reboot with a pending journal and with a clean state. Pass:
    Keepalived starts from the last known good, VIPs return to the correct
    owner, the agent reconverges.
12. **Traffic summary.** Total failed queries per step, per family; IPVS counters
    before/after; existing connections before/after.

## Pass criteria
No client-visible failures during reload-class changes beyond the documented
VRRP tolerance, no unrequested restarts, every rejected/failed change leaves the
active file byte-identical, all unproven assumptions in the design doc are
confirmed or turned into issues.

## Isolated CI integration
A privileged container job with real Keepalived and IPVS in a network namespace
is feasible (`--cap-add NET_ADMIN`, `ip_vs` loaded on the runner) but depends on
the GitHub runner kernel exposing `ip_vs`. It is not part of Phase 4A; it should
be evaluated at the live-qualification checkpoint, without touching real
infrastructure.
