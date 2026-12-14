# Encrypted DNS release roadmap: R1 checkpoint (activation gates and failure-path automation)

Scope: roadmap item R1. **Encrypted services stay refused by the agent** (`encryptedKindsAvailable = false`); nothing here activates, deploys, merges or publishes anything. `main` stays at `7f965a56673b7b967e66d7383a2ede9c54f8d722`. Strict config validation, script security, the ten-second verification window, last-known-good rollback, interrupted-transaction recovery and drain preservation are unchanged.

## 1. What R1 adds

| # | Requirement | Where |
|---|---|---|
| 1 | Fresh capability verification across every enabled director before an encrypted service is sent | `backend/app/hosts.py` `_fresh_peers`, `capabilities.zone_blockers(require_fresh=True)`: each peer is asked **now** (`/v1/info`), the recorded poll is not trusted |
| 2 | Fail closed on unavailable, stale or incompatible capabilities | unreachable, non-fresh or incapable peer = blocker; no spec is pushed |
| 3 | Capability loss and downgrade without silently removing services | `capabilities.capability_loss`: an agent that reported applied services and now lacks the capability is reported in the zone error; the manager **never** pushes a reduced spec |
| 4 | An incompatible director cannot become VRRP MASTER with an incomplete service set | `chk_services` (section 2), enforced by keepalived itself |
| 5 | Applied-service state persists and is re-verified after agent restart or reboot | `lkg.json` records the services; `Status` reports them only if the active file equals the last known good **and** the kernel table matches right now (section 3) |
| 6 | No false convergence during failed application, recovery or rollback | identical-configuration branch now verifies the runtime (fail closed); a failed candidate's services are never recorded |
| 7 | Fault-injection coverage | `agent/internal/roles/keepalived/r1_test.go`, `backend/tests/test_r1_gates.py` |
| 8 | Drain preservation on every failure and recovery path | `TestDrainsSurviveEveryFailureAndRecoveryPathOfAnEncryptedZone` plus the existing drain tests |
| 9 | Plain DNS zones unchanged | legacy and plain explicit zones render **byte-identical** files (only the encrypted golden changed, +15 lines); manager keeps using recorded peer info for non-encrypted specs |

## 2. The older or downgraded agent problem

A new agent's own checks cannot protect against an older binary: the older binary does not run them. So the guarantee is placed in the **configuration keepalived runs**:
- a zone with an enabled encrypted service (dot, doh, doq) renders `vrrp_script chk_services` (`script "<agent> verify-services"`, interval 2, timeout 5, fall 2, rise 2, `weight -200`) tracked by both the IPv4 and IPv6 VRRP instances, plus a header `# adguard-admin-requires: ipvs.dot-probe.v1 ipvs.services.v1`;
- `verify-services` reads the **active** `keepalived.conf` (no manifest race during a reload), fails unless this binary supports every required capability (including the lock: a production binary does not support the bundle) and `ipvsadm -Ln` shows every virtual service the file defines;
- an older binary has no `verify-services` command (usage, exit 2), and a missing binary also fails. Either way the check fails and the director's priority drops by 200, so it loses the election to any peer that passes.

The encrypted bundle is the existing `ipvs.dot-probe.v1` capability; no new capability constant was added (existing capability assertions are unchanged).

## 3. Durable applied-service state

- `lkg.json` is now `{sha, at, services}`. Older records without `services` read as no services.
- `Status` (explicit model only) reports `applied_services` as the recorded services **only** while the active configuration equals the last known good and `verifyOnce` passes against the kernel. Otherwise `applied_services` is `[]` with `service_verification: {state: "unverified", reason}`. A transaction in progress reports unverified.
- After a reboot with an empty IPVS table, nothing is reported as applied until keepalived reprograms it.
- A host with no recorded configuration (never applied) behaves exactly as before.

## 4. Security limitations (stated, not hidden)

1. An agent older than capability negotiation that accepts unknown spec fields could apply an encrypted spec **without** the gate. Mitigations: the manager withholds encrypted specs from agents with no `capabilities` and from any peer lacking the bundle; later binaries refuse a spec with an unknown requirement at load; a director whose `verify-services` is unavailable is demoted by the script **once the gated file is active**. The residual risk is a very old binary applying the file and then running without the script's protection being meaningful to it: **never downgrade agents and keep auto-update controlled.** Capability loss is detected and reported, not repaired.
2. The check script proves the kernel table holds the configured virtual services. It does not prove the backends answer DoT/DoH/DoQ; that is R2/R3 (backend probes).
3. `weight -200` demotes by priority arithmetic: with a single director there is no peer to take over, so a failing gate leaves that director without service rather than hiding the problem.
4. Everything above is proven by unit and harness tests only. **No live behaviour is claimed.**

## 5. Test accounting

| | before R1 | R1 added | now |
|---|---|---|---|
| Backend pytest | 790 | +9 (`test_r1_gates.py`) | 799 |
| Go `--- PASS` | 288 | +15 (`r1_test.go`) | 303 |
| **Events** | **1,078** | **+24** | **1,102** |

Zero failures and zero skips in both. No existing test was edited; one golden changed (the encrypted five-service dual-stack file, +15 lines: header comment, `vrrp_script`, two `track_script` entries).

## 6. Artifact and CI (R1 code commit)

| Item | Value |
|---|---|
| Code commit (agent version) | `73a1dee46aa7564a258b6ec2099ab44b0b12cd57` |
| CI run | `49350721300` — backend tests, frontend build, agent build amd64/arm64/arm, agent tests: **all success** |
| Image run | `49350721337` — success |
| Image | `ghcr.io/westridaz/aa@sha256:75c5e3690b7a8f059e97a7bc420bdfbefb0798f81530ca29b26d68dac43341b0` |

The docs commit that follows changes no agent code, so the agent version is unchanged; its image digest is new.

## 7. Outstanding release blockers (not qualified by R1)

- **B2** live rollback test and live reboot test: `live-test/r1-acceptance.sh rollback|reboot` written, **not executed**.
- **B5** live fresh provisioning on web port 3000: `r1-acceptance.sh fresh3000`, **not executed**.
- **B8** dev isolation: `dev-isolation-inspect.sh` (read-only) and `r1-acceptance.sh isolation`, **not executed**; the operator applies any ruleset.
- IPv6 link-local VIP warning and the IPVS sync-daemon warning: documented in `encrypted-dns-r0.md`, accepted.
- R2, R3, R5, R4, R6 and versioning remain. Encrypted-service activation additionally needs the live results above.
