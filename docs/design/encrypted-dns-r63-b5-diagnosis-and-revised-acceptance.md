# R6.3 B5 HTTP 503 diagnosis and revised focused acceptance (PLAN, NOT EXECUTED)

Written 2026-12-21 after run `50815843563` (candidate `05167c1`, image `sha256:54ce96ce31ec3e14095dccd7a74fdf7a630d52289dfc0e5634d9c16f31bcb2f8`). Nothing in this document has been run live. No product change, CI run, firewall change, existing-host change, waiver, merge or deployment is made or implied. B8 historical contact stays unverified; production security acceptance stays outstanding.

## 1. Evidence preserved from run 50815843563 (not repeated)
Passed with the pinned candidate and stays valid: `verify-images`; the whole focused upgrade (`gap3-seed`, `wait-provisioned`, `gap3-backup`, `gap3-verify`, `gap3-live`: earlier database with data migrated by the candidate's own `init_db`, backup byte-identical, 24 tables/24 rows identical, five new `unboundconfig` columns, earlier agent upgraded through the normal path to `0.6.0-rc1-dev.af01975dda58`); `chain-install` (16) and `chain-config-and-stability` (7); `ipvs-gate` (kernel `6.8.0-155-generic`, real modules, a real `ipvsadm` virtual service created, listed and removed); `gap2-seed`; `gap2-provision` (11). Regression inventory of the candidate: **3,012 events including 1,073 Go PASS labels**. Both browser e2e attempts are preserved; the attempt-1 cause is not established.

## 2. B5: why the agent proxy answers 503 after a successful provisioning

### 2.1 What the code says (established)
- `adguardProxy` (`agent/internal/server/server.go:368`) answers 503 "adguard is not ready" when the AdGuard spec is nil **or** `Manager.Common("adguard").State != "ready"`. In the run the spec existed (`PUT /v1/adguard` 202, `GET /v1/adguard` 200 every cycle), so the state was not `ready`.
- The role state is changed by the converge loop (`agent/internal/roles/manager.go`): a role converges **now and again every 30 s** (`ConvergeInterval`); the `report(state, message)` callback writes `State`/`Message` immediately, mid-pass, and the final `ready` is written only when the pass finishes.
- `adguard.Role.Converge` (`agent/internal/roles/adguard/adguard.go:339-343`) calls `report("configuring", plan.Note)` **on every pass** whenever `planDNSBinds` returns `Explicit`, and it returns `Explicit` whenever another program (the systemd-resolved stub on 127.0.0.53/127.0.0.54, present on every stock Ubuntu Server, including this guest) holds the DNS port and the spec binds the wildcard. That is the exact situation the R6.3 C2 fix handles, and it is why AdGuard Home runs on explicit addresses here at all. So on this class of host the role is `configuring` for the whole duration of **every** 30-second pass, even when nothing changes (same desired hash, same applied hash, same binds).
- The manager (`backend/app/hosts.py:1009-1012`) turns any role state other than `ready` into `server.status = provisioning`, `in_sync = False`, `last_error = "AdGuard role: <message>"`; the proxied calls of that cycle fail with 503 ("fleet call failed ... adguard is not ready").

### 2.2 A scratch test of the mechanism (run locally, not committed)
A fake role that reports `configuring` at the start of each pass and then works for 300 ms, driven through the real `roles.Manager`: after the first pass `state=ready`; **during** a second pass with the same desired hash `state=configuring message="explicit binds note"`; after it `state=ready`. This confirms the mechanism of the manager, not the behaviour of the real AdGuard role (that package cannot be compiled in this workspace: its `aghyaml` dependency needs a network module).

### 2.3 What the run's log shows (consistent with it, not proof)
- The agent started listening at 14:02:32, so its 30-second passes fall at about :02 and :32 of each minute. The manager's cycle is 30 s too (`SYNC_INTERVAL_SECONDS=30` in the harness).
- Proxied calls: 14:03:01.4 answered 200 (before a pass); 14:03:32.95, 14:04:03.17 and 14:04:33.22 answered **503**, each about 1 s after a pass began; the direct `/control/status` stayed 200 and AdGuard Home was running and bound (journals, `ss`, status call all passed). The harness read the server as `provisioning` at 14:04:50, 17 s after the last (503) sample.
- Second-resolution timestamps only: this shows the 503 samples sit at the same phase as the passes; it does not show how long a pass lasts or that no other state occurred.

### 2.4 What is **not** established
The actual `State`/`Message` seen in the 503 cycles was never captured (the harness printed only the combined verdict and the status word; the guest manager's database, which holds `agent_state` and `last_error`, died with the runner). Competing explanations that the evidence does not exclude: a held error state, a restart loop of AdGuard Home from a changing address set (SLAAC `fec0::` address on the user-mode network; the harness switched `accept_ra` off at the start of the phase), or a pass that blocks. Until the capture below exists, the `configuring`-every-pass explanation is the **leading explanation, not a finding**, and the failed check is **not** classified as a harness defect. Its assertion stays as it is.

### 2.5 Why it matters beyond B5 (if confirmed)
Every proxied AdGuard call can fail with 503 during each pass on every host with the resolver stub, and the host flips to `provisioning`/not in sync when a manager cycle lands in that window. The probability scales with pass duration over cycle length. This also exposes C5, OR-1 adoption and B2 phases to intermittent 503s on such hosts; those phases keep their assertions and their existing waits and record the 503s as evidence.

## 3. Diagnostic capture (read-only, added to the B5 phase; no assertion changed)
Taken on the freshly provisioned guest, starting when provisioning reaches the first `ready`, for 180 s (six full passes, the window the failed check covered plus margin; no timeout is extended elsewhere):
1. **1 Hz sampler of the agent's own role status** (`GET /v1/adguard` through the manager's mTLS client, from the manager container): timestamp (ms), `state`, `message`, `desired_hash`, `applied_hash`, `version`, `retry` object (blocked, class, reason, attempts, next auto retry).
2. **1 Hz proxy probe** (`GET /v1/adguard/api/control/status` through the same client): HTTP status and timestamp.
3. **1 Hz direct probe** on the guest: AdGuard Home `/control/status` over loopback, HTTP status, `systemctl show AdGuardHome -p InvocationID -p NRestarts -p ActiveEnterTimestamp`, sha256 of `AdGuardHome.yaml`.
4. On the guest: full `journalctl -u adguard-admin-agent -u AdGuardHome -o short-precise`, the agent's `status/adguard.json` and sha256 of `desired/adguard.json`, `ss -H -lntup` for port 53 and 3000 (owner and pid) at start, end and at every state transition seen by the sampler, `ip -6 addr` at start and end.
5. On the manager: the server row (`status`, `in_sync`, `last_error`, `agent_state`) and the manager's own reconcile log lines, every 5 s.
6. Timeline printed as one table: the sampler transitions, the proxy 200/503 series and the manager's server status, aligned by timestamp.
**Discriminating outcome.** *Leading explanation true:* state `configuring` with the explicit-binds message in short windows at a 30 s period, `ready` in between, hashes equal and constant, no `retry`, no AdGuard restart (same `InvocationID`, `NRestarts` 0), yaml hash constant, proxy 503 exactly inside the windows. *Alternatives:* a constant non-ready state, an `error` with `retry`, changing yaml hash or invocation id, or a different message would each be reported as found, with its own diagnosis.

## 4. Revised focused acceptance (independent groups, nothing repeated that already passed)
Pinned candidate unchanged (agent `0.6.0-rc1-dev.af01975dda58`). One runner, two fresh disposable Ubuntu 24.04 guests, same harness and one-time workflow pattern (new marker, a branch outside `testing/**`, attempt 1, source guard that only `docs/design/` differs from `05167c1`). **No upgrade phase, no C0 to C8, no IPVS preparation repeated**: the IPVS gate is re-run only as a read-only check on the new guest (a new VM has its own kernel; it is needed to keep the "verify real IPVS before B2" rule).

Each phase has only its **technical** prerequisites; a failure never blocks an unrelated phase (the previous `b5-fresh` to `gap2-fixture` dependency is removed; B2 no longer depends on OR-1).

**Group A, guest A (fresh, candidate-provisioned):**
| Phase | Needs | What |
|---|---|---|
| `a-provision` | image check | enrol, AdGuard Home provisioned, stamped agent (as `gap2-provision`) |
| `b5-fresh` + capture | `a-provision` | the eight B5 checks unchanged, plus section 3 |
| `chain-install`, `chain-config-and-stability` | `a-provision` | managed Unbound, as already passed |
| `reboot-1` + `chain-after-reboot` | chain | the planned reboot; the running Unbound is then newer than every file, so the fail-closed proof (kept exactly as it is) can complete |
| `or1-managed` | reboot-1 | OR-1 on the managed host with its **stock** `remote-control.conf` (control-enable: yes, never edited or disabled): agent audit via `auditd` of every `unbound-control` call, qualifies with only `status`/`list_forwards`/`list_stubs`; file hashes before/after identical |
| `c5-plain` | reboot-1 | preview (409 before the reboot is expected and recorded, not asserted away), apply, upstream list read back, 65 real queries whose query-log entries name `127.0.0.1:5335` |
| `reboot-2` + `c5-after-reboot` | `c5-plain` | persistence across a real reboot (this second reboot proves persistence; it is not needed for the stale-files condition and can be dropped on request) |
| `l1-release-lock` | `a-provision` | 403 for dot/doh/doq in both scopes, no grant row, no listener, eligibility clean, agent stopped means not eligible (`agent_unconfirmed`/`agent_stale`), eligible again after restart |
| `c5-restore`, `chain-uninstall` | their own state | as before |

**Group B, guest B (fresh):**
| Phase | Needs | What |
|---|---|---|
| `ipvs-gate` | none | real modules, real `ipvsadm` service created/listed/removed, `/proc/net/ip_vs` |
| `gap2-seed`, `gap2-provision` | image check | as passed |
| `gap2-fixture`, `gap2`, `or1-operator` | `gap2-provision` | operator Unbound with the stock control-enabled file; adoption; the OR-1 cases (ordinary recursive qualifies; a run-time-only forward is refused and named; an explicit forward zone is refused with nothing asked, audit confirms; files byte-identical; remote control never disabled) |
| `b2-rollback`, `b2-reboot` | `ipvs-gate`, `gap2-provision` | real IPVS director on the guest: converge, the fault (keepalived masked for the boot), restoration byte for byte, empty transaction journal, drain state and kernel table unchanged, recovery, then a real reboot with everything returning by itself |

**Final-image checks that overlap** (image digest, agent stamp, migration, release lock, no SQLite executable in the image) are covered by `verify-images` (passed), the upgrade phases (passed) and `l1-release-lock`.

**Changes to the harness only, all derived from the findings, none weakens an assertion:**
- the false assumption "the managed Unbound has remote control disabled" is removed; no live control-disabled case exists without editing the operator's file, which is excluded, so that case stays covered by the agent's unit tests only and is disclosed as such;
- the C5 preview moves behind the planned reboot;
- the group dependencies above; the sampler and capture of section 3; the harness records the first HTTP status of a refused preview and the proof's `issues` verbatim.

## 5. What happens if the leading explanation is confirmed
It is a defect of the candidate (a transient `configuring` state published on every pass), not of the harness. A minimal change would publish `configuring` only when the pass really changes something (or keep the proxy gated on the **applied** state, not the transient one). That is an `agent/` change: implementation commit, stamp commit, normal CI, a new candidate image, and the evidence tied to `05167c1` (including the upgrade run) would need re-qualification for that agent. **I will not make it without your approval.** The alternative is to run groups A and B on `05167c1` as they are, record the intermittent 503s and the `provisioning` flaps as a known candidate defect, and let the C5/OR-1/B2/L1 evidence stand with that disclosure.

## 6. Decisions requested
1. Approve section 3 and section 4 as the next (single) live run on `05167c1`, or a diagnostic-only run (guest A, `a-provision` plus `b5-fresh` capture) first.
2. Decide on the product change in section 5 (new candidate) versus running on `05167c1` with the disclosure.
3. Keep or drop `reboot-2`.
