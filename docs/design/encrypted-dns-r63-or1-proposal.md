# OR-1: read-only runtime verification of Unbound forwarding (proposal for review)

Status: **proposal only, 2026-12-21.** Nothing here is implemented, run or accepted. It follows the approval of D2 (C5 plain loopback upstream is in R6.3, so OR-1 is required for its production qualification). It changes no operator-managed remote-control setting: Unbound remote control is not disabled, `remote-control.conf` is not touched, and no state-changing `unbound-control` command is ever run.

## 1. The problem, from the code

- The stock distribution `remote-control.conf` sets `control-enable: yes` (`encrypted-dns-r63-c5.md`, "Distribution-managed remote control").
- Discovery (`agent/internal/unbounddisc/zones.go`) records the issue "control-enable is yes: forward zones can be changed at run time through unbound-control and are not visible in any file". Forwarding evidence is then **incomplete**, and the AdGuard-to-Unbound integration is refused (C5). The refusal is safe and stays the default.
- Files alone cannot answer the question. A forward added with `unbound-control forward_add` lives only in the running process. The existing runtime check ("files are not newer than the process") shows no reload happened; it cannot show what the process holds.
- Discovery already runs one read-only control command, `unbound-control status`, through an allow-listed runner (`unbounddisc/runner.go`: fixed argv, no shell, per-command deadline, 256 KiB output cap). OR-1 reuses that mechanism and adds the smallest further read.

## 2. The smallest acceptable solution

Add **two read-only commands** to the discovery allow-list, run **only** when the effective `control-enable` is `yes`:

| Command (fixed argv) | Reads | Never |
|---|---|---|
| `unbound-control list_forwards` | forward zones the running process holds | no argument from a request; no `forward_add`/`forward_remove`/`reload`/`flush*`/`set_option` can be expressed |
| `unbound-control list_stubs` | stub zones the process holds (they also route queries) | same |

The result decides one thing: whether the forwarding evidence of a `control-enable: yes` host may be called **complete**. It is complete only if **every** condition holds:

1. The **only** discovery issue making the evidence incomplete is `control-enable: yes`. Any other issue (`module-config` with python or dynlib, `auth-zone`, `view`, an uninterpreted include, a clause the parser does not understand) keeps the refusal exactly as today.
2. `unbound-control status` reports a running process, and the control interface is a Unix socket or a loopback address. Any other interface (a routable address) keeps the refusal.
3. Both commands finish inside the existing deadline, exit 0, stay under the output cap, and every output line matches the strict, documented line shape. Anything unparsed, truncated or surprising refuses.
4. The runtime forward set and stub set **equal** the file-derived sets: same zone names, same addresses and flags, nothing extra and nothing missing, compared in both directions.

When any condition fails the host is refused, with a reason that names which condition and (for 4) which zone differs. There is no "warning but allowed" path. The evidence records the commands used, the time, and a hash of the compared set, so the manager can show what was verified and when, and never states more than "at this moment the process held exactly the files' forwards".

**Where it is used:** discovery and preview (so the operator sees the verdict before approving), and again immediately before and after the C5 apply, and on each reconcile pass for a host that depends on the verdict. A later difference turns the host to refused/drifted with the same reason; nothing is rewritten or reloaded automatically.

## 3. What this does not claim (residual risk, to be written into the release notes)

- It is a **point-in-time** proof. Remote control stays enabled by the operator's choice; a local root or `unbound`-group user could change forwards after a check. Re-verification at each pass narrows the window, it does not close it.
- It verifies forwards and stubs only. It does not claim anything about local zones, views or modules (those still refuse, condition 1).
- It does not replace the control-enable refusal for hosts where the channel is unavailable or unauthorized; those stay refused.

## 4. What it costs

- **Agent code change** (`agent/internal/unbounddisc`, plus the manager reading the new evidence field). Per the agent identity rule this needs an implementation commit and a stamp commit, and a **new agent artifact**. The C8-R2 agent qualification therefore does not carry to the release image: the final-image acceptance (D5) must run on an image that contains OR-1 and L1. That is the intended single focused run, not a repeat of C0 to C8.
- **Tests (new, no existing test changes):** unit tests with a fake runner for each of the four conditions and for every refusal path (garbled output, timeout, output over the cap, non-zero exit, extra runtime forward, missing runtime forward, stub difference, non-loopback interface, python module still refused); a test that any command outside the allow-list, and any argument, is rejected before it runs; a manager test that the evidence field is displayed and that nothing else about C5 changes; the existing 1,042 Go and 1,609 backend tests unchanged.
- **One read-only live check** on a disposable Ubuntu 24.04 host with the stock `remote-control.conf` untouched, inside the final-image acceptance: the verdict is "complete" with no change to the host, and a deliberate runtime-only forward (added on the disposable host only, to prove detection) turns it to refused.

## 5. Needs your explicit approval before any work

- **A standing constraint says "do not use `unbound-control`".** The proposal uses two read-only subcommands (alongside the already-existing `status`). It is only acceptable if you lift that constraint for exactly `list_forwards` and `list_stubs`.
- The agent change and restamp above.
- That the residual risk in section 3 is acceptable for a production release of C5.

## 6. Alternatives considered and rejected

| Alternative | Why not |
|---|---|
| Disable remote control on managed hosts | Changes an operator-managed setting; forbidden. |
| Override or edit the distribution `remote-control.conf` | Same; and distribution upgrades would reintroduce it. |
| Trust process start time against file times | Cannot see runtime-only changes: the exact gap. |
| Accept `control-enable: yes` with a warning | Weakens verification; forbidden. |
| Speak the control protocol from Go over the socket | More new code than an allow-listed binary call, new TLS/certificate handling; no safety gain. |
| Keep refusing (today) | Safe, but C5 then works only on hosts where the operator disabled remote control by hand, which the stock Ubuntu package does not do. |

## 7. Implementation (approved 2026-12-21)

**Verified on a disposable Ubuntu 24.04.5 LTS host** (this workspace; Unbound 1.19.2; the stock `remote-control.conf` with `control-enable: yes` and `control-interface: /run/unbound.ctl`, copied byte-identical into a private instance run from `/tmp/or1/unbound.conf` on 127.0.0.1:5399; nothing under `/etc` was changed and no operator remote-control setting was touched). The real output is stored verbatim under `agent/internal/unbounddisc/testdata/or1/` (these are test data inside the agent tree, so they are covered by the agent stamp).

What the real output showed, which differs from what the proposal assumed:
- `list_forwards` prints `<zone> IN forward <hosts and addresses>`; hosts carry a trailing dot and come before addresses; **ports (`@853`), `#auth-name` and the flags (`forward-tls-upstream`, `forward-first`, `forward-no-cache`) are not printed.** The check therefore compares zone names, hosts and addresses with ports and names stripped, and its result says in `runtime.scope` what it does not prove.
- `list_stubs` prints `prime`/`noprime` and **always lists the root hints as a stub for `.`** (13 IPv6 + 13 IPv4 addresses, `A` to `M.ROOT-SERVERS.NET.`; includes the retired b.root address 199.9.14.201).
- With no zones `list_forwards` prints nothing and exits 0. With the channel unreachable it exits 1 with `connect: Connection refused for /run/unbound.ctl` on stderr and nothing on stdout.
- Runtime-only changes (`forward_add`, `stub_add`) show up as extra lines, which is exactly what the check detects.

Change (agent, `internal/unbounddisc`): the command allow-list for `unbound-control` now accepts exactly one argument and only `status`, `list_forwards` or `list_stubs`; every other subcommand, any second argument and any option (for example `-c`) is refused before execution (test `TestOR1EveryOtherControlCommandIsRefusedBeforeItRuns`). The runtime question is asked only when the **sole** open issue is `control-enable is yes` and the effective `control-enable` is `yes`; any other issue (python module, auth zones, views, changed files, invalid configuration) keeps today's refusal and the process is not asked. All earlier fail-closed checks are unchanged. The control interface must be a Unix socket or a loopback address; `status` must say "is running"; output at the 256 KiB cap is treated as cut; lines are parsed strictly; the runtime zones and the file-derived zones are compared **in both directions**. The root hints are accepted only as a primed stub for `.` whose hosts are `a` to `m.root-servers.net.` and whose every address is in an embedded set of the published root-server addresses (old and new b.root), and only if no file declares a stub for `.`; a custom root-hints file with other addresses stays refused. On success the control issue is dropped, `runtime` evidence is attached and the zone-set hash is folded into the config hash, so a runtime change between preview and apply makes the manager refuse the apply as stale. On any failure the refusal remains and `runtime.reason` says why.

Residual risk (to be stated in the release notes): between two checks the running process can still be changed through its control channel by someone who can reach it; the proof is a point-in-time one bound to the hash. Per-zone flags and ports are not proven by the command.

Tests: `runtime_forwards_test.go` (hermetic, from the real output) and `runtime_live_test.go` (build tag `or1live`, run against the private instance: real `list_forwards` parsed to 2 zones, real `list_stubs` to 3). `go vet` and the `unbounddisc` tests pass locally; the packages that need modules from the network (`dnsprobe`, `aghyaml` and their dependents) cannot be built in this sandbox and are covered by CI. The agent was built locally with Go 1.24.7, not the pinned 1.26.12, because the pinned toolchain cannot be downloaded here; CI uses the pinned one.

## 8. Result of the one normal CI run (OR-1 and the L1 correction together)

CI run `50799019139` on `f5f4972`: 8 of 8 jobs success. Backend **1,655 passed** (1,635 plus 20 new eligibility tests); the agent tests (including `unbounddisc` with the new OR-1 tests) and the three agent builds passed; browser E2E and the real AdGuard Home integration passed; the frontend build passed. Qualified inventory: 2,959 earlier events plus the 20 new backend tests plus the new Go OR-1 tests, which I have not counted separately.

`Build and publish image` (run `50799019254`) failed on that commit as expected: the agent tree changed and `release/AGENT_COMMIT` still named the earlier commit; the check refuses a stamp that does not describe the source. The stamp commit `3863a72` names `f5f4972` (identical `agent/` tree `e37982b62111`; new agent version `0.6.0-rc1-dev.e37982b62111`) and carries `[skip ci]`, so that check has not run on it yet; it runs with the next normal build. `Release security assessment` is unchanged in shape.

## 9. Safety correction (2026-12-21): only ordinary recursive Unbound qualifies

CI run `50799019139` was independently verified. The qualified inventory recorded by the operator is now **3,005 events, including 1,068 Go PASS labels** (baseline before this correction).

The first implementation (section 7) also qualified a remote-control host that declares explicit forward or stub zones, comparing names and addresses. Unbound does not print a zone's port, `forward-tls-upstream`, `forward-first` or `forward-no-cache`, so for such a host the check could say "complete" while the effective behaviour (for example plain instead of TLS, or a different port) was unproven. Corrected, with no new command and no wider verification:

- With remote control on, the running process is asked **only when no file declares any forward or stub zone** (an ordinary recursive Unbound). The process must then hold no forward zone and no stub zone except the standard root hints; anything else (a run-time zone, a non-standard root hint, a failed or cut answer) keeps the refusal.
- A host with explicit zones is refused **before anything is asked** (no `unbound-control` command is run, not even `status`), with the reason "explicit forward or stub zones are declared (n): ... cannot be verified while remote control is on".
- Control-disabled hosts are unchanged (qualified from the files; the process is not asked). All earlier tests are unchanged. Of the 20 OR-1 tests written in section 7, the ones that expected a zoned host to qualify (match, hash binding on a zoned host, three zone-comparison tests) were rewritten to the new rule: the recursive base now uses real captured output of a recursive instance (`list_forwards_recursive.txt` empty, `list_stubs_recursive.txt` the root hints only, captured on the same Ubuntu 24.04.5 / Unbound 1.19.2), and the zoned captures now prove the refusal. That is a disclosed change to my own tests from the previous step, not to any earlier checkpoint's tests.
- New regression tests: explicit zones refused even when the process matches the files and nothing asked; each kind of explicit zone (forward, forward with port and name, stub, root stub) refused; control-disabled behaviour kept; recursive host with and without a root-hints line qualifies. The build-tagged live test now also checks that the real root hints are recognised as the standard ones (real recursive instance: 0 forward zones, 1 stub).
- Agent code changed, so the agent is restamped (implementation commit, then the stamp commit, pushed together so the one normal CI run includes the image build).

### 9.1 Result of the one normal CI run for the safety-correction candidate

Candidate `05167c1` (implementation `88c9cfc`, stamp `05167c1` naming it; `agent/` tree `af01975dda58` in both, so the new agent version is `0.6.0-rc1-dev.af01975dda58`). CI run `50807238241`: 8 of 8 jobs success, **but only on the second attempt of one job**. On attempt 1 `browser e2e` failed one test of 146 (`unbound-upstream.e2e.mjs:214`, "the preview is still there and can be approved once the host passes again": the Apply button was still disabled right after the refusal appeared). No frontend file changed since the earlier CI runs where the same test passed, and the test exercises the manager's mock agent, not the agent code changed here, so the cause of the attempt-1 failure is **not established**, and it is **not classified as a proven flaky test** (a passing second attempt does not prove a cause). I re-ran only the failed job (attempt 2: 146 passed, 0 failed) without changing any test, and **both attempts are preserved** as evidence: attempt 1 failed 1 of 146, attempt 2 passed 146 of 146. The test stays unchanged and the open question stays open for release-readiness review. Backend tests passed on attempt 1: **1,657** (1,655 plus the 2 new SQLite evidence tests). Agent tests and the three agent builds passed.

`Build and publish image` (run `50807238133`) **succeeded** with the stamp check passing: image `ghcr.io/westridaz/aa:sha-05167c1`, manifest list `sha256:54ce96ce31ec3e14095dccd7a74fdf7a630d52289dfc0e5634d9c16f31bcb2f8` (digest read from that run's log; the platform manifest is `sha256:79b67cc3...e712`). `Release security assessment` (run `50807238260`) **succeeded** for the first time: FIXABLE 0, UNREVIEWED 0, RELEASE BLOCKERS 0, ACCEPTED FOR TEST ONLY 51.

Inventory: the independently measured inventory of this candidate (`05167c1`), recorded as given by the operator, is **3,012 regression events, including 1,073 Go PASS labels** (earlier baselines: 2,959 events; 3,005 events with 1,068 Go PASS labels). I did not recompute these numbers.
