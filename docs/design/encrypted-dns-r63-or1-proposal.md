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
