# C7 focused uninstall live acceptance (PREPARED, NOT RUN; waits for operator review and approval)

Why: the second live run (`50635724326`) passed 45 checks and failed one: the uninstall was refused because the installation record named `libevent-2.1-7t64` and `libhiredis1.1.0`. The planner was corrected (option A, agent commit and stamp recorded in `docs/design/encrypted-dns-r63-c7.md` section 20). This run proves the corrected uninstall on a real runner, reusing the qualified setup and safety checks and nothing else.

Mode: `C7_MODE=uninstall` (`c7-native.sh`, template `c7-uninstall-live-once.workflow.yml.txt`; not in `.github/workflows/`). One disposable ubuntu-24.04 GitHub runner VM, real systemd, real apt/dpkg, the real stamped agent, a real AdGuard Home, the same prepared fixtures. No activation grant, no firewall change, no TEST or production host. It starts with the guard (approval sentence, new marker, pinned source, attempt 1 only) exactly like the earlier one-time runs.

## What runs
`recon_live setup, install` (the product installs Unbound; the record then names the dependencies the distribution pulls in) → `c7 prepare` (same baselines) → `c7_live.py uninstall`:

| Step | Must show |
|---|---|
| 0 | lifecycle offered; Unbound active and answering a real DNS query; family clean at its baseline |
| 7 | withdrawal requested and confirmed; uninstall refused for plain, DoT and scoped AdGuard Home upstreams and when AdGuard Home cannot be read; the address fixture is undone and AdGuard Home answers again |
| 10 | the withdrawal was confirmed in this run (otherwise the uninstall is not attempted); the installation record is read at `/var/lib/adguard-admin-agent/unbound/install.json` (the agent keeps the unbound role's state in `<state>/unbound`) and names at least one non-family dependency, all installed now (otherwise the step fails: it would prove nothing); preview allowed; **remove = exactly the recorded, currently installed Unbound packages**; **every recorded dependency listed as retained with its installed version**; outcome `done`; operation evidence says "Kept installed" and names them; inventory changed in exactly the removed packages; retained packages and `dns-root-data` unchanged; removed packages not installed (removed, not purged); the configuration files still there and unchanged; the configuration backup named by **this operation's own record** (`backup_dir`, which must be `/var/lib/adguard-admin-agent/unbound/backups/<operation id>`) holds every configuration file with its pre-uninstall SHA-256 (no search, an older backup cannot be accepted); apt's own log shows **one `remove` naming exactly the Unbound packages**, no autoremove, no purge; the Unbound service not active; nothing listening on 5335; the manager's ownership ended after the agent said done; AdGuard Home keeps the operator's list and answers a real query |
| 11 | OS update-policy files and holds unchanged; every logged apt command an exact update, downgrade or removal; no purge |

Any failed prerequisite, missing outcome or unreachable AdGuard Home is a FAIL. No retry, no relaxed criterion. Pass threshold: at least 30 checks and zero failures.

## Fixtures (disclosed)
The same as the qualified run, restricted to what these steps use: the AdGuard Home upstream lists the harness sets, the manager's stored AdGuard Home address pointed at a closed port and restored. No local repository, no repackaged package, no injected maintainer script is used by the uninstall steps (`prepare` still builds them from the immutable originals; nothing installs them).

## Validated before dispatch
Go: 7 new regression tests (+1 modified historical test) run against realistic records; a copy of the old planner fails them with the exact live refusal text. Harness: 57 self-tests (3 more run against the real directory structure in the preflight), including the focused uninstall steps against a simulated host that is made wrong in eight ways. Real apt/dpkg preflight (`c7-preflight.sh`, `TestRealUninstallKeepsDependencies`): uninstall with recorded dependencies on real packages, a real Unbound daemon on 5335 stopped by the uninstall.

Not demonstrated until the run: systemd service control and the stamped-agent path on a runner for this step.


## Correction after the aborted run `50640931508`
The first attempt of this focused run ended in step 10 because the harness read `/var/lib/adguard-admin-agent/install.json`; the real path is `…/unbound/install.json`. Corrected, with every state-directory reference checked against the Go source (`test_c7_paths.py`) and exercised against the directory structure the real agent code writes (`export_state_test.go.txt`, run from a scratch copy of the agent). A failed host command is now a recorded FAIL of its step (the run always prints its summary), and a failed prerequisite stops the dependent steps before any mutation. See `docs/design/encrypted-dns-r63-c7.md` section 23.
