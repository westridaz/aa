# C7 focused live acceptance: request for approval (prepared, NOT run)

Status: **awaiting the operator's approval.** Nothing in this directory has been executed on any host. Whether and how far it ran is recorded in a run record, never here.

## What is asked

One run of `c7-native.sh` on **one GitHub-hosted runner VM (ubuntu-24.04, real systemd, real apt and dpkg) that exists for this job only**, from the approved source commit
(to be pinned in the workflow at approval). It needs **no certificate, no grant, no production key and no secret**; the only credentials are throwaway ones for the run's own
local database and AdGuard Home. It does not repeat C4, C5 or C6 acceptance.

Not used: TEST-DNS, TEST-LB, TEST-UNBOUND, CLEAN-DNS, CLEAN-LB, NPMplus, DEV, any firewall, any production host. Nothing is published, merged or deployed.

## What runs for real, and what is a fixture

| Real (the product) | Fixture of this VM (disclosed; not product behaviour) |
|---|---|
| the manager code (routes, database, `AgentClient` over mutual TLS) | a **local apt repository** (`file:/var/lib/c7-repo`, `[trusted=yes]`) made from the distribution's own Unbound packages **repackaged under other version numbers** (`+c7.N`) so apt has a real update and a real downgrade to run. The variants are built **once from the immutable original package files** (downloaded once, read-only, SHA-256 in `MANIFEST.json`; `c7_repo.py originals|build|repo`), never from installed packages; one variant carries a real, installable extra package (`c7-extra-package`) |
| the stamped agent, its Unbound installation, its lifecycle package | injected `postinst` scripts (one that fails, one that waits) in repackaged packages: the real dpkg fails or is interrupted for real |
| every `apt-get` / `dpkg` transaction of the update, rollback and uninstall | `apt-mark hold` (an operator hold), one extra Unbound listener file, and the repair after a deliberately broken package: the **original package files are installed again with `dpkg -i`** and the state is then measured (family at its baseline versions, every package cleanly installed, `dpkg --audit` empty); a failed repair fails every later step |
| a real AdGuard Home (pinned release) read by the manager | AdGuard Home's own upstream list set by the harness to the cases being refused; for the unreadable-evidence case the manager's stored AdGuard Home address is pointed at a closed port and written back (AdGuard Home is a transient `systemd-run` unit and is **never stopped**); the steps that need it fail as a prerequisite if it is not reachable |

The `[trusted=yes]` line exists because a throwaway repository with its own signing key would prove nothing more; the product's safety options (`AllowUnauthenticated=false`, `AllowInsecureRepositories=false`) apply to the distribution archives, and the run record states this.

## Steps and what each must show (verdicts are made by the helpers' pure functions, covered by `test_c7_helpers.py`)

| # | Step | Passes when |
|---|------|-------------|
| 0 | start | lifecycle offered; Unbound active; dpkg orders `+c7.N` after the real version |
| 1 | check for updates | without the explicit request the package index files are byte-for-byte unchanged; with it they are refreshed and the candidate is seen |
| 2 | update | preview allowed, only the updated Unbound packages (`unbound`, `unbound-anchor`, `libunbound8`; `dns-root-data` is in the family and must stay clean and unchanged, but has no variant), rollback stated available; outcome `done`; **the full inventory differs in exactly the approved version changes** |
| 3 | failed update (real dpkg failure), previous version retained in the local repository | outcome `rolled_back`, the downgrade was re-validated right before running, **the inventory afterwards equals the one before**, Unbound verified |
| 4 | no rollback available | the installed local-only version is installed with `dpkg -i`, the repository does not hold it and `apt-get download` of it **fails** (a precondition: otherwise the step fails); preview says so; the outcome is `failed` or `config_restored_package_kept` (a missing outcome fails), never `rolled_back`; a half-configured package is reported present with its dpkg state, never as removed; the fixture is then repaired and measured |
| 5 | unexpected installation | precondition: real `apt-get -s install` of the new versions shows `Inst c7-extra-package` (installable); the update is refused at the preview and the refusal names it; the host is unchanged |
| 6 | operator hold | a held package is refused, with the reason |
| 7 | AdGuard Home evidence | withdrawal is requested **and** confirmed by the agent; uninstall is refused for a manual plain upstream, a manual DoT upstream, a domain-scoped upstream, and when AdGuard Home cannot be read |
| 8 | remove configuration | refused for an external listener in what would remain, and for the port AdGuard Home holds |
| 9 | interrupted update | the agent is killed inside the real transaction: the operation is settled from the host, never `done` or `rolled_back`, and the transaction is not started again |
| 10 | uninstall | typed confirmation; **the inventory shows exactly the recorded packages removed**; ownership ends only after the agent says `done`; AdGuard Home keeps the operator's list |
| 11 | never touched | operating-system update policy files and holds unchanged; every logged `apt-get` command (read from `/var/log/apt/history.log`, written by apt) is an exact update, an exact downgrade or the recorded removal; no purge, no autoremove, no upgrade |

**Health** after every step means: the unit is active **and** Unbound answers a real DNS query (NOERROR with an answer) **and** the family packages are cleanly installed at the expected versions. A missing operation outcome, a failed prerequisite or a failed fixture repair is a FAIL, never a skipped check.

**Validated before dispatch (`c7-preflight.sh`)**: the helpers' self-tests (37, with the whole step list run against a simulated host that is also made wrong in eight ways to prove the harness fails), variants built from originals, real apt against private configurations for the retained-previous-version and no-previous-package repositories, and the real lifecycle code against real apt/dpkg (`go test -tags c7real`).

Remove-configuration success and its failed-rollback paths, release, and the manager's lost-answer handling are **not** run live: the first would need AdGuard Home off port 53, and all
are covered by tests with scripted hosts. This is stated in the run record.

## Evidence reused, not repeated

`docs/design/encrypted-dns-r63-c0-findings.md` (C0): real apt behaviour on Ubuntu 24.04 (`1.19.2-1ubuntu3.12` over `…3`), Debian 12 and Debian 13, including that the previous version was offered, simulated and installed again on each; and the finding that an Unbound reload is not reliable for listener changes (so removal restarts). C7 does not re-measure those.

## Rules for the run (same as C6)

Every EVIDENCE value is copied from the output that produced it; a retry is reported as a retry; a failing step is recorded as found and the run continues; no criterion is relaxed; a statement is printed as evidence only when its check passed. The run record lists what was fixture. A second run needs a new approval.

## How it would be started, once approved

A one-time push-triggered workflow as in C6 (`c7-life-live-once.workflow.yml.txt`: approval sentence and one-time marker in the head commit, pinned approved source, attempt 1 only), on a temporary branch `testing/c7-live-once` that is deleted afterwards; or a dispatch workflow if the operator prefers and puts it on the default branch. **Neither exists in `.github/workflows/` now.**
