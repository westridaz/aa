# R6.3 combined disposable-environment acceptance: OR-1, B5, B2 and the final-image checks (APPROVED 2026-12-21, EXECUTION IN PROGRESS)

Status: **approved by the operator 2026-12-21 14:43** for candidate `05167c1`, image digest `sha256:54ce96ce31ec3e14095dccd7a74fdf7a630d52289dfc0e5634d9c16f31bcb2f8`, including preparation of a disposable Ubuntu 24.04 guest with matching kernel modules or a supported generic kernel if IPVS is unavailable. It does not touch the KMS firewall, any existing TEST/DEV/production host, NPMplus or the dev manager; it uses no grant, certificate or protected branch; it does not repeat C0 to C8. B8 historical contact stays **unverified** and is not addressed here (`encrypted-dns-r63-b8-operator-checklist.md`).

## 0. IPVS availability, verified first

| Where | Result |
|---|---|
| This workspace (Linux 6.18.44-fc-v3140, Firecracker) | **Not available.** `CONFIG_IP_VS is not set` in `/proc/config.gz`; `/lib/modules` does not exist; `/proc/net/ip_vs` does not exist; no `modprobe`. B2 **cannot** run here. Conntrack is built in, which is not IPVS. |
| GitHub-hosted `ubuntu-24.04` runner kernel | **Not verified.** Nothing in the repository records it. Earlier C2 runs only proved a host-local VIP on `lo` ("no real director or DR packet path"). |
| The QEMU guest (Ubuntu 24.04 cloud image, own kernel) | **Not verified.** The guest boots its own kernel; whether it ships `ip_vs` modules depends on the image's kernel package. |

Therefore the run starts with a **side-effect-free gate (phase P0)** inside the guest: `uname -r`, `modprobe -n -v ip_vs`, then `modprobe ip_vs ip_vs_rr ip_vs_wrr`, `ls /proc/net/ip_vs`, `sysctl net.ipv4.vs.backup_only`, `apt-cache policy ipvsadm keepalived`. If `ip_vs` cannot be loaded in the guest, **P3 (B2) is not run and the run reports B2 as "not possible on this guest"**; it is not simulated and not marked passed. In that case the options are (a) a guest with a kernel that has IPVS (for example installing `linux-modules-extra` of the guest's kernel, or a generic-kernel image), decided by you, or (b) B2 on an existing TEST host, which this plan excludes. P1, P2 and P4 do not depend on IPVS and still run.

## 1. Pinned inputs
- Candidate manager image: `ghcr.io/westridaz/aa:sha-05167c1`, manifest list `sha256:54ce96ce31ec3e14095dccd7a74fdf7a630d52289dfc0e5634d9c16f31bcb2f8` (OR-1 safety-correction candidate `05167c1`, CI run `50807238241`, image run `50807238133` with the stamp check passed; agent `0.6.0-rc1-dev.af01975dda58`). A later candidate replaces it before approval.
- Agent identity: `agent/RELEASE` plus `-dev.<tree12>`, equal to the stamped build; printed first.
- Guest: Ubuntu 24.04 amd64 cloud image under QEMU/KVM on a GitHub-hosted runner (as C8): own kernel, own systemd, real `systemctl reboot`. A second guest only if B2 needs an IPVS-capable one.
- Workflow: a push-triggered one-time workflow in the C8 style (`.workflow.yml.txt` until approved, an approval sentence, one marker, attempt 1, no retry beyond what the C8 procedure allowed). **Not written yet**; it is written only after approval.

## 2. Phases and what must pass

**P0 gate and identity.** IPVS gate (section 0). Image digest, agent manifest and stamp equal the candidate. Fresh database. Management TLS up. Release lock on: `GET /api/encrypted-dns/release-eligibility` reports `locked: true`.

**P1 B5: fresh provisioning on web port 3000.** A fresh guest with no AdGuard Home. Enrol, provision from the manager. Pass: AdGuard Home installed by the agent, first-run wizard completed through port 3000 without error, **port 3000 closed after provisioning**, port 53 and the admin port as configured, `resolv.conf` and the stub resolver unchanged, DNS answers over UDP and TCP, idempotent second reconcile (no change), the manager shows the host in sync.

**P2 OR-1 on the final image (stock `remote-control.conf`, `control-enable: yes`, `control-interface: /run/unbound.ctl`).** Managed through the real product, on the real Unbound of the guest. Pass criteria:
1. Ordinary recursive Unbound, no zones: the proof endpoint reports complete evidence, `runtime.verified: true`, `root_hints: true`, zero forward zones, one stub (the root hints), and a config hash that includes the runtime set.
2. The agent ran only `unbound-control status`, `list_forwards` and `list_stubs` (execve audit in the guest, a disposable host, lists every `unbound-control` argv started by the agent's user). No other subcommand, no option.
3. A zone added **only at run time** (`unbound-control forward_add` done by the test setup as the operator would, not by the agent): the evidence is refused, `runtime.reason` names the zone; removing it restores qualification; a change between preview and apply makes the apply refuse as stale.
4. An explicit `forward-zone` or `stub-zone` declared in a file: refused with "explicit forward or stub zones are declared", **nothing asked of the process** (no `list_*` in the audit).
5. A control-disabled host (`control-enable: no`): behaviour and result identical to before OR-1 (qualified from the files, process not asked).
6. The operator's `remote-control.conf` byte-identical before and after every step; Unbound's remote control never disabled by the product.
Verbatim output of every command is kept.

**P3 B2 rollback and reboot (only if P0 found IPVS).** One scripted rollback test and one reboot test on a plain-DNS director plus backend plus the managed Unbound host. Record `ipvsadm -Ln --daemon` and `net.ipv4.vs.backup_only` before and after each reload. Rollback: apply a deliberately failing director change, show the previous configuration restored and the service set unchanged. Reboot: `systemctl reboot`; after boot the VIP, IPVS table, keepalived, AdGuard Home and managed Unbound return by themselves, DNS answers, no manual step. Single-director zone only (D4).

**P4 final-image checks that overlap.** Migration of an empty database; backend health; `GET /api/encrypted-dns/release-eligibility` on the provisioned deployment reports `eligible: true` **only if** every host reports fresh, clear observations (a host that has not answered must show up as a blocker; that is checked on purpose by stopping the agent for the observation window and seeing `agent_stale`); authorization endpoints answer 403 for every protocol and scope; no encrypted listener on the guest (`ss -ltnup` shows no 853, 443 DoH or 784); agent update to the stamped version succeeds; Release image contains no SQLite executable (the CI evidence step, re-printed). Everything is read-only apart from what P1 to P3 do.

## 3. Exclusions
No DoT, DoH or DoQ, no grant, no certificate, no KMS or real-network firewall change, no TEST/DEV/production host, no deployment, no merge, no protected-branch change, no C0 to C8 repetition, no waiver.

## 4. Evidence and honesty rules
Every value is printed in the job log; retries and changed tests are disclosed; no assertion is weakened; a phase that cannot run is reported as not run. The result is evidence for D5 (final-image acceptance) and for B5 and B2; it does not close B8 and does not grant production acceptance.

## 5. What I need from you before it runs
Approval of this plan, the candidate image digest after CI, and a decision on the B2 guest if P0 finds no IPVS (section 0).

## 6. As approved and as built (harness `docs/design/live-test/c8-image/`, mode `C8_MODE=r63`)
- **One runner, two sequential disposable guests**, both Ubuntu 24.04 QEMU/KVM, no existing host, no firewall change, no grant, no certificate. Reused qualified C8 components: the runner driver recipe, `c8_run.py` phases (`verify-images`, `gap3-*`, `chain-*`, `gap2-*`), `c8_lib.py` judging (fail-closed floors and prerequisites), the C3 operator fixture and `recon-prep.sh`. New phases only: `c5-plain`, `c5-after-reboot`, `release-lock`, `c5-restore`, `ipvs-gate`, `b5-fresh`, `or1`, `b2-rollback`, `b2-reboot`.
- **Guest 1** (earlier-release manager and agent, then the candidate): focused upgrade checks, not an empty database and not an already-current agent: earlier image seeded and enrolled, database backed up, the candidate image's own migration run on that database, the earlier agent upgraded to the stamped agent; then the managed Unbound chain, **real C5 plain upstream** (preview, apply, AdGuard Home list read back, 65 real queries whose query-log entries name `127.0.0.1:5335` as the answering upstream), a real reboot and the same resolution again, the release lock checks (authorization 403 for dot/doh/doq in both scopes, no grant row, no listener, eligibility with the agent stopped is NOT eligible and eligible again after restart), restore of the original upstream list, uninstall. Control-disabled OR-1 case is recorded here.
- **Guest 2** (fresh, provisioned by the candidate manager): `ipvs-gate` first (real modules or real kernel preparation; a real `ipvsadm` service is created and listed; failure means B2 is reported not possible and is never simulated), B5 fresh provisioning on port 3000, operator Unbound with stock `remote-control.conf`, adoption flow, **OR-1** with an execve audit of every `unbound-control` call (ordinary recursive qualifies with only `status`/`list_forwards`/`list_stubs`; a run-time-only forward is refused and named; an explicit forward zone is refused with nothing asked; operator files byte-identical), then **B2** rollback and reboot against a real IPVS table.
- Normal CI is not triggered: the one-time workflow lives on a branch outside `testing/**`, and its guard verifies that, relative to the candidate commit, only `docs/design/` differs, so the candidate (`agent/`, `backend/`, `frontend/`, `Dockerfile`, `release/`) is unchanged.
- Inventory recorded from the operator: 3,012 regression events including 1,073 Go PASS labels. Browser e2e: both attempts of CI run `50807238241` are preserved (attempt 1: 1 of 146 failed; attempt 2: 146 of 146 passed); the attempt-1 cause is not established and is not classified as proven flaky.
- Unchanged: B8 historical contact stays unverified; production security acceptance stays outstanding; ten production blockers stay open.

## 7. Results
(to be filled from the run log)
