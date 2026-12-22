# R6.3 final operator decision document

Status: **FROZEN CANDIDATE, WAITING FOR YOUR FINAL APPROVAL.** Written 2026-12-22 on `testing/c8`. Nothing in this document grants an acceptance, changes the register, deploys, merges, changes a firewall or touches any host. No further development, CI or live acceptance is planned.

## Operator decisions recorded 2026-12-22 (21:08 and 21:09 Paris time)

1. **Frozen candidate approved for technical qualification**: `b611445` / `sha256:b27871b0…`, with the documented **single-director support scope** (a stated limitation, not enforced by the product; see blocker 8). This is a technical qualification, not a production release approval.
2. **B8, scoped operator decision, NOT verified historical isolation.** Operator-measured on KMS: `aa-dev-manager` is exited (`Running=false`, finished `2026-12-21T16:46:01.435488128Z`, `RestartPolicy=no`), with no active container IP or published port; the IPv4 and IPv6 `DOCKER-USER` chains contain no additional rules; `aa-c4r1s1-test-manager` is also exited. The operator **accepts current DEV inactivity as operational containment**. **Historical contact stays unverified; network isolation if a manager is restarted stays unverified.** **Neither manager is to be restarted without a separate approved isolation review. No firewall change is authorized.** These measurements were supplied by the operator; Claude did not collect or verify them. Evidence collection section 2 below stays available but is no longer required for this decision.
3. **A1/A2 audit completed by static inspection** (`encrypted-dns-r63-lock-audit-a1-a2.md`), no run, no product change.
4. **Production security acceptance decided 2026-12-22 21:13**: all 16 CVE decisions (53 entries) accepted for the frozen candidate only, re-review 2027-01-08, expiry 2027-01-15, no automatic renewal, a fixed package ends the applicable acceptance, SQLite restores restricted to trusted internally generated backups (an operator procedure, not enforced by the product). Recorded in `docs/release/r63-security-review-and-acceptance-record.md` only; the TEST register and the frozen candidate are unchanged; handwritten signature still to be added. **Production deployment stays conditional** on the deployment checklist in that record (security conditions, `release-eligibility` `eligible: true`, single-director scope) and on the operator's separate final deployment approval, which has not been given.

5. **Production manager deployed by the operator on 2026-12-22** (operator-reported; `encrypted-dns-r63-production-deployment-record.md`): exact digest, healthy, lock on, `eligible=true`. Agents were not upgraded; B8 stays unverified.

## 0. The frozen candidate and the decisions asked of you

| | |
|---|---|
| Source stamp | `b6114453592539da0b3bc823a18a6261eb517fe1` (b611445) |
| Agent implementation commit | `b8923581f393d580ccedd1bdb06fdba352084d18`, agent `0.6.0-rc1-dev.25f8a3820750`, agent tree `25f8a3820750d180a1ceae8cc19dc3898a5e1a23` |
| Manager image | `ghcr.io/westridaz/aa@sha256:b27871b09801dae8f1dfc5745cac3c3da1ef8a530c26624b805514876c639106` |
| CI on the stamp | CI `51140427133` (8 of 8 jobs), release security `51140426758` (FIXABLE 0, UNREVIEWED 0, RELEASE BLOCKERS 0, ACCEPTED FOR TEST ONLY 53; the "evidence for the applicability statements" step passed on this image), image build `51140426745` |
| Regression inventory | **3,036** events preserved: Go 1,095 labels (0 FAIL), backend 1,659, browser e2e 146/146 (the harness self-tests are tracked separately) |
| `aa/main` | unchanged at `f73bfe5a885befb8b266c8f240eac061ae82ae6b` |
| OR-1 | closed by replay of the recorded audit arrays (`encrypted-dns-r63-b5-correction-and-targeted-acceptance.md` section 12) |

Documents committed after the stamp (this one, the harness, the B8 checklist, the fixtures) are documentation and test-harness files outside the shipped image's behaviour; they are not part of the frozen candidate's identity.

**Decisions asked of you (section 6 repeats them with boxes):** (1) B8: provide the evidence and choose the verdict, or accept "not verified" as a stated limitation; (2) production acceptance of the register findings (section 3), and where it is recorded; (3) the single-director scope statement (section 1, blocker 8); (4) approval of the release notes and procedure (section 4); (5) final approval to release, or not.

## 1. The ten original production blockers against the approved reduced R6.3 scope

Numbering follows `encrypted-dns-r63-release-readiness.md` section 3 (the list of ten formal blockers carried since R6.2.4). Scope: R6.3 ships managed Unbound, the plain loopback upstream (C5) and ordinary DNS management; **encrypted DNS stays locked** (R6.4 certificates and DoT, R6.5 DoH and DoQ, R6.6 encrypted multi-director HA).

### 1.1 What "locked" is, and what proves it (reused evidence)

1. **Issuance is refused** (L1, manager only): `encrypted.authorize()` raises for every protocol and scope; the API answers 403 and audits it. Live proof on the final candidate, phase `release-lock` **16/16 in all three live runs** (51143261417, 51146720205, 51149870630): dot, doh and doq in scopes test and release each return 403; no grant row and no enabled encrypted configuration; every agent reports `[]`; the eligibility report is eligible with the managed Unbound and the plain C5 upstream active; with the agent stopped the release is **not** eligible (`agent_unconfirmed`: unknown is never assumed clear); eligible again after a fresh observation; the checks created no grant; no listener on 853, 784, 443 or 8853 on the guest.
2. **Existing, restored or unconfirmed state blocks eligibility and nothing is silently revoked** (`encrypted-dns-r63-l1-release-lock.md`; 26 L1 tests plus the later L1 corrections in the 1,659 backend events, in CI on the stamp). The agent reports its grants as a list only when its store is confirmed (`activation.Reported()`; two corrections, red-first, section 6 of the targeted-acceptance document).
3. **The agent's encrypted capability flags are compiled off** (`certificates.Available`, the DoT/DoH/DoQ availability flags, the DoH gateway); an encrypted service kind is accepted only with a delivered grant, and no grant can be issued.

What the lock does **not** do, to be read before relying on it: (a) `PUT /api/encrypted-dns/zones/{zone}/{protocol}` still stores an enabled encrypted configuration (and `PUT /api/unbound/dot` a DoT wish refused without a grant); a stored configuration is inert without a grant but is reported as the blocker `config_enabled` and makes the release **ineligible**; (b) a grant already present in a database or on a host is not removed; it blocks eligibility until an administrator revokes it; (c) a manager restored from a backup that predates a grant withdraws it from hosts at the next reconcile (existing behaviour, disclosed by the eligibility report); (d) the lock is the deployment setting `ENCRYPTED_DNS_RELEASE_LOCK` (default on); a deployment that turns it off is itself a blocker; (e) the route-by-route audit (A1) and the plain-DNS service-port audit (A2) are now documented in `encrypted-dns-r63-lock-audit-a1-a2.md` by static inspection (no run): no path creates a grant or applies an encrypted service in a locked deployment; two paths store inert state that the eligibility check catches; the legacy plain-DNS list carries port 53 over UDP and TCP only as the manager builds it (the agent itself would accept another legacy port from a caller holding the manager's identity, and a dnsdist listen address is operator-editable). **Operator step in the release procedure: read `GET /api/encrypted-dns/release-eligibility` on the target manager and require `eligible: true`.**

### 1.2 The table

| # | Blocker | R6.3 status | Basis (existing evidence reused, nothing re-run) | Conditions and caveats |
|---|---|---|---|---|
| 1 | **B2 rollback and reboot** | **TECHNICALLY PASSED** on the R6.3 scope | Final-candidate live runs on a valid disposable director topology (real server 192.168.77.10 in its own namespace holding the VIP on loopback with ARP suppressed; director on bridge c8br0): **b2-rollback 32/32** in run 51146720205 and again in 51149870630, **b2-reboot 13/13** in 51149870630. Fault A (reload failure): apply failure, first agent line "was rolled back to the last known good", journal closed, configuration byte-identical, kernel table and drain state unchanged, VIP still answers real DNS, converges to the new scheduler by itself. Fault B (keepalived masked): genuine recovery failure, CRITICAL "also failed", journal kept at phase `rollback_failed`, never a successful-rollback claim, data path unchanged, recovers by itself once the fault is removed. `ipvsadm` table and daemon state and `net.ipv4.vs.backup_only` recorded before and after. The managed-Unbound host survived its one planned reboot (`chain-after-reboot` 10/10). | One director on one disposable guest (no second node, no VRRP failover). The earlier run (50826827083) failed this phase because the real server was `127.0.0.1:53` (direct routing cannot use loopback); that failure and its cause are preserved. The first execution of the final harness failed one counter check whose cause was not established; the check was replaced by the connection-table proof (both later executions 32/32). |
| 2 | **B5 fresh provisioning on web port 3000** | **TECHNICALLY PASSED** | Red-first run 50824645190 (defect shown), correction in `agent/internal/roles/adguard/adguard.go` (no transient "configuring" on unchanged passes), live run 50826827083: `b5-diag` 8/8 and `b5-fresh` 8/8, 180 s at 10 Hz: 171 direct samples all 200, 0 not-ready windows, one invocation id, one YAML hash, no restart, proxy only 401/200. Provisioning also passed on the final candidate (`a-provision` 13/13, `b-provision` 13/13). | B5 itself was not re-run on the final image: the final candidate differs from that run's only in the activation role and its tests. AdGuard Home pinned to `v1.0.3` on the guests; the installer-download path was not exercised. |
| 3 | **B8 DEV isolation** | **OPEN, with a scoped operator decision: current DEV inactivity accepted as operational containment. Historical contact UNVERIFIED. Isolation if restarted UNVERIFIED.** | Operator-measured on KMS (2026-12-22): both dev managers exited, restart policy `no`, no container IP or published port, no additional `DOCKER-USER` rules (IPv4 and IPv6). Not collected by Claude. | Not verified historical isolation. Neither manager may be restarted without a separate approved isolation review; no firewall change is authorized. A verdict of "verified: no contact" would still need all of A1 to A5 produced and clean. |
| 4 | Dual-stack encrypted interoperability | **Deferred to R6.4 / R6.5**, conditional on the lock | Needs real DoT/DoH/DoQ listeners. Lock evidence 1.1; managed Unbound listens on loopback only; no encrypted listener on the live guests. | Valid only while the release is eligible (1.1). |
| 5 | DoH external admin exposure | **Deferred to R6.5**, conditional on the lock | Needs the DoH gateway (locked). A2 (static audit): the plain-DNS service list as built by the manager is port 53 UDP and TCP only. | Operator-editable dnsdist listen addresses and a hand-crafted agent call can differ; both need administrator rights. |
| 6 | Client identity | **Deferred to R6.5**, conditional on the lock | Concerns identity behind encrypted gateways. Plain DNS uses direct routing and keeps client addresses; Unbound sees AdGuard Home by design. | None beyond the lock. |
| 7 | Certificate renewal and generation race | **Deferred to R6.4**, conditional on the lock | Certificate role compiled off, no grant can be issued, no certificate is used; the five trust domains stay separate. Phase `release-lock` shows no grant and no listener. | The DoT key-copy readability question stays open for R6.4 (`encrypted-dns-r63-c6.md` section 3). |
| 8 | Multi-director and multi-backend HA | **Split.** Encrypted HA deferred to R6.6. Multi-director automatic agent upgrade: **out of R6.3 scope by decision D4; the documented single-director support scope was approved by the operator on 2026-12-22** | D4 (2026-12-21). All B2 evidence is single-director. | **The product does not enforce this**: the manager allows several directors in one zone (it only requires one mode per zone). The scope is a **stated limitation, not a technical restriction**: with two directors a peer's unconfirmed `prepared`/`installed` upgrade record blocks the other's automatic upgrade (forced update needed). Approved as documented (2026-12-22); the release notes state it. |
| 9 | DoQ/QUIC limits | **Deferred to R6.5**, conditional on the lock | DoQ listener locked. | Valid only while eligible. |
| 10 | Production security assessment | **DECIDED 2026-12-22 (accepted for the frozen candidate, conditional, expiry 2027-01-15); deployment checks pending** | Section 3: 53 register entries, 16 CVEs, all accepted for isolated TEST only; no production acceptance exists. Release security on the stamp: FIXABLE 0, UNREVIEWED 0, RELEASE BLOCKERS 0. | Acceptance recorded in the signed record only; register unchanged. Conditions C1 to C9 of that record must be confirmed on the real deployment. |

Also closed or recorded in this release cycle, not numbered blockers: **L1** (lock) CI-qualified and live-proven (1.1); **OR-1** closed by replay (section 12 of the targeted-acceptance document); **C5** plain upstream live (c5-plain 11/11, c5-restore 5/5, reused); **agent update leg** passed on the final candidate (part U); **strict uninstall** `chain-uninstall` 24/24 in all three runs; **GAP-2** 23/23 and **gap2-fixture** 34/34 on the final candidate.

## 2. B8: read-only operator commands for your KMS environment (optional since the scoped decision of 2026-12-22; kept for a later isolation review)

**Rules for this procedure.** Everything below is read-only. I did not run any of it. It contains **no firewall change** (no `iptables -I/-A/-D/-F`, no rule from the earlier proposal, no chain creation), **no probe from the container to any address, and no connection test to any production agent**. Where an answer exists only on a production host, that item is optional and stays "not verified" if you choose not to look. The earlier checklist (`encrypted-dns-r63-b8-operator-checklist.md`) part B (apply the ruleset, run probes) is **withdrawn**; do not use `dev-isolation-inspect.sh`'s printed "PROPOSED" section. Environment as documented: KMS `10.0.10.30`, container `aa-dev-manager`, published `:8082`, bridge `br-aa-dns-dev` (`172.22.0.0/16`), NPMplus `10.0.10.115`, volume `aa_dev_data` (database `/data/adguard_admin.db`), dev agents TEST-LB `10.0.1.170`, TEST-DNS `10.0.1.175`, CLEAN-LB `10.0.1.180`, CLEAN-DNS `10.0.1.185`.

### 2.0 Set the window first (on KMS, as a user that may run docker and read the journal)
```bash
# the run window of the dev manager, with timezone; fill both in
export WIN_START="2026-12-DD HH:MM:SS"   # when the dev manager first ran with its isolation rules absent
export WIN_END="2026-12-DD HH:MM:SS"     # when you removed it, or now
mkdir -p ~/b8-evidence && cd ~/b8-evidence && date -Is | tee 00-collected-at.txt
```

### 2.1 A1: the dev manager's own records (reads a COPY of the database)
```bash
mkdir -p a1-data-copy && docker cp aa-dev-manager:/data/. ./a1-data-copy/ && ls -l a1-data-copy | tee a1-files.txt
# copy docs/design/live-test/b8_db_audit.py from the repository next to this folder (read-only; it opens the copy with mode=ro)
python3 -I b8_db_audit.py ./a1-data-copy/adguard_admin.db | tee a1-db-audit.txt
```
Pass means: the only non-loopback addresses anywhere in the database are exactly the four above (`unexpected non-loopback addresses: none`). `docker cp` only reads the volume; the container keeps running unchanged. (Tested by me against a database created from the repository's own models, not against yours.)

### 2.2 A2: every outbound target the dev manager logged
```bash
docker inspect -f 'log driver: {{.HostConfig.LogConfig.Type}}  config: {{.HostConfig.LogConfig.Config}}  started: {{.State.StartedAt}}  restarts: {{.RestartCount}}' aa-dev-manager | tee a2-log-config.txt
docker logs --timestamps --since "$WIN_START" --until "$WIN_END" aa-dev-manager > a2-manager.log 2>&1; wc -l a2-manager.log; head -n 1 a2-manager.log; tail -n 1 a2-manager.log
grep -oE '(https?://)?([0-9]{1,3}\.){3}[0-9]{1,3}(:[0-9]+)?' a2-manager.log | sort | uniq -c | sort -rn | tee a2-targets.txt
```
Pass means: only the four dev agents (plus `172.22.0.1` or other addresses you can explain). **Limit:** if the first log line is later than `WIN_START` (rotation, container recreated) or the log carries no outbound request lines at all, A2 **cannot be produced** and must be reported so; an empty target list is not evidence of no contact unless the log is shown to record outbound calls (it should contain at least the four dev agents).

### 2.3 A3: KMS-side flow evidence (retained records only)
```bash
sudo conntrack -L -s 172.22.0.0/16 2>/dev/null | tee a3-conntrack-now.txt       # only live entries; shows nothing about the past
sudo journalctl -k --since "$WIN_START" --until "$WIN_END" --no-pager | grep -E '172\.22\.|br-aa-dns-dev' | tee a3-kernel-journal.txt
sudo iptables -L DOCKER-USER -n -v -x --line-numbers 2>&1 | tee a3-docker-user-counters.txt   # counters since the chain was last reset
sudo ls -l /var/log/ulog* /var/log/netflow* /var/lib/nfdump* 2>&1 | tee a3-flow-log-files.txt      # whether any flow log exists
```
Pass means: no flow to an address outside the four. If no flow log was retained, write "no flow records exist for the window"; that is "not verified", not "no contact".

### 2.4 A4: production agents (optional, on-host, read-only, no connection from me or from the dev manager)
You decide whether to look at all. If you do, run on the production agent hosts you can already reach in your normal way:
```bash
sudo journalctl -u adguard-admin-agent --since "$WIN_START" --until "$WIN_END" --no-pager > a4-$(hostname)-agent.log
grep -cE '10\.0\.10\.30|172\.22\.' a4-$(hostname)-agent.log          # attempts from KMS or the dev bridge
grep -cE "$PROD_MANAGER_IP" a4-$(hostname)-agent.log                    # positive control (export PROD_MANAGER_IP first): the production manager's own connections must appear
```
Pass means: zero lines from `10.0.10.30` or `172.22.` **and** the positive control shows the production manager's connections are logged at all (otherwise the journal cannot show a rejected handshake and A4 is "not verified"). I do not know whether the agent logs rejected handshakes; the positive control tells you.

### 2.5 A5: the four dev agents (read-only, on each)
```bash
sudo journalctl -u adguard-admin-agent --since "$WIN_START" --until "$WIN_END" --no-pager | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | sort | uniq -c | sort -rn | tee a5-$(hostname)-peers.txt
```
Pass means: only the dev manager's address (the container or `10.0.10.30`, depending on NAT) appears as a peer.

### 2.6 Current isolation, read-only (what is in place now; nothing is changed or probed)
```bash
docker inspect aa-dev-manager -f '{{json .NetworkSettings.Networks}}' | python3 -m json.tool | tee b1-networks.txt
docker network inspect "$(docker inspect -f '{{range $n,$v := .NetworkSettings.Networks}}{{$n}} {{end}}' aa-dev-manager | awk '{print $1}')" | tee b2-network.txt
docker port aa-dev-manager | tee b3-published-ports.txt
sudo iptables -S DOCKER-USER | tee b4-docker-user-v4.txt
sudo ip6tables -S DOCKER-USER 2>&1 | tee b5-docker-user-v6.txt
sudo iptables -S 2>&1 | grep -c AA-DNS-DEV | tee b6-leftover-chain.txt
sudo ss -lntp | grep -E ':8082\b' | tee b7-listeners.txt
```
Reading it: if `DOCKER-USER` holds no rule scoped to `172.22.0.0/16` that drops its traffic, **current isolation is not established**. That is a fact about the dev environment, not a product defect; whether to establish it (by your own change-controlled firewall work, outside this release) or to record B8 as open is your decision (section 6). Nothing in the R6.3 live evidence used the dev manager (the live runs used GitHub runner VMs and disposable guests; which manager served the operator-supplied C1 to C4 TEST runs is not recorded).

### 2.7 Hand-back and verdict wording
Keep the folder, and record `sha256sum * > SHA256SUMS`. Verdict: **"verified: no contact"** only if A1, A2, A3, A4 and A5 are all produced and clean; **"not verified"** if any is missing or cannot show what it claims (state which); **"contact occurred"** with the evidence if any shows it. Until then: B8 open, and the release notes say that it cannot be claimed that production agents were never contacted.

## 3. Production security decision table (53 register entries, 16 CVEs)

Source: `docs/release/finding-register.json` (unmodified; Trivy 0.58.1; base `python:3.14-slim`, Debian 13.8). **Every entry is accepted for isolated TEST qualification only; none is accepted for production.** None has a fix in Debian 13 at the scan time (the gate fails any finding that has one). On the stamp: FIXABLE 0, UNREVIEWED 0, RELEASE BLOCKERS 0, 53 accepted for TEST only. Applicability: 48 entries "limited", 5 "not applicable". Expiry exists only on **6 entries** (CVE-2026-91094, -119586, -146838, -154739, -154740: **2027-01-15**, with re-review by 2027-01-08 stated for the last three); the other **47 entries have no expiry date** in the register (they carry no `reassess_when` either). "Residual risk" and "Recommendation" columns are my assessment for your decision, not acceptances.

| CVE | Entries | Packages | Applicability | Expiry in register | Mitigation evidence (register) | Residual risk (my assessment) | Recommendation (no acceptance granted) |
|---|---|---|---|---|---|---|---|
| CVE-2025-69720 | 4 | libncursesw6, libtinfo6, ncurses-base, ncurses-bin | limited | none in register | No path lets a remote or API user supply terminfo or curses input; every set-id bit is cleared in the image (Dockerfile runtime-prepared stage fails the build otherwise; release-security step 'evidence for the applicability statements' verifies none exists in the exported filesystem). Evidence: static: backend has no curses use | Low. Terminal-description overflow; no terminal, no curses use (static), set-id bits cleared; reaching it needs a local user feeding terminfo to an ncurses tool inside the container. Debian marks it no-dsa (minor). | Accept for production, conditional. |
| CVE-2026-119373 | 1 | libsqlite3-0 | limited | none in register | The application defines no FTS5 table. The one way untrusted SQLite data reaches the library is a backup restore, which now refuses any file that declares a virtual table before the integrity check can touch it (backend/app/backup.py, tested). Evidence: backend/tests/test_backup.py::test_a_file_that_declares_a_virtual_table_is_refused_before_anything_touches_it | Low-moderate. Needs an FTS5 table. None is declared; the only untrusted SQLite input is the administrator-only backup restore, which refuses a virtual-table declaration before parsing (tested). Residual risk is a bug in that guard. | Accept for production, conditional. |
| CVE-2026-119374 | 1 | libsqlite3-0 | limited | none in register | Same entry point and same mitigation: only an administrator can upload a backup, and a file with a virtual table is refused before any statement that could parse it (tested). Evidence: backend/tests/test_backup.py::test_a_file_that_declares_a_virtual_table_is_refused_before_anything_touches_it | Low-moderate. Same entry point and guard as 119373; the impact class is worse (code execution from a corrupted index), so the guard test is the single control. Keep the test as a release gate. | Accept for production, conditional. |
| CVE-2026-119379 | 1 | libsqlite3-0 | not_applicable | none in register | Python's sqlite3 module does not expose the SQLite session extension, and the application applies no changeset. Evidence: backend/tests/test_backup.py::test_a_file_that_declares_a_virtual_table_is_refused_before_anything_touches_it | Very low. Session-extension flaw; Python's sqlite3 does not expose the extension and the application applies no changeset. | Accept for production. |
| CVE-2026-119586 | 1 | libsqlite3-0 | not_applicable | 2027-01-15 | No SQLite shell in the image; the application executes no program and no SQL text from a file; restore uses only the library API on a read-only connection; every set-id bit is cleared; the service runs as uid 10001. The release-security evidence step fails the run if any SQLite executable appears in the image or if the ... Evidence: release-security run on the final R6.2.7 commit, step 'evidence for the applicability statements in the finding register' (items 7 and 8: installed packages, no SQLite executable in the image ... | Very low. Flaw in the sqlite3 command-line shell (.recover); the image contains no SQLite executable (checked on the final image by the release-security evidence step). Operators must not run the sqlite3 shell with .recover on an untrusted backup. | Accept for production; keep the date. |
| CVE-2026-146838 | 2 | libc-bin, libc6 | limited | 2027-01-15 | No CP1255 locale exists or can be installed in the image; the image environment fixes LANG=C.UTF-8; the application neither selects a locale nor calls the affected functions; the application accepts no charset parameter that reaches libc. Not mitigated by removing the gconv modules (not done: no image change). Evidence: read-only exposure check of the candidate image ghcr.io/westridaz/aa@sha256:f68f1455f316e8983a716d3948b5d99e5e6d9b091e80e0aa0cadd3501871d46d (CI run 51139668879 on branch ... | Low. Needs a CP1255 locale (only yi_US). The image holds only C.utf8, no locale source to build one, LANG=C.UTF-8, and the application selects no locale. The CP1255/CP1258 gconv modules ARE present, so it is 'limited', not 'not applicable'. Optional hardening (delete those two modules) was not done: it needs an image change. | Accept for production, conditional; re-review by 2027-01-08. |
| CVE-2026-154739 | 1 | libsqlite3-0 | limited | 2027-01-15 | FTS5 code is reached only through a declared virtual table. The application defines none and runs no MATCH query (tested). The one way untrusted SQLite data reaches the library is the administrator-only backup restore, which reads the stored schema from the raw bytes and refuses any file that declares a virtual table before any ... Evidence: backend/tests/test_backup.py::test_a_file_that_declares_a_virtual_table_is_refused_before_anything_touches_it; backend/tests/test_r63_sqlite_fts_scope.py (no FTS table or MATCH query in the backend; ... | Low-moderate. FTS5 NEAR heap overflow; no upstream release contains a fix (affects SQLite through 3.55.0). Same guard and tests as 119373 plus test_r63_sqlite_fts_scope.py. | Accept for production only as a short, dated decision; re-review by 2027-01-08. |
| CVE-2026-154740 | 1 | libsqlite3-0 | limited | 2027-01-15 | Same entry point and same mitigation as CVE-2026-154739: no FTS5 table and no MATCH query in the application, and an uploaded backup that declares a virtual table is refused before any statement that could parse its index (tested). Not a waiver of the finding: it stays open until Debian or SQLite ships a fix. Evidence: backend/tests/test_backup.py::test_a_file_that_declares_a_virtual_table_is_refused_before_anything_touches_it; backend/tests/test_r63_sqlite_fts_scope.py (no FTS table or MATCH query in the backend; ... | Low-moderate. FTS5 prefix-merge heap overflow, code execution possible; no upstream fix. Reachability identical to 154739. Highest impact class in the set; the control is the restore guard. | Accept for production only as a short, dated decision; re-review by 2027-01-08. |
| CVE-2026-16742 | 2 | libsystemd0, libudev1 | not_applicable | none in register | The image carries no systemd-homed (verified from the exported filesystem). Evidence: release-security: applicability evidence step | Very low. Flaw is in systemd-homed, which is absent; only libsystemd0 and libudev1 are present and no init runs in the container. | Accept for production. |
| CVE-2026-54369 | 1 | libacl1 | limited | none in register | every set-id bit is cleared in the image (Dockerfile runtime-prepared stage fails the build otherwise; release-security step 'evidence for the applicability statements' verifies none exists in the exported filesystem); the data volume is the application's own, not shared with untrusted users. Evidence: static review of docker-entrypoint.py | Low. Needs a privileged process applying ACLs recursively over attacker-controlled directories; the application calls no libacl function. Evidence is a static review of docker-entrypoint.py (weaker than the run-time evidence steps of the others). Debian may fix it in the next point release. | Accept for production, conditional; re-scan after Debian 13.9. |
| CVE-2026-76642 | 9 | util-linux family (9): bsdutils, libblkid1, liblastlog2-2, libmount1, libsmartcols1, libuuid1, login, mount, util-linux | limited | none in register | every set-id bit is cleared in the image (Dockerfile runtime-prepared stage fails the build otherwise; release-security step 'evidence for the applicability statements' verifies none exists in the exported filesystem); deploy without --privileged and without CAP_SYS_ADMIN (the compose files add no capability); the service runs ... Evidence: release-security: set-id evidence step; Dockerfile prep stage | Low. Needs a local user running the set-uid mount program; every set-id bit is cleared (build fails otherwise) and the service runs as uid 10001 without capabilities. No network path. | Accept for production, conditional. |
| CVE-2026-78408 | 9 | util-linux family (9): bsdutils, libblkid1, liblastlog2-2, libmount1, libsmartcols1, libuuid1, login, mount, util-linux | limited | none in register | deploy without --privileged and without CAP_SYS_ADMIN (the compose files add no capability); the service runs as uid 10001 after the entrypoint's root phase; no host namespace, PID namespace or cgroup of the host is shared with the container (compose files). Evidence: deployment review; release-security inspect step | Low. nsenter --join-cgroup; needs CAP_SYS_ADMIN or a shared namespace. Valid only while the container is deployed without --privileged, without CAP_SYS_ADMIN and without a shared host namespace (the compose files do this). A deployment that differs voids the argument. | Accept for production, conditional. |
| CVE-2026-78409 | 9 | util-linux family (9): bsdutils, libblkid1, liblastlog2-2, libmount1, libsmartcols1, libuuid1, login, mount, util-linux | limited | none in register | every set-id bit is cleared in the image (Dockerfile runtime-prepared stage fails the build otherwise; release-security step 'evidence for the applicability statements' verifies none exists in the exported filesystem); deploy without --privileged and without CAP_SYS_ADMIN (the compose files add no capability); the service runs ... Evidence: release-security: set-id evidence step; Dockerfile prep stage | Low. X-mount.subdir symlink escape; same local-user/set-uid precondition as 76642. | Accept for production, conditional. |
| CVE-2026-78410 | 9 | util-linux family (9): bsdutils, libblkid1, liblastlog2-2, libmount1, libsmartcols1, libuuid1, login, mount, util-linux | limited | none in register | every set-id bit is cleared in the image (Dockerfile runtime-prepared stage fails the build otherwise; release-security step 'evidence for the applicability statements' verifies none exists in the exported filesystem); deploy without --privileged and without CAP_SYS_ADMIN (the compose files add no capability); the service runs ... Evidence: release-security: set-id evidence step; Dockerfile prep stage | Low. Restricted bind-mount redirection; same precondition as 76642. | Accept for production, conditional. |
| CVE-2026-91094 | 1 | dpkg | limited | 2027-01-15 | Every set-id bit is cleared in the image (0 found); the entrypoint starts as root only to repair the data volume and then drops to uid 10001; compose adds no-new-privileges and cap_drop ALL with only the capabilities the one-time uid drop needs; no package manager is invoked at runtime. The release-security evidence step fails ... Evidence: release-security dispatch run 49659498507 on the published image ghcr.io/westridaz/aa@sha256:d3e802c104b98c5cbe5ff2c955ebcbd9ff91c0c53f946389aee7930c1ed010b1 (step: evidence for the applicability ... | Low. Needs dpkg-source to unpack an attacker-supplied source package; dpkg-dev, libdpkg-perl, quilt and patch are absent and the release-security step fails if they appear. No path accepts Debian packages. | Accept for production, conditional; renew or retire before 2027-01-15. |
| CVE-2026-9538 | 1 | perl-base | not_applicable | none in register | Archive/Tar.pm is absent from the image (verified from the exported filesystem). Evidence: release-security: applicability evidence step | Very low. Archive::Tar flaw; Archive/Tar.pm is absent from the image and no Perl runs. | Accept for production. |

**How to read the recommendations.** "Accept for production, conditional" means: acceptable for the R6.3 surface, provided the stated conditions hold at deployment. Conditions common to all: the image's set-id bits stay cleared; deploy without `--privileged`, without `CAP_SYS_ADMIN` and without a shared host namespace; no SQLite shell, dpkg-source, quilt or Archive::Tar enters the image; the application keeps starting no process and selecting no locale (all enforced by the release-security evidence step and tests, which passed on the stamp). Each accepted finding should carry a re-review date: 47 entries have none today.

**Overall recommendation (not an acceptance):** production acceptance of all 16 CVEs is defensible on the evidence (every one needs a local, privileged or file-format precondition the deployed container does not offer; the SQLite pair is the only one reachable from outside, and only through the administrator-only backup restore guard). Two points weigh against doing it silently: (1) all evidence was written for TEST and the 47 older entries have no date; (2) CVE-2026-154740 can allow code execution and has no upstream fix. A reasonable position: accept with a single dated re-review (suggested: 2027-01-08, the date already used), re-scan on Debian 13.9, and treat the SQLite pair as the condition that decides the next decision.

**Where an acceptance would be recorded (your choice).** (a) In section 6 of this document, signed, leaving the register and the frozen candidate untouched (my recommendation: the register states "TEST only" and the checker is built around it; the release record then points to your signed decision); or (b) by editing the register, which changes the repository, needs its own CI cycle and a new stamp, and may change the image digest. I will do (b) only if you instruct it.

### 3.1 The 53 entries
| # | CVE | Package | Installed | Applicability | Expiry |
|---|---|---|---|---|---|
| 1 | CVE-2025-69720 | libncursesw6 | 6.5+20250216-2 | limited | none |
| 2 | CVE-2025-69720 | libtinfo6 | 6.5+20250216-2 | limited | none |
| 3 | CVE-2025-69720 | ncurses-base | 6.5+20250216-2 | limited | none |
| 4 | CVE-2025-69720 | ncurses-bin | 6.5+20250216-2 | limited | none |
| 5 | CVE-2026-119373 | libsqlite3-0 | 3.46.1-7+deb13u2 | limited | none |
| 6 | CVE-2026-119374 | libsqlite3-0 | 3.46.1-7+deb13u2 | limited | none |
| 7 | CVE-2026-119379 | libsqlite3-0 | 3.46.1-7+deb13u2 | not_applicable | none |
| 8 | CVE-2026-119586 | libsqlite3-0 | 3.46.1-7+deb13u2 | not_applicable | 2027-01-15 |
| 9 | CVE-2026-146838 | libc-bin | 2.41-12+deb13u6 | limited | 2027-01-15 |
| 10 | CVE-2026-146838 | libc6 | 2.41-12+deb13u6 | limited | 2027-01-15 |
| 11 | CVE-2026-154739 | libsqlite3-0 | 3.46.1-7+deb13u2 | limited | 2027-01-15 |
| 12 | CVE-2026-154740 | libsqlite3-0 | 3.46.1-7+deb13u2 | limited | 2027-01-15 |
| 13 | CVE-2026-16742 | libsystemd0 | 257.13-1~deb13u1 | not_applicable | none |
| 14 | CVE-2026-16742 | libudev1 | 257.13-1~deb13u1 | not_applicable | none |
| 15 | CVE-2026-54369 | libacl1 | 2.3.2-2+b1 | limited | none |
| 16 | CVE-2026-76642 | bsdutils | 1:2.41.5-0+deb13u1 | limited | none |
| 17 | CVE-2026-76642 | libblkid1 | 2.41.5-0+deb13u1 | limited | none |
| 18 | CVE-2026-76642 | liblastlog2-2 | 2.41.5-0+deb13u1 | limited | none |
| 19 | CVE-2026-76642 | libmount1 | 2.41.5-0+deb13u1 | limited | none |
| 20 | CVE-2026-76642 | libsmartcols1 | 2.41.5-0+deb13u1 | limited | none |
| 21 | CVE-2026-76642 | libuuid1 | 2.41.5-0+deb13u1 | limited | none |
| 22 | CVE-2026-76642 | login | 1:4.16.0-2+really2.41.5-0+deb13u1 | limited | none |
| 23 | CVE-2026-76642 | mount | 2.41.5-0+deb13u1 | limited | none |
| 24 | CVE-2026-76642 | util-linux | 2.41.5-0+deb13u1 | limited | none |
| 25 | CVE-2026-78408 | bsdutils | 1:2.41.5-0+deb13u1 | limited | none |
| 26 | CVE-2026-78408 | libblkid1 | 2.41.5-0+deb13u1 | limited | none |
| 27 | CVE-2026-78408 | liblastlog2-2 | 2.41.5-0+deb13u1 | limited | none |
| 28 | CVE-2026-78408 | libmount1 | 2.41.5-0+deb13u1 | limited | none |
| 29 | CVE-2026-78408 | libsmartcols1 | 2.41.5-0+deb13u1 | limited | none |
| 30 | CVE-2026-78408 | libuuid1 | 2.41.5-0+deb13u1 | limited | none |
| 31 | CVE-2026-78408 | login | 1:4.16.0-2+really2.41.5-0+deb13u1 | limited | none |
| 32 | CVE-2026-78408 | mount | 2.41.5-0+deb13u1 | limited | none |
| 33 | CVE-2026-78408 | util-linux | 2.41.5-0+deb13u1 | limited | none |
| 34 | CVE-2026-78409 | bsdutils | 1:2.41.5-0+deb13u1 | limited | none |
| 35 | CVE-2026-78409 | libblkid1 | 2.41.5-0+deb13u1 | limited | none |
| 36 | CVE-2026-78409 | liblastlog2-2 | 2.41.5-0+deb13u1 | limited | none |
| 37 | CVE-2026-78409 | libmount1 | 2.41.5-0+deb13u1 | limited | none |
| 38 | CVE-2026-78409 | libsmartcols1 | 2.41.5-0+deb13u1 | limited | none |
| 39 | CVE-2026-78409 | libuuid1 | 2.41.5-0+deb13u1 | limited | none |
| 40 | CVE-2026-78409 | login | 1:4.16.0-2+really2.41.5-0+deb13u1 | limited | none |
| 41 | CVE-2026-78409 | mount | 2.41.5-0+deb13u1 | limited | none |
| 42 | CVE-2026-78409 | util-linux | 2.41.5-0+deb13u1 | limited | none |
| 43 | CVE-2026-78410 | bsdutils | 1:2.41.5-0+deb13u1 | limited | none |
| 44 | CVE-2026-78410 | libblkid1 | 2.41.5-0+deb13u1 | limited | none |
| 45 | CVE-2026-78410 | liblastlog2-2 | 2.41.5-0+deb13u1 | limited | none |
| 46 | CVE-2026-78410 | libmount1 | 2.41.5-0+deb13u1 | limited | none |
| 47 | CVE-2026-78410 | libsmartcols1 | 2.41.5-0+deb13u1 | limited | none |
| 48 | CVE-2026-78410 | libuuid1 | 2.41.5-0+deb13u1 | limited | none |
| 49 | CVE-2026-78410 | login | 1:4.16.0-2+really2.41.5-0+deb13u1 | limited | none |
| 50 | CVE-2026-78410 | mount | 2.41.5-0+deb13u1 | limited | none |
| 51 | CVE-2026-78410 | util-linux | 2.41.5-0+deb13u1 | limited | none |
| 52 | CVE-2026-91094 | dpkg | 1.22.22 | limited | 2027-01-15 |
| 53 | CVE-2026-9538 | perl-base | 5.40.1-6+deb13u1 | not_applicable | none |

## 4. R6.3 release notes, upgrade and rollback

### 4.1 Release notes (R6.3, candidate `0.6.0-rc1-dev.25f8a3820750`)

**What is in R6.3.** Managed Unbound (read-only discovery; native installation on fresh agent-managed hosts, off by default; safe adoption of an existing Unbound; a typed configuration lifecycle for 17 catalogued options; update, release, removal and uninstall lifecycles; role qualification), the plain loopback AdGuard Home upstream through Unbound (C5), and ordinary DNS management (servers, zones, records, filters, load balancers and plain-DNS directors, provisioning, backups). Corrections in this cycle: fresh AdGuard provisioning on web port 3000 no longer reports a transient "configuring" (B5); the agent reports its encrypted-DNS grants as an empty list when its store is confirmed empty and as unknown otherwise (L1).

**Encrypted DNS is locked.** DoT, DoH and DoQ, certificate activation and the DoH gateway are deferred to R6.4 to R6.6. No authorization can be issued (HTTP 403, audited); `GET /api/encrypted-dns/release-eligibility` tells whether a deployment is clean; the page shows "locked".

**Supported scope.** Single-director zones; the managed Unbound feature is evidenced on Ubuntu 24.04 only (C5 to C8); managed install on amd64 Ubuntu 26.04/24.04/22.04 and Debian 13/12 was verified on real VMs in C2.

**Known limitations (none closed):**
1. B8 (dev manager isolation) is open. Historical contact is unverified: it cannot be claimed that production agents were never contacted by the dev manager. The operator accepted the current inactivity of the dev managers (both exited, restart policy `no`, no published port) as operational containment; isolation if one is restarted is unverified, and neither may be restarted without a separate approved isolation review.
2. Security: the 53 findings in the base image (16 CVEs) were accepted by the operator for this candidate only, re-review 2027-01-08, expiry 2027-01-15, no automatic renewal; a fixed package ends the applicable acceptance. SQLite condition: restore only trusted, internally generated backups (operator procedure; the product accepts any file from an administrator, with the virtual-table guard as the technical backstop).
3. Multi-director zones are not supported in R6.3 and not blocked by the product (an unconfirmed peer upgrade record blocks the other director's automatic upgrade; a forced update is needed).
4. The lock does not remove grants that already exist; they block eligibility until revoked. A stored encrypted configuration is inert but also blocks eligibility. A manager restored from a backup that predates a grant withdraws the grant from hosts at the next reconcile.
5. Manager and agent are upgraded together: an older agent rejects the newer manager's `attempt_id` field (HTTP 400, nothing changed, the apply is refused).
6. Operator-owned (non-managed) Unbound is refused for the AdGuard upstream (HTTP 409, "no ready managed Unbound installation", nothing changed); a host with remote control enabled is not modified or disabled.
7. Release and rollback failure reporting: a failed put-back reload is reported without the full cause; the apply path can say "ROLLBACK FAILED" when only the post-rollback verification probes timed out; when a background hold makes the agent answer 429, the manager shows only a bare refusal.
8. C7: `retained_packages` can list a recorded dependency that is no longer installed (check the before/after inventory); package rollback depends on the archive still offering the old version.
9. Standalone Unbound on a load balancer without a server record is deferred.
10. Evidence limits: Ubuntu 24.04 is the only live-evidenced platform for C5 to C8; the disposable-guest IPv6 preparation is not evidence for hosts with working IPv6; C1 to C4 live evidence is operator-supplied, not independently captured; B5 ran with AdGuard Home pinned to `v1.0.3` (the installer-download path was not exercised); the control-disabled Unbound case and the explicit-zone refusal are unit-tested only; B2 was shown on one director on a disposable guest.
11. Test records: the two unclassified browser e2e findings of run `50688031742` (and C7 run `50640931497`); the disclosed C6 and C7 harness exceptions; the failed attempts of the final acceptance (runs 50826827083, 51143261417, 51146720205, 51149870630) are preserved; the commit message of the B5 correction carries the placeholder "50822xxxx" (the real red-first run is 50824645190); OR-1 is closed by replay of the recorded full audit arrays, with the audit assertion clarified for the existing C4 readback commands (the live harness run with the corrected assertion was not repeated).
12. The ten production blockers and the 53 TEST-only acceptances stay recorded as they are; blockers 4 to 7 and 9 are deferred only while the lock is proven (1.1).

### 4.2 Upgrade (operator procedure; nothing here has been run by me against your environment)
1. **Pre-checks.** Record the current manager image digest and agent versions (Fleet → Hosts). Take the backup the README prescribes: the `adguard_admin_data` volume **together with** `.env` (the volume holds the CA every agent trusts; `FERNET_KEY` unlocks it). If you use the application's own backup feature, take one as well.
2. **Lock pre-check on the current deployment** (read-only): `GET /api/encrypted-dns/release-eligibility` as an administrator. If it lists blockers (an existing grant, an enabled encrypted configuration, an unconfirmed host), decide before upgrading: revoke an existing grant explicitly (nothing revokes it for you), or accept that the release is not eligible.
3. **Pin the image by digest** in your compose file or `.env`: `ghcr.io/westridaz/aa@sha256:b27871b09801dae8f1dfc5745cac3c3da1ef8a530c26624b805514876c639106` (sign in with `docker login ghcr.io` first). Then `docker compose pull && docker compose up -d --force-recreate`. The database gets additive columns only. Leave `ENCRYPTED_DNS_RELEASE_LOCK` unset (default on). Hard-refresh the browser.
4. **Update the agents together with the manager.** With `AGENT_AUTO_UPDATE` on (the compose default) agents are offered the update; otherwise use **Update agent** per host. Expected agent version `0.6.0-rc1-dev.25f8a3820750`. Do one director at a time; with two directors in one zone see limitation 3.
5. **Verify.** `GET /api/encrypted-dns/release-eligibility` returns `eligible: true` with no blockers; every host shows the new agent version and is in sync; DNS answers through AdGuard Home (and Unbound where enabled); managed-Unbound features stay off per host until you enable them.

### 4.3 Rollback
- **Manager:** redeploy the previous image digest recorded in step 1 (`docker compose up -d --force-recreate`). Newer columns are ignored by the older manager (documented in `docs/unbound.md`). If the data was damaged, stop the stack and restore the volume backup together with the matching `.env`. **Not live-verified in this closure:** an older manager with agents already updated to this candidate (the agent update and the `attempt_id` limitation make mixed versions a risk); keep manager and agent versions together when rolling back.
- **Agent:** reinstall the previous agent version through the normal update path; **not live-verified here**; agent configuration lives on the host and is unchanged by the manager rollback.
- **Managed Unbound on a host:** use the product's own release (hands the host back, Unbound untouched), remove-configuration and uninstall actions (strict uninstall verified 24/24); package rollback depends on the archive offering the old version.
- **Director (keepalived/IPVS) configuration:** a failed apply rolls back to the last known good by itself (live-verified, fault A); a failed rollback is reported CRITICAL, keeps its journal and recovers once the cause is removed (fault B). Do not clear the journal by hand.

## 5. Evidence index (all preserved, none rewritten)
- Final acceptance: runs 50826827083 (first targeted run, 6 phases failed, causes recorded), 51143261417, 51146720205, 51149870630; CI for the stamp: 51140427133, 51140426758, 51140426745; failed CI 51135553791 and 51135553731 (before the register entries and the two test corrections); glibc exposure run 51139668879.
- Documents: `encrypted-dns-r63-b5-correction-and-targeted-acceptance.md` (sections 5 to 12), `encrypted-dns-r63-l1-release-lock.md`, `encrypted-dns-r63-release-readiness.md`, `encrypted-dns-r63-security-remediation-plan.md`, `encrypted-dns-r63-b8-assessment.md`, `encrypted-dns-r63-b8-operator-checklist.md` (superseded in part B by section 2 above), `docs/unbound.md`.
- Branches the user must delete (API deletion is refused to me): `acceptance/r63t-final-once`, `acceptance/r63t-retest1-once`, `acceptance/r63t-retest2-once`, `acceptance/glibc-exposure-once`, `acceptance/r63-once`, `acceptance/r63-diag-once`, `acceptance/r63t-once`, `acceptance/b5-redfirst`, `acceptance/l1-redfirst`, `testing/c6-live-once`, `testing/c7-live-once`, `testing/c8-live-once`, `testing/c8-gap2-live-once`.

## 6. Final operator decisions (to be completed by you)

| # | Decision | Options | Recommendation | Your decision |
|---|---|---|---|---|
| 1 | B8 | **Decided 2026-12-22:** scoped operator decision (current DEV inactivity accepted as operational containment; historical contact and isolation if restarted unverified; no restart without a separate isolation review; no firewall change) | n/a | **Recorded** |
| 2 | Production acceptance of the 16 CVEs / 53 entries (`docs/release/r63-security-review-and-acceptance-record.md`) | accept all / accept some / accept none | accept with a dated re-review | **Accepted 2026-12-22 21:13**: all 16, re-review 2027-01-08, expiry 2027-01-15, conditional |
| 3 | Where the acceptance is recorded | (a) signed record, register untouched; (b) register edit | (a) | **(a) chosen** |
| 4 | Single-director statement (blocker 8) | approve the limitation wording / require enforcement (new development) | approve the wording | **Approved 2026-12-22** (documented support scope) |
| 5 | Blockers 4 to 7 and 9 deferred under the proven lock | approve / reject | approve, with the eligibility check as a release step | **Condition recorded (C5)**: the eligibility check on the actual deployment |
| 6 | Release notes and procedure (section 4) | approve / amend | approve | open (add to the SQLite backup-restore rule in the notes: done below) |
| 7 | Final approval of the frozen candidate `b611445` / `sha256:b27871b0…` | release / do not release | **Technical qualification approved 2026-12-22.** Final deployment approval NOT given; conditions C1 to C9 of the acceptance record are unconfirmed | |

Signed: ______________________  Date: ____________
