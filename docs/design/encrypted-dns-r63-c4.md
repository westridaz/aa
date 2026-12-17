# R6.3 C4: managed Unbound configuration lifecycle

Status: **IN PROGRESS (operator authorization of 2026-12-17 16:29).** Only C4 is authorized. C5 to C8 and R-CERT are not started. No live host (TEST-DNS, TEST-UNBOUND, TEST-LB, CLEAN-DNS, CLEAN-LB, NPMplus) is touched by Claude; qualification runs on disposable runner VMs and QEMU guests only.

## 0. Closure of C3

The operator approved proceeding with C4. The corrective manager UI was deployed in DEV and reviewed on TEST-DNS. After a browser refresh the operator verified **visually**: the corrected release notification, the unmanaged state, the existing-installation guidance, the radio-button layout, the configuration-option layout and the known effective values; the reported effective values matched the actual TEST-DNS configuration. No further live check is claimed. The functional C3 acceptance stays bound to the candidate it was run on (image `7da1c7d9…`, agent `0.6.0-rc1-dev.a185588ef537`, head `a0404616`); the corrective UI evidence is bound to the corrective manager (head `c2ca0e4b`, image `31d9c5e5…`). The five evidence limitations of C3 section 9 stand unchanged. The C3 functional lifecycle is not repeated. Verified regression baseline entering C4: **2,398 events** (backend 1,352, Go 840, frontend unit 80, browser e2e 95, acceptance self-tests 31).

## 1. Two ownership boundaries, never merged

| | C2 managed installation | C3 adopted installation |
|---|---|---|
| Who installed Unbound | AdGuard Admin | the operator |
| Agent-owned file | `/etc/unbound/unbound.conf.d/90-adguard-admin.conf` (the whole file) | `/etc/unbound/unbound.conf.d/zz-adguard-admin-adopted.conf` (only the options the operator authorized) |
| What C4 may edit | the values of catalog options in that file | the values of options already in the fragment; **adding an option is an ownership expansion that needs its own explicit approval**; removing one hands it back to the operator's value |
| Operator files | none expected; any found are untouched | never touched, byte-identical |
| Observe-only, discovered unmanaged, released, rolled back | **never writable**: C4 refuses | same |

The target is decided by the agent from its own records (install record with phase ready and the file's marker; adoption record at the fragment level in state `adopted_fragment`), never by the manager and never from the request. A request names options and values only: no path, no command, no raw text.

## 2. Option catalog (the only editable options)

Every option is single-valued, typed and bounded, and every one is **reload-class**. The classification is not assumed from `unbound-checkconf`: the live test (section 7) changes each option on a real Unbound under real systemd and asserts that the main PID and the unit's start timestamp are unchanged and that `unbound-control get_option` reports the new value. An option that fails that test is moved to read-only before release.

Groups: Performance and cache (msg-cache-size, rrset-cache-size, prefetch, prefetch-key, cache-min-ttl, cache-max-ttl, serve-expired); Resolver behaviour (qname-minimisation, harden-below-nxdomain); DNS security and privacy (harden-glue, harden-dnssec-stripped, hide-identity, hide-version); Logging (verbosity, log-queries, log-replies, log-servfail). Read-only, shown with the reason: port, interface, tls-port, TLS certificate and key paths, access-control, num-threads, so-reuseport, do-ip4/do-ip6, trust anchors, root hints, module-config, forward and stub zones, chroot, username. Anything else the host sets is listed as "not managed here".

Safety rules enforced by the agent, not by the page: `harden-dnssec-stripped: no` is refused (it weakens DNSSEC validation; nothing in C4 weakens validation, implicitly or explicitly); `log-queries: yes` and `log-replies: yes` are allowed but flagged as a privacy change in the preview; no value may contain a newline, quote or comment character; loopback-only constraints are re-checked after every change (the effective interfaces and ports must equal the ones observed before).

## 3. What the page can show per option (agent `config` document)

For each catalog option: human name and Unbound option; **effective on-disk value** (`unbound-checkconf -o`); **runtime value** (`unbound-control get_option`, only when the control channel answers; otherwise "not available", never guessed); **desired managed value** (from the agent's applied revision); **source**; whether editing is allowed and why not; validation constraints; reload class.

Source is established, never inferred: `agent-managed` when the winning setting is in the agent-owned file; `operator-defined` when it is in a file the agent did not write and that is not a package file; `distribution` when it is in a file owned by a package and unmodified (`dpkg-query` conffile MD5); `default` only when the whole include tree was read completely and the option appears nowhere; `unknown` when the tree could not be read completely (an include issue, a truncated scan) or the package database could not be asked. A discovery for the five options C3 could not report (harden-glue, harden-dnssec-stripped, hide-identity, hide-version, verbosity) is added to the bounded discovery option list.

## 4. Transaction (the twelve steps, as implemented)

1. **Fresh discovery** at the start of every preview and again inside apply.
2. **Draft**: the manager stores the operator's draft (`set` and `unset` of catalog options) as a revision candidate. Nothing reaches the host.
3. **Strict typed validation** in the manager (for early feedback) and again in the agent (authoritative).
4. **Exact before/after preview**: target file before and after, per-option action, effective values before and after as `unbound-checkconf -o` prints them from a staged copy of the whole tree.
5. **Ownership and conflict analysis**: operator-defined setting that would win over the file (conflict, needs per-option override approval, operator file untouched), ownership expansion (adopted target, needs `expand` acknowledgement naming the options), operator files changed since the adoption (needs `ack_operator_change`).
6. **Approval** bound to: base revision, discovery hash, operator-file hash, preview hash, target. Any difference at apply time returns 409 (stale) and nothing changes. A change whose every option already has the requested value is refused (no-op), never "applied".
7. **Rollback record**: the C3 hash-only record (operator file hashes, never contents or keys) plus the agent-owned file's previous bytes. Verified by reading it back before anything is written.
8. **Staged candidate validation**: `unbound-checkconf` on a staged copy of the tree.
9. **Atomic write** of the one agent-owned file (temp file, fsync, rename), mode 0644 root:root.
10. **Reload** (`systemctl reload unbound`) only. A catalog option never needs a restart; there is no restart path in C4.
11. **Runtime verification**: service active with the **same main PID and start timestamp**, the validated configuration, listeners and certificates unchanged, effective values equal to the approved ones, runtime values equal where the control channel answers, loopback-only unchanged, DNS and DNSSEC probes (valid answer with AD, SERVFAIL for the known-bad name) no worse than before.
12. **Commit** the new applied revision (agent record, then manager) only after step 11 passed; otherwise the file is restored from the rollback record, reloaded and re-verified, and the outcome is `rolled_back`.

Approval, application, verification and outcome are separate states in the operation record. An HTTP response that only acknowledges a request is never a result: the manager polls the operation with GET until it is terminal.

## 5. Operations are durable and reconciled by reading

The agent writes an operation record (`<state>/cfg-op-<id>.json`) before the first change and after every phase: `planned, approved, recorded, staged, written, reloaded, verified, committed` or the terminal `rolled_back, refused, failed`. The id is chosen by the manager, so a repeated request with the same id returns the existing record and **never re-runs** (idempotency). If the agent is interrupted, the next start (and every status call) finds a non-terminal record, compares the target file with the recorded before/after hashes and either completes the verification or restores the file from the rollback record; it never re-sends a mutation. If the manager restarts or a request times out, it does not replay: it reads `GET /v1/unbound/config/operations/<id>` until terminal, and records `unknown` only when the agent cannot be asked.

## 6. Recovery matrix (what the tests cover)

Last-known-good restore; candidate rejected by checkconf (nothing written); reload failure; runtime verification failure; target file changed or missing (status reports, never repairs; a change is refused until the operator resolves it or rolls back); operator drift (reported, restore only touches the agent's file); timeout and ambiguous completion; agent interruption between each pair of phases; manager restart; reboot persistence (the record and the file survive; first status after boot re-verifies); corrupt or missing rollback record (the operation is refused before any write; recovery uses the independent last-known-good copy and says so); explicit operator rollback to the previous revision. Recovery never writes an operator file. "In sync" is reported only when the file hash equals the applied revision **and** the runtime matches it.

What the rollback record can restore: the agent-owned file as it was. What it cannot: any operator file, a package, a certificate or a key (it holds none), the runtime state of a restart.

## 7. Qualification plan

Unit and contract tests (agent and backend) with scripted commands; real-binary reload classification, C2 and C3 targets, interruption and recovery on disposable hosts: Ubuntu 22.04 and 24.04 on runner VMs, Ubuntu 26.04 and Debian 12 and 13 in QEMU guests with a real reboot, driven by the real manager over mutual TLS to the real agent binary (the C3 harness extended, scenarios `cfg-managed` and `cfg-adopted`). Continuous DNS probing runs during the live operations and is reported as continuous evidence, separate from before/after checks.

## 8. Not in C4

Restart-requiring options (stay read-only); listeners, ports, TLS certificates, system resolver, AdGuard Home upstreams, package updates, service enable/disable; Statistics and Logs tabs (roadmap, no placeholders); C5 to C8 and R-CERT.
