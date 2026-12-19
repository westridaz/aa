# R6.3 C6: local DNS-over-TLS between AdGuard Home and the managed Unbound

Status: **agent side implemented and CI-qualified in development; no live activation has been issued or run.** Base: C5-R2 documentation head `711c5e1`. Prerequisites report: `encrypted-dns-r63-c6-prerequisites.md` (superseded by the operator's decision to use the existing activation mechanism with a temporary TEST grant while the production certificate role lock stays closed).

## 1. Scope and decisions
- DoT is **off by default** and is a **separate role** (`unbound_dot`, `PUT/GET /v1/unbound-dot`, capability `resolver.unbound.dot.v1`) with its own drop-in `91-adguard-admin-dot.conf`. The C2/C4 Unbound role, its fragment and its hashes are untouched; plain DNS on **5335** never depends on this role and is proved again after every change and every rollback (C0 showed a bad DoT block kills the whole daemon, which is why the DoT part is separate and rolled back on any failure).
- Listener: **127.0.0.1 and, only when the managed fragment already listens on it, ::1, port 8535 only** (`interface: <addr>@8535`, `tls-port: 8535`). The port is fixed; the spec has no address or port field.
- Trust model B (operator decision): an existing certificate and a name that resolves to loopback; **no private CA, no skip-verify**.
- The production certificate role lock (`certificates.Available = false`) is **not changed**.

## 2. Gating (three independent things)
1. Build: capability listed; says nothing about authorization.
2. Operator: the existing activation mechanism (`activation` role, per-protocol grant with scope, id and mandatory expiry; test scope at most 30 days). `Decode` refuses an enabled spec without a **`dot`** grant; every convergence checks again; an expired or revoked grant **withdraws** the listener (drop-in and certificate copies removed, restart, plain DNS proved) and holds a policy failure.
3. Host: Unbound installed by this agent, a valid generation in the certstore, a working restart.

**A `dot` grant does not enable DoH or DoQ.** Tests: `activation` store with only `dot`: `Authorized("doh")` and `("doq")` are false; the DoH gateway refuses an enabled spec; keepalived `kindAvailable("doh"/"doq")` is false while `("dot")` is true; the DoT role status reports the three grants separately. Disclosed, pre-existing semantics (not changed): a `dot` grant also lets (a) the generic `certificates` role run, because its gate is `activation.Any()` (it serves every protocol and starts no listener), and (b) AdGuard Home's own `tls_listeners` spec be accepted without DoQ. A TEST grant is therefore scoped to one disposable host.

## 3. Certificates
Source: the **certstore live generation** only (root-only, validated, last-known-good; the receiver's files are never read by this role, and the NPMplus distribution to `/etc/adguardhome/certs` is untouched). The role validates it **again** for the DoT name with `certstore.Validate`: chain against the system trust store, host name coverage, key match, key strength, validity and a minimum remaining time (default 24 h). Only then is it copied into `/etc/unbound/adguard-admin-dot/gen-<fp12>/` (`root:unbound`, dir 0750, files 0640) because the daemon drops privileges and cannot read the store. TLS verification is never skipped: the handshake that proves the listener is `dnsprobe.ProbeDoTVerified` with the name and the system roots (a test-only root pool exists only in the test environment, nothing in a spec can reach it); a source test fails the build if `InsecureSkipVerify` or similar appears in the package.

Exposure note: this makes a second copy of the private key readable by the `unbound` group. For production that is a real decision (the wildcard key would be readable by Unbound); the approved live test uses a dedicated synthetic key.

## 4. Change procedure and rollback
Validate -> stage the copy in its own generation directory -> `unbound-checkconf` on the drop-in alone -> write the drop-in atomically -> **restart** (C0: reload is not reliable for listeners and certificates) -> verify (plain 5335 accepts; 8535 accepts on every configured address; full DoT exchange with chain and name verification) -> record. Any failure: previous drop-in (or none) restored, the new copy removed, restart, plain DNS re-proved; a rollback that cannot be proved says so ("check Unbound on this host now") and is never reported as clean. A bad or too-short candidate never replaces a good installation. The previous generation is kept as last known good, older copies pruned. A file at the drop-in path that is not ours is never overwritten or removed.

## 5. Expiry
Warning (default 14 days) and critical (5) are reported in the status. An expired installed certificate with no valid replacement, or an expired grant, withdraws DoT; plain DNS stays. A renewal (new store generation) follows the same staged procedure.

## 6. Tests (synthetic certificates only; no real key anywhere)
`roles/unbounddot` (20 tests, real TLS handshakes in memory against the copied files): default off and the grant matrix; dot grant isolation; install (loopback 8535 only, no 0.0.0.0, no 5335, modes, ownership, one check, one restart, handshake with the name, steady pass restarts nothing); IPv6 only when the fragment listens on it; strict refusals before any change (other name, expiring, untrusted chain, empty store, mismatched key); rollback on handshake failure, restart failure, unprovable plain DNS, checkconf refusal; renewal keeps last known good and prunes; failed renewal restores; grant expiry and certificate expiry withdraw; warnings; disable removes only ours; foreign file untouched; no managed Unbound; no insecure verification in source. Mutation checks: no grant check in converge (1 test failed), no drop-in restore on rollback (1), a doh grant accepted as dot (1), name policy disabled (10); each reverted.

## 7. Not done in this checkpoint (honest list)
- **Manager and UI**: no manager endpoint, desired-state persistence or UI for the DoT role yet; the role is driven at agent level (the existing `activation`, `certificates` and `unbound_dot` role routes).
- **AdGuard Home upstream over DoT** (`tls://<name>:8535` through the C5 add/replace flow with strict verification) is not implemented. It needs the manager change above, a check that the name resolves to loopback for AdGuard Home (no hosts-file edit by the product), and the C5 proof extended to a TLS target.
- No live run. See section 8.

## 8. Request for operator approval before any live activation grant (nothing has been issued)
- **Disposable host:** one GitHub-hosted runner VM created for the job (Ubuntu 24.04, real systemd), the same harness family as the C5 live run. No TEST host, no DEV, no production host, no firewall change.
- **Certificate:** a dedicated, throw-away synthetic CA and leaf generated inside the job (ECDSA P-256, SAN `unbound.c6.test`, 3 days validity, a second leaf with 30 minutes validity for the expiry case and a third for the wrong-name case). The synthetic CA is added to **that VM's** system trust store only (so the strict verification uses the system store, as in production), and the VM is destroyed afterwards. **No production wildcard key, no NPMplus material and no private key of the fleet leaves its host or touches GitHub.**
- **Activation scope and expiry:** scope `test`, kind **`dot` only**, id `C6-LIVE-1`, expiry **2 hours** after issue, issued by the in-job manager to that one agent. Not `doh`, not `doq`, not `release`. The certificates role runs only because of this grant; its production lock flag stays false.
- **Run content (one run, not repeated acceptance cycles):** install a managed Unbound; grant and enable DoT; handshake and a real DoT query on 8535 through the system trust store; plain 5335 unaffected; wrong-name and untrusted-chain refusals; a failed change rolled back with plain DNS proved; renewal; expiry of the 30-minute certificate and of the grant withdrawing DoT. Evidence is printed in the job log.
- Awaiting your approval of exactly this (host, certificate requirements, scope, expiry) before the workflow that issues the grant is created or run.
