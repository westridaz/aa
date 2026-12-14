# Encrypted DNS release roadmap: R5 checkpoint (certificates)

Scope: roadmap item R5 after R3. Certificate validation, atomic hot reload, persistent last-known-good (LKG) retention, renewal-failure recovery, expiry monitoring and AdGuard Home encrypted-listener integration, all on the DNS **backends**. Directors hold no private key and run none of this. **DoT, DoH and DoQ stay locked**: `dohAvailable`, `dotAvailable`, `dohgateway.Available`, `certificates.Available`, `adguard.DoHBackendAvailable` and `adguard.EncryptedListenersAvailable` are `false` in every production build, and the manager still refuses all three kinds. No merge, deployment, activation, R4 or R6. `main` stays at `7f965a56673b7b967e66d7383a2ede9c54f8d722`. Nothing here ran against a live host: every statement is "by design and by test" unless it says otherwise.

## 1. Flow

```
NPMplus --(restricted SSH, existing)--> adguard-cert-deploy --writes--> /etc/adguardhome/certs/{fullchain,privkey}.pem   (UNCHANGED, candidates only)
                                                                           |  read-only, as root, every interval
                                                                           v
                                    certificates role: permission checks -> full validation -> atomic promote
                                                                           v
                                   /var/lib/adguard-admin-agent/certs/  (0700 root)   gen-<time>-<fp>/ {fullchain,privkey,meta}  + live -> gen-...
                                          |                                                          |
          authenticated push (unix socket, uid 0)                          AdGuard Home reads  .../certs/live/{fullchain,privkey}.pem
                                          v                                         and reloads them by itself when they change
                       doh-gateway HotCerts: validate again, one atomic swap
                       (a restart loads  .../live/  through LoadCredential, never the receiver's files)
```

## 2. Reuse of the existing distribution workflow

The FourNine NPMplus distribution, the restricted SSH receiver (`adguard-cert-deploy`), its hostname file, its authorisation and the files under `/etc/adguardhome/certs/` are **not changed and not written by anything in R5** (tested: receiver files keep their bytes and modes). The receiver's source is not in this repository and was not inspected; R5 relies only on its observable contract: it leaves a PEM chain and a PEM key in those two paths, and the key is protected. R5 treats both as untrusted candidates and checks, before reading: regular file, key not accessible to group or others (`source_permissions` otherwise; never "repaired"), certificate not writable by group or others, owner root or the agent's user, sane size. If the live receiver's key mode is looser than 0600 the role will report `source_permissions` and keep the LKG; this is a live-qualification item.

## 3. The systemd LoadCredential limitation, and how it is resolved

`LoadCredential=` copies a file once, at service start, into a private tmpfs; a renewed file is invisible to a running process, and making the unprivileged gateway read a path that changes would need broader permissions or a restart that drops connections.

Resolution, with no weakening of isolation or key permissions:
- The gateway keeps `DynamicUser`, `LoadCredential`, no filesystem access to certificates, no new capability. Its only new surface is a unix socket (`control.sock`, mode 0600, in its RuntimeDirectory) and `AF_UNIX` in `RestrictAddressFamilies`.
- The agent (root) validates a renewal and **pushes** it over that socket. The socket accepts only **uid 0**, checked with `SO_PEERCRED` on every connection (file mode is not relied on); other peers are closed before they can send a byte. Requests are bounded (96 KiB), strict JSON, never logged or echoed. The key then exists only in the process's memory.
- The gateway validates the push **again** with its own copy of the rules and swaps one atomic pointer. Established connections are untouched; new handshakes see the new certificate. A refused push leaves the serving certificate in place and records a reason word.
- The unit's `LoadCredential` now names the agent's **live generation**, not `/etc/adguardhome/certs`. A restart therefore starts from a certificate the agent already validated, never from an unvalidated receiver file. If the store has no usable certificate the gateway stays up and **not ready** (handshakes fail, readiness `certificate`) and becomes ready on the next push; it no longer exits and loops under systemd.
- The agent re-pushes whenever the gateway's reported fingerprint differs from the live generation (after a gateway restart, or a refused or lost push), every cycle until it matches.

## 4. Validation (`certstore.Validate`, fixed reason words, no paths or key detail in any message)

Size caps; PEM certificate and key; unencrypted key (`encrypted_key`); key pair match (`key_mismatch`); leaf parses; key type and size (RSA 2048+, ECDSA P-256/384/521; Ed25519 and weaker refused, `weak_key`); `not_yet_valid`; `expired`; `expiring_too_soon` (less than the configured minimum remaining life, default 1 hour, so a nearly dead renewal never replaces a good certificate); `name_mismatch` (SAN must cover the service name; wildcards follow x509 rules); chain verified to the **system trust store** with server-auth usage (`untrusted_chain`); `older_than_live` (a valid certificate whose NotBefore precedes the serving one while that one still lives is refused as a replay or rollback). No verification can be turned off. A private CA is trusted only by test code (unexported hook).

## 5. Persistence and last known good

`certstore.Store` keeps generations `gen-<ns>-<fp8>` (0700 directory, 0600 files, fsync'd), and a `live` symlink switched with one atomic rename: a reader sees one complete, matching generation. Three generations are retained (never pruning live). `Open` tightens a loose directory, removes interrupted temporary work, and, if the live link or generation is damaged, repoints it to the newest intact generation. State (`state.json`: last sync, last promotion, last failure with reason, counters) is root-only, secret-free and survives restarts. Disabling the role stops the loop and **keeps** the store (it is the LKG); removing key copies is a deliberate operator action and is not automated.

## 6. Renewal-failure recovery

| Situation | Behaviour |
|---|---|
| Bad renewal (any reason in section 4) | refused, recorded once as news (repeats only counted), live and gateway unchanged, status shows reason, first seen, count |
| Receiver delivered certificate before key | `key_mismatch`; accepted automatically on the next cycle once the key lands |
| Receiver files missing or unreadable | `no_source`/`unreadable`; LKG keeps serving, including after an agent restart |
| Gateway down or unreachable | custody continues; publication recorded `gateway_unreachable`; the unit loads the live generation when it starts |
| Gateway refuses a push | recorded `refused:<reason>`, retried every cycle |
| Live certificate expires with no good renewal | gateway readiness fails (`expired`), director stops sending traffic; the next valid renewal restores service with no restart |

## 7. Expiry monitoring

Status reports state `ok`/`warning`/`critical`/`expired`/`none`, days left, `not_after`, fingerprint, key type, last sync and promotion, last failure, generation count and the gateway's fingerprint and publication result. Thresholds are the operator's (`warn_days` default 14, `critical_days` default 5, warn greater than critical). The agent logs one line per level change, not per cycle. The gateway independently turns not-ready on expiry. Delivery of an alert beyond status and log is not implemented (the manager does not consume it yet).

## 8. AdGuard Home encrypted listeners

`tls_listeners {server_name, store_dir, dot_port (853), doq_port (0 = off)}` in the adguard spec edits only `tls.enabled`, `server_name`, `port_dns_over_tls`, `port_dns_over_quic`, `certificate_path`, `private_key_path`, pointing the paths at the store's `live/` files, through the same stop/edit/start/verify/restore transaction as the DoH policy (backup `AdGuardHome.yaml.pre-doh-policy`, 0600, restored on any failure, including AdGuard Home rewriting the file). AdGuard Home's documentation states it reloads certificates and keys given by file path when they change, so renewals need no call from the agent. **Refused untouched**: `tls.port_https` set (admin interface on HTTPS) and an embedded `certificate_chain`/`private_key` (it would override the paths and silently ignore the store). Admin must stay on loopback. Docker host networking mounts the store read-only; bridge networking is refused. Not exercised against a real AdGuard Home: whether it keeps serving the old certificate when it reads a mismatched pair during a swap, and its reload latency, are live items.

## 9. Tests (all run with `-race` in CI)

`certstore`: every validation reason, promote/prune/permissions, repair of a corrupt live generation, unsafe links, renewal and bad-renewal matrix with recovery, repeated-failure counting, half-delivered renewal, restart persistence, source permission matrix (receiver never modified), expiry thresholds, no secrets in state. `dohgw`: hot reload with an established connection kept, bad-push matrix with unchanged serving certificate and recovery, identical push, start without a certificate then recovery, expiry then renewal, peer-credential refusal, strict control requests, secret hygiene, socket cleanup, config validation. `certificates` role: lock, decode rules, first converge, no certificate, renewal and bad renewal, gateway restart re-push, unreachable and refusing gateway, restart persistence with a vanished source, loop start/stop, expiry alert once, no key material in status or log. `aghyaml` and `adguard`: idempotent minimal edit, refusal cases, rollback, lock independence, store mount. `dohgateway`: unit credentials from the store, control socket in the config.

## 10. Superseded assertions (disclosed)

| Change | Reason |
|---|---|
| `dohgateway` test: `LoadCredential=` lines now name `<store>/live/...` instead of `/etc/adguardhome/certs/...`; the default cert and key assertion now expects the store's live paths | the gateway loads only validated generations |
| `dohgateway` test: the unit must contain `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, and the negative assertion forbids `AF_PACKET` instead of `AF_UNIX` | the control socket needs `AF_UNIX` |
| `dohgw` `run` no longer exits on a bad start-up certificate (it stays up, not ready) | recovery by push; no test asserted the old exit |
| `dohgw` test helper `freePort` never returns the same port twice | removes a test flake (listen port equal to admin port) |
| `doh_policy.go` refactor to a shared transaction | existing DoH policy tests unchanged and still pass |

No golden changed; no backend code or test changed; no earlier test was removed. A pre-existing time-boundary flake, `tests/test_totp.py::test_sign_in_then_asks_for_the_code`, failed once on the R5.4 CI run and passed on re-run of the failed job; the backend is untouched by R5.

## 11. Security findings and limitations

- The key exists in four places by design: the receiver's file (unchanged), the store (0600 in a 0700 root directory, up to three generations), systemd's credential tmpfs for the gateway, and gateway/AdGuard memory. Removing old generations securely (not just unlinking) is not provided; backups of the store must be encrypted.
- The control socket's security rests on `SO_PEERCRED` uid 0; a root compromise of the backend defeats it, as it defeats everything else on that host.
- AdGuard Home's behaviour on a swap between the certificate and key opens, and its reload cadence, are unverified.
- Receiver file modes on the live hosts are unverified; strict checks may flag them.
- The manager does not yet send the `certificates` role spec or show its status; that belongs to activation, not this checkpoint.

## 12. Remaining release blockers

B2, B5 and B8 stay open. Live qualification outstanding: receiver file ownership and modes; renewal end to end through NPMplus; gateway hot reload and systemd sandbox start-up (`DynamicUser`, `LoadCredential` from a symlinked store, `AF_UNIX` socket); AdGuard Home reload and swap behaviour; DoT/DoH through IPVS; query-log client identity. Activation (lifting any lock, sending specs from the manager) needs separate approval. R4 (DoQ) and R6 (versioning, upgrade path, multi-director) are not started.
