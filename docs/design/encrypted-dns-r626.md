# R6.2.6: secure management transport, and the certificate-role readiness correction

Status: TEST release-candidate **checkpoint**. Implemented and tested with real TLS processes, real listeners and the real
Go agent code consuming the real Python issuer. **No live deployment evidence exists for any of it.** The production
management-transport requirement therefore stays **open** until the operator performs the live steps in section 10.
All ten formal production release blockers stay open (B2 rollback/reboot; B5 fresh port-3000 provisioning; B8 DEV isolation;
dual-stack encrypted interoperability; DoH external admin exposure; client identity; certificate renewal/generation race;
multi-director/multi-backend HA; DoQ/QUIC limits; production security assessment). No merge, no deployment, no activation,
`aa/main` unchanged, `origin` and the fork untouched. CVE-2026-91094 stays conditionally accepted for isolated TEST
qualification only and **expires 2027-01-15** (never extended or broadened); all 48 acceptances remain TEST-only.

Results (CI, images, digests, checksums) are in the qualification report that accompanies this checkpoint; this document is the
design and the operator procedure.

## 1. The certificate-role readiness correction (R6.2.5 live finding)

TEST-DNS upgrade confirmation stayed blocked with "role certificates reports that this build does not contain it".
Root cause, from source: the certificates role's `Status` reported only the compile-time `Available` flag (false in every
production build), while the role legitimately runs through runtime activation (`activation.Any()`), and the manager
required `available == true`.

Three things were being conflated and are now reported separately by the agent:

| field | meaning |
|---|---|
| `available` | this build was compiled with the role (a build-time constant) |
| `authorized` | the operator's runtime grant exists (`activation.Any()`; for the DoH gateway `activation.Authorized("doh")`) |
| `ready` | the role may run **and** actually holds a usable certificate (state ok, warning or critical; never expired or absent) |

The manager (`upgrade_check.certificates_ready`) now judges the role by that evidence. It never forces availability and never
ignores the role: a locked role, an expired certificate or a certificate-less role blocks with an accurate reason, and an
agent that predates the change (no `ready` field) is judged from its reported certificate state, which is exactly the live
shape of the stuck TEST-DNS upgrade. **CORRECTION (live result, 16 December 2026): an earlier version of this document predicted that the stuck upgrade would reconcile after a manager-only update. That prediction was wrong and is withdrawn.** The operation reported "The agent runs 0.6.0-rc1-dev.e1d66fefe51d, the upgrade record targets 0.6.0-rc1-dev.e1d66fefe51d, this manager ships 0.6.0-rc1-dev.971c77dafd5e." `_confirm_upgrade_if_verified` correctly requires both the running version and the upgrade target to equal the artifact the manager currently ships, and the manager update changed the shipped artifact. The old operation stayed until the operator ran the normal TEST agent update; the Active operations card then disappeared and all four hosts were online. The certificate-role fix is therefore **not** shown to have cleared that operation by itself. Artifact verification was not weakened, and must not be to clear an operation. Follow-up regression requirement (open): an installed-but-unconfirmed older artifact, when a newer manager ships a different artifact, needs a defined, tested outcome (for example an explicit, still artifact-verified "superseded: update to the shipped version" state) instead of a card that can only be cleared by the next update.
Other dynamically activated roles were reviewed: `doh_gateway` already reports `ready`/`state` (it now also reports
`authorized`); `admin_access` is always compiled in and judged by answering; DNS roles are not activation-gated.

Regression coverage uses real data, not a synthetic `available: true`: the real agent code (with a real activation store)
writes its status JSON; one fixture was captured from the actual R6.2.5 agent source tree (the live shape), and the boundary
job exports fresh statuses from the current agent for the manager's tests (`tests/test_r626_status_shapes.py`).

## 2. Trust boundaries and certificate authorities

Three independent CAs; none signs for another's purpose.

| CA | held by | signs | exposure |
|---|---|---|---|
| Agent identity CA (existing, `app.pki`) | manager | agent API server certs, the control-plane client cert | never offered to browsers; unchanged |
| **Management CA** (new) | manager, key Fernet-encrypted | `server` certificates: what a browser sees on a backend address or a VIP | its **public** certificate and fingerprint only (UI box, `GET /api/management/ca`, download `/api/management/ca.crt`, audited) |
| **Hop CA** (new) | manager, key Fernet-encrypted | `hop-server` and `hop-client` certificates | never exported, no endpoint can return it |

Both new CAs are P-256, path length 0, key usage certSign/crlSign only, separate keys and subjects. The agent identity CA is
not exposed as a browser root. Existing public DNS certificates (Let's Encrypt) and agent mutual TLS are untouched.

### Certificate profiles

| purpose | EKU | SAN | life | renewed when |
|---|---|---|---|---|
| `server` | serverAuth | IP addresses only (IPv4 and IPv6 literals) | 30 days | 10 days left, names changed, CA changed |
| `hop-server` | serverAuth | the backend's IP + URI `aa-mgmt-hop://backend/<agent id>` | 14 days | 5 days left or change |
| `hop-client` | **clientAuth** | URIs `aa-mgmt-hop://zone/<zone id>/director/<agent id>` | 14 days | 5 days left or change |

Management server certificates are never agent authentication identities and agent certificates (serverAuth only) are never hop
identities: the purposes use different CAs and key usages, and the agent checks the EKU at install.

### Issuance policy (`app/mgmt_pki.py`, `app/management.wanted_identities`)

* Only an enrolled agent, over its own mutual-TLS channel, is asked for a request (`POST /v1/admin-access/csr`).
* **Private keys are generated on the host that uses them** and never leave it; the manager takes only the public key.
* The manager decides every name from its **own records** (backend LAN addresses with HTTPS enabled, the VIPs a director
  answers on, the zone's directors and selected/failover backends). Nothing in the request, the CSR, or any operator input
  chooses a name; extensions in a CSR are ignored. There is **no route** that signs an operator-supplied address.
* An unrelated managed agent is authorized for nothing (`wanted_identities` returns nothing); a director gets zone identities
  of its own zone only.
* Every issuance, failure and retirement is audited (`management.cert.issue|fail|retire`, serial, names, not-after, reason);
  CA downloads are audited. The audit never contains key material.
* Retired identities (management turned off, role changed) are removed from the host, key files overwritten first.
* The agent installs a certificate only if it chains to the supplied CA, has the purpose's key usage, is not a CA, matches the
  key it generated, and carries the names the purpose requires (IP SAN for servers, the URI scheme for hop identities).
  The previous generation is kept as the **last known good**; a bad or expired certificate changes nothing, and an expired one is
  never served.

## 3. The protected director-to-backend hop

When "Authenticate and encrypt the director-to-backend connection" is on (required with HTTPS on the VIP):

* the selected backend's internal listener is **TLS 1.3 with a client certificate required**; at the handshake **and on every
  request** it verifies the chain to the hop CA and that one of the certificate's URIs is on the listener's allow-list: exactly
  this zone's enabled directors (`hop_clients`). A valid certificate of another zone, or of an unrelated managed agent, is
  rejected; so is an identity removed from the list (revocation is a spec change, effective on the next apply);
* the director verifies the backend's certificate **by IP address and by its URI identity** (`upstream_identity`), on TLS 1.3,
  with no plaintext fallback: a refused handshake is a 502, never a retry over HTTP;
* source networks (the directors' /32 addresses) stay as defence in depth; ordinary clients get nothing;
* explicit backend selection and the optional controlled failover are unchanged: the hop identity is provisioned only on the
  selected backend (all candidates only when failover is on) and the VIP listener is **not** rebound when the target changes.

## 4. Redirect (managed forwarder; not AdGuard Home's `tls.force_https`)

Off by default. A `redirect` listener has its own explicit HTTP port, binds the same address as the HTTPS listener it names,
answers only the same trusted networks (checked per request and on established connections), and forwards **nothing**.
The destination is built only from the configured HTTPS listener's address and port: the Host header, an absolute-form request
target and `X-Forwarded-*` are never read. GET/HEAD get `308` (with `no-store`, connection closed), every other method `405`
(no credentials are ever handled over HTTP); `//…` paths are `400`. Ports are validated (range, reserved ports, clashes with the
HTTPS port, the internal port and the host's other services). It never touches the DoH listener and has no unsafe fallback: with
HTTPS unavailable it simply redirects to a closed port.

## 5. What the page may call Ready

HTTPS is **never Ready on the specification**. For every HTTPS listener the host must report the identity it actually serves
(state ok/expiring, **names the listener's own address**); for a protected hop the director must report a **real handshake**
(`upstream_tls.state = verified`, probed with a genuine mutual-TLS connection plus a short read, to catch TLS 1.3 post-handshake
rejection) and the backend must report that it requires client certificates. Stale evidence (older than 180 s) is "not
confirmed". The tab shows scheme, the actual endpoints (links use the same scheme and address as the certificate names),
certificate state/expiry/last known good, per-family SAN coverage (IPv4 named, IPv6 not named), CA fingerprint and download,
transport state, redirect state, trusted networks, selected backend and the exact reason for pending, blocked or failed.
The direct and VIP switches stay independent; the compact R6.2.5 layout is kept.

## 6. Upgrade, migration, rollback

Existing R6.2.4/R6.2.5 deployments keep **exactly** what they run: new columns default to `http`, no secure hop, no redirect;
no CA is even created until something asks for HTTPS; no port, exposure or trust root changes. Migration is explicit:

1. Update the manager (no change to management, DNS or any host). Do not expect an older unconfirmed agent-upgrade operation to clear: it clears with the normal agent update (section 11).
2. Update the agents (`admin-access.v2` appears). Directors and backends in any order: until **both ends** list it, an
   HTTPS/secure-hop zone is **Blocked** ("update it first. Nothing is downgraded to plaintext") and **nothing is sent**.
3. Switch the zone (and/or backend LAN listener) to HTTPS in Settings; the authenticated hop is switched on with it. Identities
   are issued before the listener spec is sent; a host that cannot get one is not sent a spec needing it and the page says why.
   Management is briefly unavailable while the new listener replaces the old one; **DNS is not involved** (no IPVS, DoH or
   client DNS listener is touched).
4. Optionally trust the management CA on the administering computers (section 7) and add the redirect port.

No downgrade: HTTPS cannot be set back to HTTP and the secure hop cannot be turned off while VIP management is enabled (API
refuses with 422). The way back is the **explicit withdrawal** (turn the exposure off), which stops the listener; re-enabling as
HTTP is then a deliberate, audited choice. Rolling back the manager or agent code: an old manager never sends v2 specs and an old
agent ignores nothing it was sent (v2 specs are only sent to v2 agents), so a rollback leaves the last applied listener
running or, after withdrawal, absent; it never silently weakens it. CA backup: see section 8.

## 7. Trusting the management CA (operator-controlled; never installed for you)

Download the **public** certificate from the Management tab and compare the displayed SHA-256 fingerprint with the file on the
computer before trusting it. Trust it only on computers that administer this deployment.

* **Windows:** double-click the `.crt`, Install Certificate, *Local Machine*, place it in *Trusted Root Certification
  Authorities*. (Or `certutil -addstore -f Root adguard-admin-management-ca.crt` in an elevated prompt.) Chrome and Edge use
  the Windows store; Firefox needs Settings, Certificates, Import (or `security.enterprise_roots.enabled`).
* **macOS:** Keychain Access, import into *System*, open the certificate, Trust, *Always Trust*.
* **Linux:** copy to `/usr/local/share/ca-certificates/` and run `update-ca-certificates`; Firefox/Chromium keep their own
  stores (import there).
* **Remove it** the same way when no longer wanted. Without it everything still works, with the browser's certificate warning:
  the check is never turned off by this software.

## 8. CA key protection, backup and recovery

Keys are stored Fernet-encrypted in the manager database (the same protection as every other secret), decrypted only to sign and
dropped. A database backup therefore contains the CAs; protect it as you protect the Fernet key. **Back up the database and
`FERNET_KEY` together.** If the management CA is lost, new certificates come from a fresh CA on the next pass (every host
reissues because the CA fingerprint changed) and the operator re-trusts the new public CA; the hop CA needs nothing from the
operator. Rotation: retire the row (`retired_at`); a new CA is generated and every host replaces its identities on the next
reconcile, keeping the last known good if replacement fails. Retired CA rows are kept for audit and never sign.

## 9. Health-check attribution (spec section 7) - investigation result

Unchanged and exact from R6.2.5: the localhost root NS (`.`) query every 5 s is the DoH gateway readiness loop
(`ReadyInterval` 5 s → `selfForward`, client 127.0.0.1, ID 0x5a5a); the query-log filter ("Hide internal health checks") matches
loopback + root name + NS only, never all localhost traffic. The 5 s interval is kept (readiness evidence must stay fresh within
the 180 s rule and the loop is cheap).

A dedicated probe identity is **feasible but not enabled**: the probe reaches AdGuard Home over its DoH endpoint, which
accepts a ClientID path (`/dns-query/<ClientID>`, present in the schema 33/35 route lists), and a persistent client with
`ignore_querylog`/`ignore_statistics` would exclude it exactly. It was **not** implemented because (a) it needs a managed
persistent client on every backend, (b) any operator access allow-list would then also have to admit that ClientID or the probe
would fail and falsely report not-ready, i.e. it can sacrifice readiness verification, and (c) it cannot be verified live here.
Statistics are therefore left unchanged and no aggregate is estimated or subtracted. Accepting that trade is a separate,
explicit decision.

## 10. Tests, disclosures and operator live-acceptance steps

Implementation tests (not live evidence):
* Go (real listeners/handshakes, IPv4 and IPv6 where the host has it): HTTPS with IP SANs, identity mismatch, untrusted CA,
  expired cert (at install and while running), renewal without restart, last known good, key isolation and 0600, purpose and
  EKU rules, authorized mTLS hop, untrusted director, valid-but-unauthorized identity, cross-zone identity, revoked identity,
  wrong backend identity, plaintext refusal, no plaintext fallback, redirect (Host header, absolute-form, `//`, methods,
  trusted networks), trusted-network withdrawal on an established HTTPS connection, independent direct/VIP exposure and port
  release, restart persistence, failed-apply rollback, backend selection/failover, the CSR/install/delete API.
* Python: CA separation and download, issuance policy (names from records only, ignored CSR extensions, wrong purpose/CA,
  RSA keys), authorized names per agent/zone, specs, validation, no downgrade, capability gating, reconcile order and audit,
  retirement, CA rotation, readiness only on evidence, API.
* Boundary job: the real Python issuer's certificates are requested by, installed in and served by the real Go agent; the
  manager's exported specs (including the new listener kinds) are decoded by the real agent; the real agent's statuses are judged
  by the real manager code.
* Real AdGuard Home job (v1.0.2 schema 35, v0.107.73 schema 33): HTTPS on an IP literal, the redirect and the mutual-TLS hop in
  front of the real process, with AdGuard Home's own login gate still deciding.
* Browser: the secure flow with synthetic agent reports; screenshots are **synthetic fixtures**, not live deployments.

Disclosed changes to historical tests: `agent/internal/server/server_test.go` capability list now includes `admin-access.v2`
(modified assertion); `backend/tests/test_r625_upgrade.py` certificates fixtures now use the live status shape (and
`{"available": True}` alone is no longer ready). No other historical test, fixture or golden changed.

Known limitations: the local development host has no IPv6 loopback listener, so IPv6 runs in CI only; no live dual-stack
evidence; CRLs/OCSP are not used (short lifetimes and allow-list changes are the revocation mechanism; the hop allow-list takes
effect on the next apply); browsers must be told to trust the management CA by the operator; the VIP/hop evidence is a
point-in-time probe, not a continuous monitor; the localhost probe identity (section 9) is not implemented.

### Live acceptance steps for the operator (all still pending)

Deployment order: manager, then agents (directors and backends), then enable HTTPS in Settings. Expect management (not DNS) to
be unavailable for a few seconds when a listener is replaced.

1. Update the manager, then the TEST agents; the stuck operation clears with the agent update (observed live, section 11).
2. Update the TEST agents; confirm the Management tab no longer says "update it first".
3. Enable HTTPS + authenticated hop for the TEST VIP and HTTPS for the backend; confirm Ready only after certificates and a
   handshake are reported; check `https://10.0.1.165:<port>` and `https://[2a02:a469:614a:1001::165]:<port>` with the CA trusted
   (no warning) and untrusted (warning, not bypassed by the software); verify the fingerprint matches.
4. Negative checks from a trusted network: an unauthorized client outside the trusted networks still gets no answer on the
   HTTPS, redirect and hop ports; a plain-HTTP request to the hop port is refused.
5. Redirect: `curl -sI http://<vip>:<redirect port>/` returns 308 to the HTTPS address; a forged `Host:` header does not change it.
6. DNS continuity across IPv4/IPv6 (UDP/TCP/DoT/DoH/DoQ) before and after; DoH administration paths still 404.
7. **Still pending from R6.4**: live revocation of a trusted network on an established connection; management persistence through
   controlled agent and manager restarts; multi-director/multi-backend management failover. This checkpoint does not close them.
8. Withdraw management, confirm `ss -lntp | grep -E ':(<ports>)\b'` prints nothing.

## 11. Live acceptance, 16 December 2026 (focused; operator-controlled)

Candidate: implementation `713199910d4f40dbdc6b250cff7b9d79834397cd` (documentation head `bdca125` before this checkpoint); manager image
`ghcr.io/westridaz/aa@sha256:67996dff62ee25015137be64254eafa2b115fe1a0c4decb1a15d3b73aa5df7db`; agent `0.6.0-rc1-dev.971c77dafd5e`,
source commit `a5a3a5a84b25652dfe73ffa3f273254e1bc3942e`. The pins, agent artifacts and checksums above are unchanged and immutable.
Regression baseline (unchanged): CI `49683839610` 8/8, image build `49683839580`, release-security `49683839935` 4/4; backend 1,192;
Go PASS 702, 0 FAIL; combined 1,894; frontend unit 55; browser e2e 57; acceptance self-test 31; total reported events and assertions 2,037.
Security register unchanged: 48 acceptances, TEST-only; CVE-2026-91094 (dpkg) conditionally accepted for isolated TEST qualification
only, **expires 15 January 2027**, not extended or broadened.

Topology: TEST-LB 10.0.1.170 / 2a02:a469:614a:1001::170; TEST-DNS 10.0.1.175 / 2a02:a469:614a:1001::175; VIP 10.0.1.165 /
2a02:a469:614a:1001::165; encrypted DNS name dns-test.fournine.cloud. Direct backend and VIP management: HTTPS TCP 9080; authenticated
internal hop TCP 9081; HTTP redirect listeners TCP 9082 on backend and VIP; selected backend test-dns; automatic failover disabled.
Trusted management networks: 10.0.100.0/24, 2a02:a469:614a:100::/64, 10.0.102.0/24, 2a02:a469:614a:102::/64.

Evidence classes: **Live-measured** = command output captured by the operator; **Operator-reported** = observed and stated by the
operator, no captured transcript; **Automated** = CI/implementation tests only; **Pending** = not yet exercised.

| Area | Result | Class |
|---|---|---|
| Agent upgrade | Manager-only update did NOT clear the old TEST-DNS operation (see the correction in section 1); the normal TEST agent update did, and all four hosts reported online | Operator-reported |
| Management CA trust and HTTPS access | Operator followed the CA procedure and reached all four HTTPS endpoints (direct and VIP, IPv4 and IPv6). Not an independently captured browser TLS transcript | Operator-reported |
| Certificate status in the UI | Valid IPv4 and IPv6 SAN coverage, about 29 days validity, internal connection shown authenticated and encrypted | Operator-reported (UI) |
| HTTP/HTTPS switching | Operator briefly switched back to HTTP and restored HTTPS successfully. A phone failure was attributed to its separate VLAN and is **not** treated as agent-level denial evidence | Operator-reported |
| HTTP redirect (09:54:42 CET, Windows PowerShell curl) | VIP IPv4/IPv6 and direct backend IPv4/IPv6 each HTTP 308 to the correct HTTPS address, with `Cache-Control: no-store` and `Connection: close` | Live-measured |
| Forged Host header (VIP IPv4, Host: example.com) | 308, `Location: https://10.0.1.165:9080/` | Live-measured, PASS |
| POST to the VIP redirect listener | 405, `Allow: GET, HEAD`, points to HTTPS; the tested POSTs were not forwarded to AdGuard Home | Live-measured, PASS |
| Untrusted source (KMS 10.0.10.30 / 2a02:a469:614a:30:250:56ff:fe8b:bce8) | Direct and VIP HTTPS over IPv4 and IPv6: TLS unexpected EOF / broken pipe; direct and VIP redirect over IPv4 and IPv6: empty reply. All eight attempts denied before any management content or redirect | Live-measured; denial from the tested addresses only, not a security assessment |
| Plaintext to the hop (from director 10.0.1.170 to 10.0.1.175:9081) | `HTTP/1.0 400 Bad Request`, "Client sent an HTTP request to an HTTPS server": plaintext not accepted. Agent runtime evidence reports the hop authenticated and encrypted | Live-measured (plaintext test); runtime evidence |
| DNS continuity (09:57:07 CET, KMS client, secure management and four redirect listeners on) | UDP 53, TCP 53, DoT 853 (6.0 / 6.6 ms), DoH 443 POST (6.5 / 6.1 ms), DoQ 853 (7.1 / 6.5 ms) all PASS on IPv4 and IPv6; encrypted queries verified CA and hostname, NOERROR, DNSSEC AD; TLS 1.3, HTTP/2, QUICv1; all ten IPVS services programmed, weight 1; `verify-services` exit 0. Single observed timings, not benchmarks | Live-measured |
| DoH isolation | `/`, `/login.html`, `/control/status`, `/control/dns_info` on the DoH VIP over IPv4 and IPv6: all eight HTTP 404 | Live-measured, PASS for those paths |
| Other unauthorized identities, cross-zone identity, expired/mismatched certificates, revoked identity, issuance refusal, no-fallback variants, rotation, last known good, failover selection | Covered by the Go and Python implementation tests and the real-AdGuard job | Automated only; **not exercised live** |

Conclusion: the focused secure management functionality is live-tested successfully for the cases above. This is not full production
qualification and does not close the production management-transport requirement or any of the ten formal release blockers.

### Still unverified or incomplete (unchanged by this checkpoint)

Established-connection trusted-network revocation; controlled agent and manager restart persistence; multi-director and multi-backend
management failover; management certificate renewal, expiry and recovery lifecycle; additional unauthorized-identity and cross-zone live
tests; secure management withdrawal and rollback on this candidate; the full production security assessment. The ten formal blockers (B2
rollback/reboot; B5 fresh port-3000 provisioning; B8 DEV isolation; dual-stack encrypted interoperability; DoH external admin exposure;
client identity; certificate renewal/generation race; multi-director/multi-backend HA; DoQ/QUIC limits; production security assessment)
all remain open.

### Health-check attribution (spec section 7), unchanged

The dedicated readiness-probe client identity is still not implemented. The five-second readiness interval is unchanged and no
statistics are estimated. It stays an optional future improvement requiring explicit management of reserved infrastructure client
identities and safe interaction with AdGuard Home access settings.

## 12. Recommended sequence for the remaining formal release blockers

Order by what unblocks the others and what can invalidate earlier evidence; every step is a TEST checkpoint with its own live acceptance.

1. **Close the R6.2.6 live gaps first (small, same candidate):** restart persistence, withdrawal/rollback, established-connection revocation,
   certificate renewal/expiry/recovery, and the extra unauthorized and cross-zone identity cases. These reuse the existing TEST topology and
   would otherwise leave every later test resting on unproven management recovery. Also fix the open installed-but-unconfirmed-artifact
   regression (section 1) so the next agent change does not strand an operation again.
2. **B2 rollback/reboot and B5 fresh port-3000 provisioning:** both are about recovering from, and starting from, a known state. Do them
   next so every later test can reset the environment reliably.
3. **Certificate renewal/generation race:** with a real renewal cycle available from step 1, test the race between generation change and
   serving, then rerun the encrypted-DNS dual-stack checks after it.
4. **Dual-stack encrypted interoperability and client identity:** needs stable certificates (step 3); then decide whether the reserved
   readiness-probe identity (section 10 of the earlier part) is wanted, since it touches the same client-identity model.
5. **DoH external admin exposure and DoQ/QUIC limits:** exposure tests from outside the trusted networks and network-path limits, once
   identity and certificates are settled.
6. **Multi-director / multi-backend HA (including management failover):** needs a second director and backend in TEST; run last among the
   functional blockers because it multiplies every earlier case.
7. **B8 DEV isolation:** a deliberate separation exercise against the existing DEV deployment, done with no development changes in flight.
8. **Production security assessment:** last, against a frozen candidate, covering the TEST-only CVE acceptances (CVE-2026-91094 expires
   15 January 2027 and must be resolved by a fixed package, not extended) and an independent review of the management and hop trust model.

Each step ends with the regression baseline rerun and a documented live record; none is closed by automated tests alone.
