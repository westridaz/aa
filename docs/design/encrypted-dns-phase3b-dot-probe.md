# Encrypted DNS load balancing: Phase 3B, native DNS-over-TLS health probe

Branch `testing/encrypted-dns`, from `33a21747e0dd1dd0a896981f8b5e222e640185fd`. Nothing merged,
deployed or activated. **Encrypted services remain refused by the agent** (`encryptedKindsAvailable
= false`); the probe and its rendering are exercised only by tests that lift that lock.

## The probe

`adguard-admin-agent probe-dns --proto dot --tls-name <name> [--avoid <vip>] <ip>:<port>`
(`dnsprobe.ProbeDoT`, standard library only):

* connects to the backend **IP and service port** directly; a host name in the address is refused,
  so the check never depends on the DNS service it is checking;
* `--tls-name` is the SNI and the name the certificate is verified against;
* TLS 1.2 minimum, TLS 1.3 supported; system trust store; full chain and validity period verified
  by `crypto/tls`. There is no `InsecureSkipVerify`, no `VerifyPeerCertificate` override and no CLI
  option to change the roots; tests inject a private root pool through an unexported option;
* one deadline covers dial, handshake, write and read; both the TLS session and the raw connection
  are closed on every path (the raw close is the guarantee);
* the DNS exchange is the Phase 3A code (`exchangeFramed`): two-byte framing, `io.ReadFull`,
  ID/QR/opcode/TC/question validation. Response-code policy unchanged (see below);
* no plaintext fallback: the only bytes sent on a connection are the TLS ClientHello until a
  verified session exists (tested against a plaintext listener);
* IPv6 source selection is the shared `sourceAvoiding` helper: the VIP is never the source;
* errors name the address and TLS name and carry `crypto/tls` messages; no key or certificate
  bytes are logged.

### Response codes

Unchanged from UDP and TCP: any response code passes. **A valid SERVFAIL or REFUSED establishes
transport availability, not successful recursive resolution.** See
`resolver-readiness-roadmap.md`.

### ALPN

* RFC 7858 defines no ALPN. IANA registered the token `dot` (reference RFC 7858) for use "by prior
  agreement", e.g. DoT on a shared port; RFC 9103 requires it for zone transfers. BIND's change
  notes record that "plenty of DoT deployments do not take ALPN into account".
* The probe **offers no ALPN**. A server that lists other protocols (a TLS config shared with an
  HTTPS listener, `h2` and `http/1.1`) completes the handshake; offering `dot` to such a server is
  refused by it (both facts are tests).
* **Absent ALPN is accepted.** If the server nevertheless negotiates a protocol it must be `dot`;
  any other (`h2`, `http/1.1`, `doq`, ...) is refused with an explicit "incompatible ALPN" error.
* **AdGuard Home was not run in this sandbox.** Compatibility is established against Go servers
  modelling the two configurations (no ALPN list, and an `h2`/`http/1.1` list). Confirming a real
  AdGuard Home DoT listener is an acceptance step on the TEST environment before any activation.

## Service model

`ipvs.services[]` gains `tls_name`. For `kind: dot` it is required and normalised (lower case); for
every other kind it is refused. `dnsprobe.ValidTLSName` accepts only letters, digits, hyphens and
dots (labels 1-63, total at most 253, no IP literal, wildcard, trailing dot, port, whitespace,
quote, backslash, `$`, backtick, `;`, `|`, `&`, newline or non-ASCII), so the value cannot break
out of the quoted `misc_path` or inject a configuration line. Rendering:

```
probe-dns --proto dot --tls-name <name> 192.0.2.11:853
probe-dns --proto dot --tls-name <name> --avoid <vip6> [2001:db8:0:1::11]:853
```

Each virtual server has its own check, so a failing DoT probe removes a backend from the DoT
service only. UDP and TCP checks are byte-identical to Phase 3A. `doh` and `doq` still render the
fail-closed `/bin/false`.

### Capability

`ipvs.dot-probe.v1` (agent `capabilities.IPVSDoTProbeV1`, manager `CAP_IPVS_DOT_PROBE`) is required
by any spec with a dot service. **No agent advertises it**: it is not in the supported list and the
agent treats it as known only while the encrypted lock is lifted in tests. Consequently the manager
never sends such a spec (negotiation, Phase 2), an older agent that would reject the unknown
`tls_name` field never sees it, and a production agent refuses it with "does not support".

## Golden changes

One golden changed: `render-explicit-five-services-dual-stack.conf`. The four dot real-server
checks (2 backends x IPv4 and IPv6) go from

```
      # no health probe for dot yet: fails closed
      misc_path "/bin/false"
```

to the `probe-dns --proto dot --tls-name dns-test.example.test ...:853` commands above (the
comment line is removed). Nothing else in the file changed; the doh and doq blocks still fail
closed. All 10 legacy agent goldens (including the Phase 3A TCP corrections), the 7 backend
goldens (specs and hashes), the drain goldens and the status goldens are unchanged. The fixture
spec used for the explicit goldens gained `tls_name` on its dot entry and the capability in
`requires`; that is test input, not production output.

## Release gates (all still open, none implemented here)

1. Fresh capability verification across all enabled directors before encrypted-service activation.
2. Safe handling of capability loss and downgraded active or standby directors.
3. Preventing an incompatible director from becoming MASTER with incomplete encrypted services.
4. Applied-service verification after an agent restart.
5. Preventing false convergence during recovery.
6. Artifact-based agent release versioning (`agent-release-versioning-roadmap.md`).
7. Validated keepalived reload and rollback.
8. Secure DoH gateway (no administration endpoint through a client-facing VIP).
9. Certificate renewal and recovery testing (hot reload, last-good retention).
10. Multi-director and multi-backend HA qualification, including a real AdGuard Home DoT listener
    and QUIC migration/affinity lab scenarios.

## Limitations

* Verified against Go TLS fixtures only; no AdGuard Home DoT listener and no real Let's Encrypt
  chain was available. The probe uses the host's system trust store, so a private CA must be
  installed system-wide on the director (not configurable per probe by design).
* The probe validates a name and a handshake, not certificate expiry warning thresholds.
* Every handshake is a full handshake (no session resumption), once per check interval per backend.
* The sandbox has no IPv6 stack: IPv6 fixtures skip locally and fail instead of skipping when `CI`
  is set; they are verified in GitHub CI.
