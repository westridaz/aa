# Encrypted DNS release roadmap: R3 checkpoint (restricted backend DoH gateway)

Scope: roadmap item R3 after R1.1 and R2. A restricted DoH gateway on each AdGuard Home DNS backend, managed by the agent, reached through IPVS Direct Routing on TCP 443. TLS terminates **only on the backends**; the directors hold no private key and never terminate TLS. **DoH stays disabled**: `dohAvailable`, `dohgateway.Available` and `adguard.DoHBackendAvailable` are `false` in every production build. No activation, deployment, merge, R5 or R4 work. `main` stays at `7f965a56673b7b967e66d7383a2ede9c54f8d722`. Nothing here was run against a live host: every statement below is "by design and by test" unless it says otherwise.

## 1. Investigation: what AdGuard Home actually does

| Finding | Consequence |
|---|---|
| With `tls.port_https` set, AdGuard Home serves its **administration interface over HTTPS on that port and also DoH on `/dns-query`** | A client-facing HTTPS port would expose management. The agent never sets it, refuses a file that has it, and the gateway never forwards to it |
| For reverse-proxy DoH, plain HTTP DoH is answered on the web port when `tls.allow_unencrypted_doh: true` | The gateway forwards over loopback HTTP to `http://127.0.0.1:<web_port>/dns-query` |
| `dns.trusted_proxies` defaults to `127.0.0.0/8` and `::1/128`; `X-Forwarded-For` from a trusted proxy sets the client identity | The gateway connects from loopback and states the real client address; the agent makes sure loopback is trusted |
| The admin interface, the first-run wizard (3000) and `/dns-query` share one web server | The gateway is a separate process: only `/dns-query` is ever requested from it, and the exposure guard proves the admin ports do not answer on client addresses |

**Not proven here (live requirements):** whether `allow_unencrypted_doh` is honoured when `tls.enabled` is false on the AdGuard Home version in use, and that AdGuard's query log records the real client address. The gateway cannot become ready on an AdGuard Home that does not answer plain DoH (the readiness self-forward is a real DNS round trip), which turns the first question into a visible failure rather than a silent one. The second needs a live query-log check (blocker B8 below).

## 2. R3.1 Listener architecture

Per backend (IPv4 and IPv6 coexist; every listener is an explicit address, never a wildcard):

| Listener | Address(es) | Port | Owner |
|---|---|---|---|
| DoH gateway | each VIP on `lo` and the backend's real address(es), both families | TCP 443 | `doh-gateway` process |
| AdGuard Home admin and local DoH | `127.0.0.1` (loopback only) | TCP `web_port` (3000) | AdGuard Home |
| Plain DNS | `dns_bind` | UDP/TCP 53 | AdGuard Home |
| DoT (R2) | AdGuard Home's own, on `dns_bind` | TCP 853 | AdGuard Home |
| DoQ (future) | AdGuard Home's own | UDP 853 | AdGuard Home |
| `tls.port_https` | **must be 0** | – | – |

`agent/internal/listeners` models these as a pure plan and returns problems from a fixed vocabulary (`admin_wildcard`, `admin_on_client_address`, `admin_port_is_a_gateway_port`, `https_port_on_gateway_port`, `gateway_wildcard`, `gateway_no_address`, `port_conflict`, `bad_port`). A wildcard overlaps every address of its family (and the IPv6 wildcard both, since `IPV6_V6ONLY` is unknown). TCP 443 (gateway) and UDP 443 (DoQ) do not conflict.

- **Management stays reachable.** The manager reaches AdGuard Home through the agent, which uses `127.0.0.1:<web_port>` (`LocalBase`), the same as before.
- **Config preservation.** `ApplyDoHBackendPolicy` edits only `tls.allow_unencrypted_doh` and `dns.trusted_proxies` (existing entries kept, loopback appended), preserving comments, credentials, DNS settings, upstreams and every other key. It is idempotent (`changed=false`, bytes untouched) and refuses a file with `tls.port_https` set instead of rewriting it.
- **Apply and rollback.** Stop AdGuard Home, atomic write (mode kept), start, wait for the web port, re-read and require the policy to be present; any failure restores the previous file (kept as `AdGuardHome.yaml.pre-doh-policy`, mode 0600 because it holds a password hash) and restarts. A file whose admin address is not loopback is refused before anything changes.
- **Port-3000 issue.** The wizard port is always in the gateway's `admin_ports` set, so the guard fails if the wizard (or admin) answers on a client address.
- **Supported:** native bare metal, and Docker with host networking. **Refused:** Docker bridge networking with `doh_backend` (published ports are DNAT'ed before IPVS and before the guard can see them), a non-loopback `web_bind`, a wildcard-bound admin interface, and any `tls.port_https`.

## 3. R3.2 The restricted gateway (`agent/internal/dohgw`)

A separate hardened process: `adguard-admin-agent doh-gateway run|check --config <file>`.

- **Protocol.** HTTPS with the backend service certificate, TLS 1.2+, HTTP/1.1 and HTTP/2, session tickets off. Exactly `GET` and `POST` on `/dns-query` (others: 405 with `Allow`); other clean paths 404; encoded (`%`), dot-segment, double-slash, backslash, NUL, absolute-form and fragment targets 400; `Host` must equal `tls_name` (421). POST needs exactly `application/dns-message` (415) and no `Content-Encoding`; GET needs one `dns=<unpadded base64url>` parameter and nothing else; a bad `Accept` is 406. Responses are always `application/dns-message` with a sanitised `Cache-Control`.
- **DNS message validation** before anything is forwarded: query bit clear, opcode 0, exactly one question, no answer or authority records, at most two additional records, no compression pointer in the question, no trailing bytes, at most 65535 bytes. The upstream response must be HTTP 200, a valid message and carry the query's ID; anything else is a 502 and is never relayed.
- **Bounds (defaults, with ceilings).** Header 8 KiB, body 65535 B (413), 1024 connections, 64 per client address, 256 in-flight requests (503), 32 HTTP/2 streams; header 5 s, read 10 s, write 10 s, idle 30 s, upstream 4 s.
- **No proxying.** One fixed loopback address is dialled; the URL never selects a destination; no redirects, proxies or compression; the outbound request is built from scratch with only `Content-Type`, `Accept`, `User-Agent`, `X-Forwarded-For` and `X-Real-IP`. Credentials, cookies, `Authorization` and every inbound forwarded-identity header are dropped, so a client cannot spoof its address.
- **Client identity.** IPVS Direct Routing preserves the client IP, so the gateway's peer address is the real client; it is written into `X-Forwarded-For` toward AdGuard Home (a trusted loopback proxy).
- **Logging.** Only lifecycle and readiness lines; the server error log is discarded; no DNS names, headers or credentials are ever logged. Counters are classes only.
- **Process hardening (systemd unit).** `DynamicUser`, `LoadCredential` for the certificate and key, `CAP_NET_BIND_SERVICE` only, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp/Devices`, kernel and clock protections, `RestrictAddressFamilies=AF_INET AF_INET6`, `MemoryDenyWriteExecute`, `SystemCallFilter=@system-service ~@privileged @resources`, `UMask=0077`, file, task and memory limits. (Not exercised under real systemd here.)

## 4. R3.3 Readiness and the director relationship

The gateway reports `ready` only when **all** hold, re-evaluated every 5 s and written atomically to `/run/adguard-admin-doh-gateway/status.json` (no secrets):

1. the certificate and key load and are valid for `tls_name` now (`certificate`);
2. a real round trip through the forwarder to AdGuard Home succeeds: a validated `.` NS query answered with a matching ID (`forwarding`; this also catches a downgraded AdGuard Home that stopped answering plain DoH);
3. the **exposure guard** passes (`exposure`): no admin port answers on any client-facing address, and every gateway listener, probed over TLS pinned to its own certificate, refuses `/control/status`, `/`, encoded and dot-segment variants without credentials, cookies or AdGuard content.

While not ready the gateway answers 503 with `Retry-After` for DNS queries. A listening TCP port is never "ready".

**Director side.** The IPVS health probe is `probe-dns --proto doh --tls-name NAME [--avoid VIP6] <backend-real-address>:443`, never the VIP, so no director-through-VIP loop exists. It verifies the chain and name against the system trust store, sends a real POST query and validates the response, then requires `/control/status` and `/` to be refused without credentials. There is **no separate health listener**; the probe uses the same gateway listeners the guard already checks. A failing probe sets that real server to weight 0 for that service only (`inhibit_on_failure`; keepalived behaviour is a live requirement).

**Activation chain.** gateway process healthy -> certificate valid -> AdGuard forwarding answered -> exposure guard clean -> director probe passes -> the backend serves TCP 443. The R1.1 hard VRRP eligibility gate, the `ipvs.doh.v1` capability (listed by no production build), applied-service verification and LKG rollback are unchanged. A DoH-named spec requires `ipvs.doh.v1` only; a DoT agent does not satisfy it, and a `tls_name` on a DoH service no longer implies the DoT capability (manager and agent).

## 5. R3.4 Certificate boundary (for R5)

`dohgw.CertSource` (`GetCertificate`, `Check`, `Leaf`) is the only way the server obtains a certificate. R3 ships `FileCerts`: it loads `/etc/adguardhome/certs/fullchain.pem` and `privkey.pem` (the paths the existing NPMplus certificate distribution already writes; no second key is created) once, through systemd credentials, validates the key pair, chain and name (reasons: `key_mismatch`, `expired`, `not_yet_valid`, `name_mismatch`, `untrusted_chain`), and has **no fallback certificate, no self-signed or insecure path and no reload**. The gateway re-checks expiry every cycle, so an expired certificate turns it `not_ready`. R5 supplies hot reload, validation of the replacement and LKG retention behind the same interface. DoH activation is refused until then.

## 6. Behaviour tests (R3.5)

Gateway (`dohgw`, run with `-race`): GET and POST over HTTP/1.1 and HTTP/2, malformed DNS messages (never forwarded, counted by the fake upstream), a 24-entry path table (encoded, ambiguous, traversal, admin), spoofed forwarded-identity headers and client identity, body, header, chunked, connection, in-flight and header-timeout limits, upstream error, HTML, wrong-ID and down cases, forwarder pinned to loopback, TLS certificate and hostname validation, listener conflict, shutdown, readiness after forwarding loss, capability loss, certificate expiry and exposure failure (including a management port answering on a client address and an imposter listener), config validation, log hygiene. Probe (`dnsprobe`): HTTP/1.1 and h2, status, content-type, malformed and wrong-ID responses, exposed management path (200 and credential prompt), untrusted chain, name mismatch, invalid names, no resolution of host names, no redirect following, timeout. Renderer: dual-stack, IPv4-only and DoT+DoH goldens, probe targets never a VIP, unnamed DoH fails closed, per-kind independence, plain zones byte-identical. Role: lock, decode rules, check-before-change, restart, fresh-ready requirement (a stale "ready" is ignored), LKG rollback, removal of a failed first install, idempotence. AdGuard policy: minimal edit, idempotence, kept proxies, refusal of `tls.port_https` and non-loopback admin, rollback.

## 7. Superseded assertions and golden changes (disclosed)

| Change | Reason |
|---|---|
| `services_test.go` `TestServiceValidation`: case "tls_name on doh" (expected "only applies to dot") replaced by "tls_name on doq" (expects "only applies to dot and doh") and "doh with a hostile tls_name" | `tls_name` is now valid on DoH; it stays refused on every other kind and hostile names stay refused |
| `services_test.go` `explicitSpec` helper: adds `ipvs.dot-probe.v1` only for a `dot` service (was: any `tls_name`) | independence: a DoH name must not imply the DoT capability (same change in `spec_requirements`) |
| Python/Go error text `tls_name only applies to dot services` -> `... dot and doh services` | wording follows the rule; no test asserted the old text elsewhere |
| No golden file changed; three new goldens added | `render-explicit-doh-dual-stack.conf`, `render-explicit-doh-ipv4-only.conf`, `render-explicit-dot-doh-dual-stack.conf` |

Earlier regression tests were not removed or weakened. The unnamed-DoH fail-closed render (`/bin/false`) is unchanged.

## 8. Security findings and limitations

- A gateway that listens is not a ready gateway; readiness needs a real round trip and a clean exposure guard.
- The exposure guard proves what it can reach from the backend itself; it cannot see a firewall or an upstream NAT. The live check from an external client is a requirement.
- `tls.allow_unencrypted_doh` behaviour with `tls.enabled=false`, query-log client identity, systemd sandbox start-up (`SystemCallFilter`, `DynamicUser` credentials) and HTTP/2 behaviour through real IPVS were **not** exercised live.
- `Cache-Control` is passed through only as `max-age=N`; the gateway does not cache.
- The agent role installs and starts the unit but is locked; nothing in a production build can reach it.
- Not delivered: certificate hot reload (R5), DoQ (R4), versioned role negotiation for downgrades.

## 9. Remaining release blockers

B2, B5 and B8 stay open. R5 (certificate hot reload, validation, LKG) is required before DoH can be activated. Live qualification of the gateway, systemd sandbox, query-log identity, `trusted_proxies`, `port_https` and the director probe through IPVS is outstanding. R4 and R6 are not started.
