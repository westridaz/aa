# Encrypted DNS release roadmap: R4 checkpoint (native DNS-over-QUIC)

Scope: roadmap item R4 after R5. Native DoQ (RFC 9250) over **UDP 853** through IPVS direct routing, IPv4 and IPv6, with a real QUIC health probe. Nothing is merged, deployed or activated: `doqAvailable` is false in every build, so a real host still refuses DoQ, as it does DoT and DoH. This document states only what automated tests and CI prove; every item that needs a live QUIC/IPVS/AdGuard Home environment is listed in section 9 and is **not** claimed.

## 1. Architecture

```
client --QUIC/UDP 853--> director VIP (IPVS, DR)  --same UDP datagrams, client source address kept-->  backend (AdGuard Home)
                         no TLS key, no QUIC                                                           terminates QUIC + TLS 1.3, ALPN doq
                         DoT stays TCP 853, DoH stays TCP 443, plain DNS stays UDP/TCP 53
```

* QUIC and TLS terminate **only** on the DNS backends. A director holds no private key and runs no QUIC listener; it forwards datagrams. Direct routing keeps the client's source address and cannot remap a port, so the backend must listen on UDP 853 as well (enforced, section 6).
* DoT (TCP 853) and DoQ (UDP 853) are different IPVS slots and coexist; a golden proves both render in both families with the port-53 and DoT blocks byte-identical to a zone without DoQ.
* The certificate is the R5 validated store: `tls_listeners.doq_port` (AdGuard `tls.port_dns_over_quic`) reads the same `live/` files DoT uses. The HTTPS admin interface is not touched: `tls.port_https` set is still refused by the R5 policy, and the admin address stays on loopback.
* DoQ is **independently capability-gated** (`ipvs.doq.v1`, listed by no production build) and independently locked (`doqAvailable`). Lifting it lifts neither DoT nor DoH, and lifting those lifts not DoQ (tests in both directions). A DoQ service does not make a spec require the DoT capability.

## 2. QUIC dependency (R4.2)

**Choice: `github.com/quic-go/quic-go v0.66.0`** (MIT). It is the QUIC implementation AdGuard's own DoQ stack is built on (so the probe speaks the dialect the server speaks), pure Go (`CGO_ENABLED=0` cross-builds for amd64, arm64 and arm keep working: all three agent build jobs pass), maintained (releases are frequent and security advisories are published and fixed), and uses Go's own `crypto/tls` QUIC support, so there is no TLS fork.

**How it was pinned.** The sandbox cannot reach the Go module proxy and this work does not work around that, so resolution ran in CI (`.github/workflows/deps.yml`, which never changes the repository): `go get`, `go mod tidy`, `go mod verify` ("all modules verified"), the module list with licence files, and `govulncheck`. The `go.mod` and `go.sum` committed here are the printed output of that job (artifact download is also blocked from the sandbox, so they were taken from the job log, and CI's own `go mod download` and build re-verify every hash against the checksum database).

| module | version | role | licence (file seen in CI) |
|---|---|---|---|
| github.com/quic-go/quic-go | v0.66.0 | QUIC | MIT |
| golang.org/x/crypto | v0.61.0 | indirect, runtime | BSD-3-Clause (Go authors) |
| golang.org/x/net | v0.65.0 | indirect, runtime | BSD-3-Clause |
| golang.org/x/sys | v0.51.0 | indirect, runtime | BSD-3-Clause |
| gopkg.in/yaml.v3 | v3.0.1 | existing | MIT and Apache-2.0 |
| github.com/quic-go/go-ossfuzz-seeds, github.com/stretchr/testify, go.uber.org/mock, go.yaml.in/yaml/v3, gopkg.in/check.v1 | listed in `go.sum` only | quic-go's test dependencies; present for module-graph checksum completeness, not built into the agent | MIT / Apache-2.0 / MIT+Apache / BSD |

**Findings, as they happened.**
1. `go get quic-go@v0.66.0` pulled **x/net v0.56.0** and **x/crypto v0.54.0**. `govulncheck` (run 49413210489) reported known vulnerabilities in those module versions: x/net fixed in v0.57.0 to v0.64.0 (GO-2026-5026, 6603, 6610, 6611, 6612, 6617, 6860, 6866, 7051, 7052) and x/crypto fixed in v0.55.0 to v0.58.x (GO-2026-5932, 6303, 6354, 6355). Go's minimal version selection lets the agent require newer versions than quic-go does, so the module resolves **x/net v0.65.0, x/crypto v0.61.0, x/sys v0.51.0** (the newest releases at the time). The re-run (49413434879) printed **"No vulnerabilities found."**
2. The same run flagged four standard-library `net/http` advisories (GO-2026-7037, 7049, 7051, 7052) on the **runner's cached Go 1.26.11**; they are fixed in 1.26.12. That is a toolchain freshness problem, not the new dependency (the agent already used `net/http`). The CI agent job and the dependency job now ask `setup-go` for the newest 1.26 patch (`check-latest`). The shipped image builds with `golang:1.26-alpine`, which floats to the newest 1.26 patch at build time.
3. quic-go v0.66.0 requires **Go 1.26**, so the agent module's `go` directive moved from 1.24 to **1.26.0**. CI and the Dockerfile already build with 1.26; a developer toolchain older than 1.26 can no longer build the agent. The earlier-reported quic-go advisories (HTTP/3 QPACK expansion, fixed in 0.57.0 and 0.59.1; a panic when queueing undecryptable packets, fixed in 0.54.1) are all before v0.66.0, and the agent uses no HTTP/3.
4. **CI gate.** The agent job now runs `govulncheck ./...` (with the newest Go 1.26 patch) before the tests; a reachable vulnerability fails the job. Its first run, on the probe commit, failed there for the stale-toolchain reason above, **before the tests ran**; that is why that commit has no passing CI of its own (section 8).

**Standing rule.** An unresolved vulnerability in this module set, or in the Go toolchain used for the shipped image, is a **release blocker** for enabling DoQ. `govulncheck` clean on the release commit is part of the consolidated acceptance. Vulnerability databases change daily; "No vulnerabilities found" is a statement about the day it ran.

## 3. The probe (R4.3): `probe-dns --proto doq --tls-name NAME [--avoid VIP6] addr:port`

A pass means: a QUIC handshake over TLS 1.3 with a certificate valid for `NAME`, ALPN `doq` negotiated, one DoQ query accepted on a client-initiated bidirectional stream, and a well-formed DNS response on that stream followed by FIN. A listening UDP socket proves none of this; a test shows a bound-but-silent socket and a plain-DNS-over-UDP responder both fail.

| requirement | how |
|---|---|
| connect to each backend, never the VIP | `addr` must be an IP literal and port (a name is refused; no resolver is used); the renderer targets `real_server` addresses only (test checks no probe line targets a VIP) |
| SNI and verification by configured name | `ServerName` = validated `tls_name`, `RootCAs` = system store; the dial is to the IP |
| TLS 1.3 and ALPN | `MinVersion` 1.3; offers only `doq`; the negotiated protocol must be exactly `doq` (a server selecting `h3`, `dot` or nothing is refused and receives no query) |
| no 0-RTT | no session cache, `Allow0RTT` false, a connection reporting early data is refused |
| framing and IDs | query = 2-byte length + message with **ID 0** (RFC 9250 4.2.1); the response must carry ID 0; exactly one length-prefixed message, then FIN. Refused: short header, QR clear, wrong question, truncated body, zero length, no response, trailing bytes, and a response not followed by FIN |
| bounds | one deadline (`--timeout`, keepalived `misc_timeout`) covers handshake, stream and read; `HandshakeIdleTimeout` and `MaxIdleTimeout` equal it; the 2-byte prefix caps a response at 65535 bytes; the server may open no streams (`MaxIncomingStreams` -1) |
| closure, reset, errors | stream reset, application close, idle and handshake timeouts, transport errors and certificate failures each produce a distinct message (wrong host, expired, unknown authority, missing intermediate tested) |
| IPv6 VIP as source | the probe binds its own UDP socket and reuses `sourceAvoiding`, exactly like the TCP-based probes |
| resources | the socket, transport and connection are closed on every path; a test runs failing and succeeding probes and checks goroutines return to baseline |
| no fallback | one transport, one outcome; `ParseProto` still refuses `doq` (and `doh`) so nothing can select it by accident |

Response-code policy is the same as the other probes: a valid response of any code proves the transport, not that recursion works (the separate resolver-readiness roadmap item).

## 4. UDP amplification and resource-exhaustion review

* The agent adds **no QUIC listener**. The only UDP traffic it originates is the probe's Initial packet to a configured backend address, so it cannot be used as a reflector for third parties. Directors only forward datagrams under IPVS; with direct routing a spoofed-source datagram sent to the VIP is answered by the **backend directly to the spoofed address**, so the amplification limit lives in the backend's QUIC server (RFC 9000: at most three times the received bytes before the client address is validated; Initial datagrams must be at least 1200 bytes). Whether AdGuard Home's current QUIC stack enforces that limit, uses Retry or address-validation tokens, and caps concurrent connections and streams is **not verified here** and is a live item (section 9). R4 adds no rate limiting; an operator-level limit on UDP 853 at the edge is a deployment decision.
* Probe-side bounds: one connection and one stream per run, 65535-byte response cap, the single timeout, and a keepalived-spawned child that exits. Concurrency is tested (8 simultaneous probes, one server connection each, nothing shared or resumed).
* Large-response risk through the VIP is the same as for plain DNS over UDP and TCP, and DoQ responses are not truncated by UDP size limits (they go on a stream).

## 5. IPVS connection affinity (R4.4): analysis and decision

Facts used (Linux IPVS; from the kernel's documented behaviour and `ipvsadm(8)`; **verified live: nothing here**, see section 9):
* IPVS keeps a connection-table entry per UDP flow (client address and port, virtual address and port) and sends every datagram of an existing entry to the same real server. A new flow is scheduled; the entry's timer is refreshed by traffic, default UDP timeout **300 s** (`ipvsadm -l --timeout`). So an ordinary QUIC connection, which keeps its 4-tuple, keeps its backend while it stays active. QUIC idle timeouts are typically far shorter than 300 s (the probe's own is its few-second timeout), so the standard UDP timeout is not expected to cut an active connection; it is not changed by R4 and its fit is a live check.
* The timeouts (`ipvsadm --set`, keepalived `lvs_timeouts`) are **global**: they would change plain DNS and every other service. R4 does not set them.
* IPVS persistence (`-p`, keepalived `persistence_timeout`) is per virtual service. It would pin all flows of one client IP (default /32, IPv6 /128 granularity) to one backend and so survive a client **port** change, but it (a) skews load for clients behind carrier NAT, (b) creates a persistence template that outlives a failed real server whose weight was set to 0 (`inhibit_on_failure`), unless the global `expire_quiescent_template` sysctl is changed, and (c) is a new service-level behaviour with no live evidence behind it. **Decision: not used.** The renderer test asserts the DoQ virtual server has no `persistence*`, timeout or other flow-handling keyword, and that no global timeout is rendered.

**Resulting behaviour, documented rather than hidden (the first release makes no stronger promise):**
* A client address or **port change** (NAT rebinding, Wi-Fi to mobile) creates a new IPVS flow that may be scheduled to a different backend. That backend has no state for the QUIC connection, so the connection fails and the client must start a new one. QUIC connection migration is **not** supported through IPVS in this release.
* **Backend loss or failover:** with `inhibit_on_failure` a failed backend gets weight 0; flows already pinned to it keep going there until the client gives up (its idle timeout) and reconnects. A reconnect from a **new** source port is a new flow and goes to a healthy backend; a client that reuses the same source port can keep hitting the dead backend until its entry expires. If a backend is *removed* rather than weighted down, the kernel drops packets for flows pointing at it (default `expire_nodest_conn=0`), and clients time out and reconnect.
* **Drain** (weight 0) keeps existing QUIC flows on the backend and sends new ones elsewhere, like TCP.
* Expected client behaviour: a failed or timed-out DoQ connection is a transport failure the client must answer by opening a new connection; whether a given client also retries over another protocol is that client's own policy (the probe never does). Real client behaviour is a live item.
* No transparent migration or failover is promised.

## 6. Service integration (R4.5)

* **Agent `keepalived`**: kind `doq` now has `fixedPort` 853 (refusals: TCP, any other port, two services in one slot); `tls_name` is accepted on `doq` as on `doh` and, when present, the service gets `probe-dns --proto doq --tls-name NAME [--avoid VIP6] addr:853` for every real server in both families; an **unnamed DoQ service still fails closed** (`/bin/false`, weight 0). `doqAvailable` is the independent lock and `kindAvailable`/`capabilityAvailable` follow it. The R1.1 hard VRRP eligibility gate, drain preservation, durable applied-service verification, reload classification (a probe-name change is a reload, adding the first encrypted service is restart-class), rollback and downgrade protection apply to DoQ through the same generic code, and tests prove each for DoQ.
* **Manager** (`capabilities.py`): DoQ is still never sent (`SENDABLE_ENCRYPTED_KINDS` is `{dot}`); the structural rules match the agent (UDP 853 only, messages updated); a DoQ name does not add the DoT capability; capability loss for a DoQ-applied director is reported without removing services.
* **AdGuard Home**: `tls_listeners.doq_port` must now be **853 or 0** (a listener elsewhere would never be reached through direct routing); DoQ uses the same certificate files as DoT, the same restart/verify/restore transaction and the same refusal of `tls.port_https`. DoQ activation remains locked by `adguard.EncryptedListenersAvailable`.

## 7. What AdGuard Home does (research, not live-tested)

AdGuard Home serves DoQ on the `tls.port_dns_over_quic` UDP port (default 853) once encryption is configured, and, per its changelog as cited by community reports (v0.107.7), it switched to the RFC version of DoQ (RFC 9250), whose ALPN token is `doq`; draft implementations used `doq-i00`/`doq-i02`/`dq`. The probe requires `doq` exactly, so an AdGuard Home build that offered only draft tokens would be reported unhealthy (fail closed). Whether the AdGuard Home version in use negotiates `doq`, enforces TLS 1.3, and handles a client FIN and ID 0 as the probe sends them is a **live item**.

## 8. Tests and regression accounting

Starting point: `dc3d4c4` (R5 docs), baseline **1,344 events = 822 backend + 522 Go** (Go counted as `--- PASS` lines in the agent test log, backend as pytest's "N passed"). The R5 TOTP note stands unchanged: on the R5.4 commit `a735cb3` CI run 49402534598 **failed its first attempt** (`tests/test_totp.py::test_sign_in_then_asks_for_the_code`, a 30-second time-step boundary flake; 1 failed, 821 passed) and passed on re-running the failed jobs. R5 did not change the backend, and it must not be described as a clean first-attempt run. R4 did not touch that test and had no re-runs.

| commit | what | CI run | result |
|---|---|---|---|
| `e89af16` | dependency-audit workflow (no repository change) | 49413210339 | **cancelled** by the next push (concurrency group); its audit run 49413210489 succeeded and found the x/net, x/crypto and stale-toolchain issues of section 2 |
| `1783b5e` | audit resolves newest golang.org/x | 49413434736 | success (6 jobs); audit run 49413434879: "No vulnerabilities found" |
| `d7f895f` | pinned quic-go, DoQ probe and tests, `--proto doq`, govulncheck gate | 49414166877 | **`agent tests` failed at the govulncheck step** (four stdlib `net/http` advisories on the runner's cached Go 1.26.11) **before any test ran**; frontend, backend and all three agent builds succeeded; image 49414166865 succeeded; audit 49414166869 succeeded. Not a clean run, and the probe's tests had no CI verdict of their own on this commit |
| `062ecd8` | DoQ renderer, validation, lock, goldens, `r4_test.go`; CI takes the newest Go 1.26 patch | 49415068856 | success, all six jobs (agent tests, agent builds linux/amd64, linux/arm64, linux/arm, backend tests, frontend build); Go **576** PASS, 0 FAIL, backend 822 passed; image 49415068892 success |
| `75afe80` | manager rules, AdGuard `doq_port` 853, tests | 49415634456 | success, all six jobs; Go **577** PASS, 0 FAIL (race detector on), backend **830** passed; image 49415634213 success |

Result at the code checkpoint (`75afe80`): **1,407 events = 830 backend + 577 Go**, i.e. all 1,344 baseline events preserved plus **63 new** (8 backend, 55 Go). The agent version is `75afe80` (last commit touching `agent/`); documentation-only commits after it do not change it. Pinned image of the code commit: `ghcr.io/westridaz/aa@sha256:46ab59bf4f05612ee4d4b83702fdb26c6af2adcc8686b60188ae9cc31acc944f` (the later docs commits publish images of their own digests; the pin is the code commit's).

New tests: `agent/internal/dnsprobe/doq_test.go` (real in-process QUIC server on loopback, isolated test PKI: IPv4 and IPv6, TLS 1.3, ALPN, SNI, no 0-RTT, ID 0 and FIN on the wire, chain and hostname failures, default trust store, ALPN mismatch gets no query, ten response-validation cases, reset, connection close, no answer, silent UDP socket, plain-DNS responder, name and address handling, source avoidance, concurrency, goroutine cleanup); `agent/internal/roles/keepalived/r4_test.go` (locks and independence in both directions, capability declaration and downgrade, validation, three goldens, probe targets and IPv6 source avoidance, byte-identity of port 53 and DoT blocks, unnamed fail-closed, drain in both families, reload classification, durable applied state and rollback, kernel-lacks-service, downgrade, gate); `backend/tests/test_r4_doq.py`; one AdGuard `doq_port` case.

**Superseded assertions and goldens (every change to a pre-existing test or golden):**
1. `services_test.go` `TestServiceValidation`: the row "tls_name on doq" (expected refusal "only applies to dot and doh") is **removed**, because R4 deliberately accepts `tls_name` on `doq` (it is how a DoQ service gets its probe). It is replaced by a row for `tls_name` on plain DNS over TCP, expecting the new wording "only applies to dot, doh and doq". The pre-existing "tls_name on plain dns" row still passes (its substring "only applies to dot" still matches).
2. `r2_test.go` (`TestLiftingDoTDoesNotLiftDoHOrDoQ`) and `r3_test.go` (`TestLiftingDoHDoesNotLiftDoTOrDoQ`): the DoQ fixture port changed from 8443 to **853**, because native DoQ is now fixed to UDP 853 and the port rule is checked before the availability rule; the assertion (DoQ stays refused while another kind is lifted) is unchanged.
3. Error text: "tls_name only applies to dot and doh services" became "... dot, doh and doq services" (agent and manager).
4. New refusals that did not exist before: `doq` on any port but 853 (agent and manager), `tls_listeners.doq_port` other than 853 or 0 (agent AdGuard role).
5. `agent/go.mod` `go` directive 1.24 to 1.26.0 and the `go.sum` content (section 2); CI `setup-go` `check-latest` for the agent job and a `govulncheck` step.
6. **No existing golden changed.** Three goldens are new: `render-explicit-doq-dual-stack.conf`, `render-explicit-doq-ipv4-only.conf`, `render-explicit-dot-doq-dual-stack.conf`. Port-53, DoT and DoH output is byte-identical (tests compare blocks and the legacy goldens).
7. The roadmap's R4 item 1 proposed IPVS source persistence; this checkpoint did **not** adopt it (section 5), so that sentence is superseded by section 5 below. Reconsider it if the live test shows port-change resets matter; it is one per-service keyword, but needs live evidence first.

Local verification note: the sandbox cannot download Go modules, so local checks used a type-check stub of quic-go; **all behavioural verdicts above come from CI**, where the module is real.

## 9. Not proven here: live acceptance items (added to the consolidated release acceptance)

1. A real QUIC handshake, ALPN `doq` and a query against a real AdGuard Home listener on UDP 853 on each backend, IPv4 and IPv6, with the R5 certificate (including renewal, and the AdGuard Home open-two-files certificate/key generation race retained from R5).
2. Real IPVS behaviour for UDP 853: flows stay on one backend while active; behaviour on client port change; backend failure with `inhibit_on_failure`; drain; the real UDP timeout; confirming the analysis in section 5 and the client retry behaviour of at least two real DoQ clients.
3. AdGuard Home's QUIC amplification limits, address validation, connection and stream caps under load, and the effect of UDP 853 flood traffic through the VIP.
4. The agent's `probe-dns --proto doq` run by a real keepalived against real backends, and the director VRRP gate with DoQ.
5. The sandbox CI proves the probe against an in-process quic-go server only; it does not prove interoperability with AdGuard Home's stack.
6. B2, B5, B8, R3 and R5 live qualification, certificate-role provisioning, certificate-status presentation, expiry-monitoring integration and encrypted certificate-store backup stay open on the R6 checklist.

## 10. Release blockers outstanding after R4

DoQ activation locked; all live items above; any vulnerability reported by `govulncheck` on the release commit; Go toolchain 1.26 required for builds.
