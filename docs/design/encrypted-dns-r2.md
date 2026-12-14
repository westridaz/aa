# Encrypted DNS release roadmap: R2 checkpoint (native DNS-over-TLS)

Scope: roadmap item R2 after R1.1. DoT over IPVS Direct Routing on TCP 853, IPv4 and IPv6, TLS terminated **only on the AdGuard Home DNS backends**; the directors hold no private TLS keys and never terminate TLS. **DoT stays disabled**: `dotAvailable` is `false` in every production build, so an agent refuses a DoT spec, advertises no DoT capability, and the control plane never sends one. DoH and DoQ stay refused. No activation, deployment, merge or R3 work. `main` stays at `7f965a56673b7b967e66d7383a2ede9c54f8d722`.

## 1. What already existed and what R2 adds

Existing before R2 (earlier phases): the explicit service model, the `dot` kind with a validated `tls_name`, the native DoT health probe (`probe-dns --proto dot`, verified chain and name, framed DNS exchange, bounded, source-avoiding for IPv6), the dual-stack renderer, and the encrypted lock.

R2 adds:
| Item | Change |
|---|---|
| Independent per-kind gating | the single lock is now per kind (`kindAvailable`): `dotAvailable` lifts DoT alone, `encryptedKindsAvailable` (tests only) lifts all. Lifting DoT does **not** lift DoH or DoQ |
| Per-service capability negotiation | `ipvs.dot-probe.v1` is the DoT service capability (unchanged name, so earlier assertions hold); new names `ipvs.doh.v1` and `ipvs.doq.v1`, listed by no build. A DoT agent does not satisfy a DoH or DoQ requirement (agent, manager and `verify-services`) |
| Declared requirements | a spec must declare the capability of every kind it lists, or the agent refuses it |
| Gate header | the `# adguard-admin-requires:` header now lists what the **enabled** services need (a disabled service and a removed one still render the same file) |
| Manager validation | `validate_services`: tls_name rules mirror the agent, DoT TCP only, one service per protocol/port, DoH/DoQ refused, plain DNS UDP+TCP 53 must remain enabled whenever an encrypted service is enabled |
| Goldens | `render-explicit-dot-dual-stack.conf`, `-ipv4-only.conf`, `-backend-without-ipv6.conf`; the five-service golden header lists `doh`, `doq` capabilities (1 line) |
| Tests | `agent/internal/roles/keepalived/r2_test.go`, additions to `backend/tests/test_r1_gates.py` |

## 2. Behaviour (by design and by test)

- **Probe target.** Each DoT real server is checked at its **own** address and port 853 (`192.0.2.11:853`, `[2001:db8:0:1::11]:853`), never at a VIP, with the strict name (`--tls-name`), the system trust store, TLS 1.2 minimum, and a DNS response check. A DoT real server is never checked with the plain probe.
- **Source-IP behaviour.** The IPv4 probe is unchanged; the IPv6 probe is told to avoid the VIP as its source, exactly like the plain probes. The port 53 virtual-server blocks and the whole VRRP section (except the gate) are byte-identical with and without DoT (tested).
- **Services.** Plain UDP/TCP 53 stay; DoT adds TCP 853 for each family that has a VIP and at least one backend with that address. DoT cannot share TCP 53 and cannot be UDP.
- **Health failure.** A failing probe keeps `inhibit_on_failure`: the real server is weighted to 0 for that service only. (keepalived behaviour: **not proven here**, live requirement.)
- **Drain.** Drains apply to the DoT virtual servers in both families, survive an identical reconcile, a reload and a rollback (tested).
- **Applied state, rollback, restart.** The R1 mechanism applies unchanged: `lkg.json` records `dot`, status reports it only while the file is the last known good and the kernel table matches; a failed DoT change rolls back to the previous verified file; a kernel table missing the DoT virtual servers is never reported converged (tested).
- **Downgrade.** A binary without DoT refuses the DoT spec, does not rewrite the file (the configured service is not silently removed), and its `verify-services` fails the DoT file, so keepalived keeps that director out of MASTER **as long as the gated file stays active**. R1.1's limitation stands: the gate cannot protect a file an incompatible binary rewrites.
- **Rejected:** empty, IP-literal, wildcard, trailing-dot, port-bearing, underscore, over-long, non-ASCII and shell/newline names; dot without `tls_name`; `tls_name` on other kinds; missing or mismatched capability declaration; DoH or DoQ; UDP DoT; encrypted services without plain DNS on 53.

## 3. Limitations stated plainly

1. **Trust store.** The probe verifies against the system trust store. A private CA is not supported until R5 (certificate requirements); a backend with a private-CA certificate fails the probe, fails closed.
2. **R2 does not configure AdGuard Home.** Encryption settings, certificate installation, the VIP on `lo` for TLS and the 853 listener are R3/R5. Until then a DoT service has no listener to probe.
3. **A probe pass proves** a valid certificate for the name, a completed handshake and DNS framing; it does not prove resolution works (same policy as the UDP/TCP probes).
4. All verification is by unit and harness tests; **no live behaviour is claimed**. The directors' TLS-key-free property is structural (no code path in the agent reads or writes a DoT certificate or key) and is to be confirmed live (`ls` of key material on a director in the consolidated session).
5. The R1 residual risks (very old agents, a rewritten file) are unchanged.

## 4. Outstanding release blockers

B2 (live rollback and reboot), B5 (fresh port-3000 provisioning), B8 (dev isolation), R1.1 live gate observations, plus R3 (AdGuard encryption provisioning and activation, gated on R5), R5, R4, R6 and versioning. No activation is possible before the consolidated live session passes.

## 5. Test accounting

| Checkpoint | Backend | Go `--- PASS` | Events |
|---|---|---|---|
| R1 (baseline for this stage) | 799 | 303 | 1,102 |
| R1.1 (`2dba5775`, CI `49366935923`) | 799 | 309 (+6) | 1,108 |
| R2 (`440abde4`, CI `49369112810`) | 820 (+21) | 329 (+20) | **1,149** |

Zero failures and zero skips. **Existing tests that were changed, disclosed:**
- `backend/tests/test_r1_gates.py`: two of my own R1 tests asserted the R1 "one capability for every encrypted kind" bundle. R2 explicitly requires independent gating, so they were rewritten (same two events, new assertions: per-kind capability; DoH/DoQ refused by the manager). One other R1 test used DoH only as an example and now uses DoT.
- `services_test.go` helper `explicitSpec` now also declares `ipvs.doh.v1`/`ipvs.doq.v1` when those kinds appear (the agent now requires the declaration); no assertion changed.
- Golden `render-explicit-five-services-dual-stack.conf`: the `# adguard-admin-requires:` header line now lists the doh and doq capabilities; and in R1.1 `chk_services` lost `weight -200` for `init_fail` (`fall 3`).
- No test was removed or skipped; all other earlier tests, including the capability negotiation assertions of lines 223–240, are untouched and pass.

## 6. Artifacts

| Stage | Commit | CI run | Image run | Image digest |
|---|---|---|---|---|
| R1.1 (code) | `2dba577524a845f9a30c7f39952ab4377ccdd5ba` | `49366935923` | `49366935656` | `sha256:e91c981d84a797cf06ea62f91f1373218eba363d5eab0a47931aaba133f882a9` |
| R2 (code, agent version) | `440abde46601bd82736d2adb573949b1bdd3bdf3` | `49369112810` | `49369112746` | `ghcr.io/westridaz/aa@sha256:7c0abb9fda998ff7ed78cff9d9b2591e880bf5db6f315ea101de988eaee92019` |

All six CI jobs (backend, frontend, agent tests, agent builds amd64/arm64/arm) and each image build succeeded. A later docs-only commit does not change the agent version but has its own image digest.
