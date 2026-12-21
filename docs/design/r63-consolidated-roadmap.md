# R6.3 consolidated roadmap (recorded 17 December 2026; checkpoint states refreshed 21 December 2026 after the C8 closure)

Status of this document: **requirements only for R-UI, R-CERT, R-PROV and R-RET; C0 to C8 are implemented and development-qualified (table below), none production-qualified**. Nothing below C3 is authorized or started. Each item is implemented only within a checkpoint the operator authorizes separately, and none of it changes the ten formal production release blockers (all stay open), the finding register, the 49 TEST-only acceptances or the two 2027-01-15 expiries.

## 1. Where the checkpoints stand

| Checkpoint | Scope | State |
|---|---|---|
| C0 | Real-binary verification in disposable environments | Done (`encrypted-dns-r63-c0-findings.md`) |
| C1 | Read-only discovery of an existing Unbound | Closed, live-accepted on TEST-DNS (16 Dec 2026) |
| C2 | Automated native installation on fresh hosts | Closed, live-accepted on TEST-UNBOUND (17 Dec 2026; `encrypted-dns-r63-c2.md` section 18) |
| C3 | Adoption of an existing Unbound (observe, or one fragment file) | Qualified in CI (2,398 events) and live on TEST-DNS (operator-supplied); re-exercised from the deployed image in C8 GAP-2 (run `50781053854`); `encrypted-dns-r63-c3.md`, `encrypted-dns-r63-c8.md` sections 1 and 8 |
| C4 | Managed Unbound configuration lifecycle | Qualified (C4-R1-S1 closed, 2,524 events; candidate `9d7be7e`); `encrypted-dns-r63-c4.md` |
| C5 | Upstream integration (AdGuard Home to Unbound) | **Development-qualified (C5-R2)** at documentation head `b07b856`, candidate `8398150`; NOT production-qualified. See `encrypted-dns-r63-c5.md` sections 12 and 13 |
| C6 | DoT certificates for the local encrypted upstream | **Development-qualified** (candidate `60fb6cb`, live run 50555111744: 79 PASS, 2 FAIL, both harness assertions; `encrypted-dns-r63-c6.md` section 11); NOT production-qualified |
| C7 | Update lifecycle | **Development-qualified with a documented harness exception** at `dcbb6bf` (CI `029a413`, 2,909 events; live run `50644486169` 29 PASS/1 FAIL preserved); `encrypted-dns-r63-c7.md` sections 22-26; NOT production-qualified |
| C8 | Final qualification of the Unbound role | **Development-qualified 2026-12-21 (operator approval), two-image scope; NOT production-qualified.** GAP-1/GAP-3: run `50682861431` on image `…@sha256:02bcc4f5…8457`; GAP-2: run `50781053854`, 72 of 72 checks, on the C8-R2 image `…@sha256:1cc65503…f2a7` (agent `0.6.0-rc1-dev.ef5c1b606bfb`); CI run `50694365977` on `8bec38d`, 2,933 events; every failed attempt retained. `encrypted-dns-r63-c8.md` section 8 |
| R-UI | Resolver interface reorganization (section 2) | Requirement only |
| R-CERT | NPMplus centralized certificate integration (section 3) | Requirement only; new formal checkpoint |
| R-PROV | Improved fresh-host provisioning overview (section 4) | Requirement only |
| R-RET | Retirement of the FourNine deployment package (`fournine-zip-retirement-matrix.md`) | Matrix prepared; nothing retired |

## 2. R-UI: Resolver interface reorganization

The Resolver (Unbound) tab has grown by checkpoint. It should be reorganized once C3 to C5 settle what it has to show, not before.

- **Tabs:** Overview, Configuration, DNSSEC & TLS, Statistics, Logs, Management.
- **A visible health and ownership summary** at the top of every tab: who owns the installation (the operator, or AdGuard Admin), what was last verified and when, and whether anything needs attention.
- **One state vocabulary,** each state with a distinct label and a plain-language explanation: *Discovered unmanaged*, *Observed only*, *Managed*, *Installing*, *Ready*, *Not verified*, *Blocked*, *Unavailable*, *Drifted*. C3 already adds *Observed only* and *Drifted*; the others exist from C2. A state is never reused for another meaning.
- **The two "What was verified" sections must not be confused.** Today the page can show two blocks with that title: the managed runtime verification (the agent's own report on an installation AdGuard Admin made) and the read-only discovery verification (what a discovery saw on a host AdGuard Admin does not own). They answer different questions and carry different weight. They get different titles, different places and a one-line statement of what each does and does not prove.
- **Completed plans and progress history collapse** once an installation is Ready, and stay one click away.
- **Statistics (future, with C4 to C7):** cache hits and misses, query rates, recursive resolution times, cache memory use, DNSSEC result counts, per-worker statistics. Only what Unbound reports, labelled with its source and age; nothing estimated.
- **Constraints:** English and Dutch complete; desktop and mobile; light and dark; keyboard and screen-reader usable; no regression of any existing browser test.

## 3. R-CERT: NPMplus centralized certificate integration (new formal checkpoint)

**Today.** NPMplus (10.0.30.123) owns and renews the Let's Encrypt wildcard certificate for `*.fournine.cloud`. The current FourNine scripts under `/opt/fournine-cert-sync/` (`servers.conf`, `sync-certificates.sh`, `fournine-cert-sync.service`, `fournine-cert-sync.timer`, every 15 minutes) copy it by SSH to each DNS host, where `/usr/local/sbin/adguard-cert-deploy` installs it. **That mechanism keeps running untouched.** NPMplus is not modified.

**Target.** NPMplus to AdGuard Admin to authenticated agents to the DNS backends that should have it:

1. NPMplus sends the renewed certificate and key **once**, to AdGuard Admin, through a dedicated, authenticated, secure import.
2. AdGuard Admin validates certificate, key, chain and hostname coverage; stores the key securely; versions and fingerprints each certificate and ignores a duplicate; assigns certificates to zones or servers; delivers to new servers automatically and to existing ones on renewal; recovers an agent that was offline when a renewal happened.
3. Delivery is staged for service continuity: write, validate, activate safely, verify, keep a last-known-good copy and roll back on failure.
4. Operators see expiry notifications, per-host status and an audit history, and the real DoH, DoT and DoQ endpoints are verified over IPv4 and IPv6 after activation.

**Rules.**
- First review and reuse the existing agent authentication and the existing certificate role (R6.1), and record why before adding anything.
- **A private key never appears in a log, an audit entry, an API response or the interface.**
- A wildcard private key is not distributed to IPVS direct-routing directors unless they genuinely need it (a director that only forwards packets does not).
- Keep five trust domains separate and never share a key or a CA between them: the **public DNS wildcard certificate**, the **local Unbound DoT CA**, the **Management CA**, the **Internal Hop CA** and the **Agent CA**.
- No interruption of the current sync during development or rollout; cut-over is a separate, reversible, operator-approved step.

**Open design questions, to settle in a design proposal before any code:** the NPMplus-side hook (a deploy hook or a periodic pull), the authentication of the import, how key storage relates to the existing Fernet-encrypted secrets, and how a certificate maps to a service that is not an AdGuard Home DoH or DoT listener.

## 4. R-PROV: Improved fresh-host provisioning overview

The provisioning page should say, per host, what **will** and what will **not** be installed, so nothing is a surprise:

- DNS backend options (AdGuard Home; Unbound beside it) and load-balancer options, each with what it installs.
- Directors do not get AdGuard Home, Unbound or the wildcard certificate unless a stated need requires it.
- Five things shown separately: **operating-system preparation, packages, managed configuration, approvals, runtime verification**. One passing does not imply the next.
- Stock systemd-resolved is preserved; no operator-owned setting is changed silently; anything that would change one is listed and needs approval.

## 5. CLEAN environment

CLEAN-DNS and CLEAN-LB stay **unchanged for now**. Reinstalling them as genuinely fresh servers is a separate operator authorization and is never done automatically. Until then, fresh-host evidence comes from disposable hosts and from TEST-UNBOUND.

## 6. Retirement of the original deployment package

See `fournine-zip-retirement-matrix.md`. The package is not marked obsolete until every capability and every recovery procedure in the matrix is implemented, qualified and accepted.

## 7. The remaining path to a release (added 21 December 2026)

The single prioritized checklist is `encrypted-dns-r63-release-readiness.md`. In short, in the order proposed there (for operator confirmation): (1) the dated security items (two unreviewed SQLite CVEs, the two exceptions expiring 2027-01-15, a fresh scan) and the two operator decisions on certificate activation and OR-1; (2) B8, B5 and B2, the preconditions for trustworthy live evidence; (3) dual-stack encrypted interoperability, DoH external admin exposure, certificate renewal and generation race, client identity, multi-director and multi-backend HA, and DoQ/QUIC limits; (4) the production security assessment, the final-candidate re-qualification decision, the review of `docs/unbound.md` and release notes. The ten blockers all stay open, the finding register and the 49 TEST-only acceptances are unchanged, `main` stays at `f73bfe5`.

Security remediation plan (proposal, 2026-12-21, no change applied): `encrypted-dns-r63-security-remediation-plan.md`.
