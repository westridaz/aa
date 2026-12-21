# R6.3 release-readiness checklist (after the C8 closure, 2026-12-21)

Status: **one prioritized checklist; everything is OPEN unless it says otherwise.** C0 to C8 are development-qualified (`encrypted-dns-r63-c8.md` sections 1 and 8); **none of this is production-qualified and nothing here is authorized**: no merge to `main` (stays at `f73bfe5`), no production deployment or activation, no DEV or existing-host change, no firewall change, no security waiver or acceptance, no certificate grant. `docs/release/finding-register.json` is not modified by this document.

**How to read the order.** The documents I reviewed (`encrypted-dns-release-roadmap.md`, `encrypted-dns-r63-c8.md` section 1.2, `encrypted-dns-r627.md`, `r63-consolidated-roadmap.md`) list the ten blockers and their limits but do not rank them. The ranking below is **my proposal for operator confirmation**: (1) what has a date or is a decision only the operator can take, (2) what is needed before any other live evidence can be trusted, (3) what needs live evidence on TEST, (4) what can only be done last. Where a closing criterion is written in an earlier document it is quoted; where it is not, the item says so rather than inventing one.

## Priority 1: dated and operator-only decisions (start now)

- [ ] **P1.1 Release-security gate fails today** (expected shape `UNREVIEWED (fail): 2`, `RELEASE BLOCKERS (fail): 0`). CVE-2026-154739 and CVE-2026-154740 (`libsqlite3-0 3.46.1-7+deb13u2`, no fixed version) are **unreviewed: not accepted, not waived**. Needed: the operator reviews each (applicability and mitigation) or the base image moves to a fixed package. The register's own rule is that an entry is "accepted for TEST qualification only, never for release", so for a release the finding has to be fixed, not accepted.
- [ ] **P1.2 Two TEST acceptances expire on 2027-01-15** (25 days from 2026-12-21, my count): CVE-2026-91094 and CVE-2026-119586. Needed before that date: a fixed package or a recorded re-review; otherwise the gate fails on that date.
- [ ] **P1.3 Re-run the release-security scan on the release-candidate base image** after P1.1 and P1.2 and keep the result as evidence. The 49 register entries are TEST-only acceptances and stay that way; closing the gate for a release means the register has no entry the release depends on.
- [ ] **P1.6 Security remediation plan (proposed 2026-12-21, awaiting approval).** `encrypted-dns-r63-security-remediation-plan.md`: no Debian 13 fix exists for any of the 13 CVEs; SQLite 154739/154740 have no upstream release fix; proposed steps R1 to R6, each needing operator approval; the production position for the 49 TEST-only acceptances (accept with evidence, require fixes, or change base) is an operator risk decision.
- [ ] **P1.4 Certificate activation decision (operator)**, see the restrictions section below.
- [ ] **P1.5 OR-1 design decision (operator)**, see the OR-1 section below.

## Priority 2: preconditions for trustworthy live evidence

- [ ] **P2.1 B8, DEV isolation.** Open: dev manager network isolation not established and no audit evidence that production agents were not contacted. Closing criterion (`encrypted-dns-r0.md` section 4, quoted in the roadmap): evidence plus re-established isolation, **without touching the production manager or NPMplus**; the live KMS firewall is not to be modified. Do first: every later live run on DEV or TEST depends on trusting the isolation.
- [ ] **P2.2 B5, fresh provisioning on web port 3000.** Corrected in R0; **live verification pending** (the C2 live runs fixed the related port-53 case, not this one).
- [ ] **P2.3 B2, rollback and reboot.** Closing criterion (roadmap R1): one focused scripted live rollback test **and** one live reboot test, both must actually pass; no return to the extended manual programme. Around each reload record `ipvsadm -Ln --daemon` and `net.ipv4.vs.backup_only` before and after.

## Priority 3: live evidence on TEST that the encrypted-DNS path still lacks

- [ ] **P3.1 Dual-stack encrypted interoperability.** Open blocker; closing evidence not specified in the documents reviewed: operator to define (real DoT, DoH and DoQ listeners over IPv4 and IPv6 through the real topology).
- [ ] **P3.2 DoH external admin exposure.** Open blocker: the DoH gateway must expose only `/dns-query` and AdGuard administration must not be reachable through a VIP; operator to define the live check (R3 design, R6.2.6 live results are partial).
- [ ] **P3.3 Certificate renewal and generation race.** Open blocker: renewal end to end through NPMplus, hot reload with last-known-good retention, and the AdGuard Home open-two-files certificate/key generation race retained from R5 (`encrypted-dns-r4.md`, `encrypted-dns-r5.md`). Depends on P1.4.
- [ ] **P3.4 Client identity.** Open blocker; closing evidence not specified in the documents reviewed: operator to define.
- [ ] **P3.5 Multi-director and multi-backend HA.** Open blocker; the HA acceptance requirements include the multi-director automatic-upgrade limitation recorded in `encrypted-dns-r627.md` (the TEST zone has one director) and established-connection revocation, whole-fleet restart persistence and failover.
- [ ] **P3.6 DoQ/QUIC limits.** Open blocker: a real QUIC handshake with ALPN `doq` and a query against a real AdGuard Home listener on UDP 853 on each backend, IPv4 and IPv6, with the renewed certificate (`encrypted-dns-r4.md`).

## Priority 4: last, depends on everything above

- [ ] **P4.1 Production security assessment.** Open blocker; cannot honestly start before P1 to P3 settle what is in scope.
- [ ] **P4.2 Final candidate re-qualification, operator decision.** C8 was qualified on two images (GAP-1/GAP-3 on the earlier one, GAP-2 on the C8-R2 candidate). Before a release the release-candidate image should either carry a fresh GAP-1/GAP-3 run or the operator records an explicit acceptance of the two-image scope. Recommendation only; not requested here.
- [ ] **P4.3 Operator review of `docs/unbound.md`, then release notes; merge and deployment only on a separate operator authorization.**

## Certificate activation restrictions (all in force)

- The production certificate role lock is intact: `certificates.Available = false`.
- The local DoT upstream works only under a **temporary TEST-scope `dot` grant**; no activation grant and no certificate use is authorized by C8.
- No production wildcard key is on any runner.
- Open production decision: the DoT key copy that is readable by the `unbound` group (`encrypted-dns-r63-c6.md` section 3).
- Five trust domains stay separate and never share a key or CA: the public DNS wildcard certificate, the local Unbound DoT CA, the Management CA, the Internal Hop CA and the Agent CA.
- If centralized certificate handling is wanted, it is the **R-CERT** checkpoint (requirements only, `r63-consolidated-roadmap.md` section 3); the NPMplus sync of the FourNine scripts is not interrupted meanwhile.

## OR-1 (outstanding, blocks the production qualification of C5)

Read-only runtime verification of the forwarding and remote-control configuration of an Unbound. Standing constraints: do not disable Unbound remote control, do not use `unbound-control`, do not modify the distribution-managed `remote-control.conf`; a host with `control-enable: yes` stays refused for upstream integration. Needed: a design for a read-only check, tests, and live verification on a disposable host. No OR-1 work was done in C8.

## Known limitations to carry into the release notes (none closed)

From `encrypted-dns-r63-c8.md` sections 1.2 and 8.4: the `attempt_id` field, which an older agent rejects (HTTP 400 from `DisallowUnknownFields`, nothing changed, apply refused), so manager and agent must be upgraded together; release and rollback failure reporting (including the "ROLLBACK FAILED" wording when only verification probes time out); the bare refusal when a background hold makes the agent answer 429; the C7 `retained_packages` reporting limitation; package rollback depending on the archive; standalone Unbound on a load balancer without a server record deferred; Ubuntu 24.04 the only live-evidenced platform for C5 to C8; the disposable-guest IPv6 preparation not being evidence for hosts with working IPv6; operator-supplied (not independently captured) evidence for C1 to C4; the two unclassified browser E2E findings of run `50688031742` (and C7 run `50640931497`); the disclosed C6 and C7 harness exceptions.
