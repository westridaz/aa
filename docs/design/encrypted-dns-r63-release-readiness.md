# R6.3 staged delivery roadmap (revised scope, 2026-12-21)

> **R6.4, R6.5 and production from 26 December 2026 on:** [consolidated R6.4 roadmap](r64-consolidated-roadmap.md). The text below is kept as it was.

Status: **scope and decisions D1 to D5 approved by the operator on 2026-12-21 (see section 4, Stage 0); L1 implemented (`encrypted-dns-r63-l1-release-lock.md`); OR-1 and B8 prepared for review only.** This document replaces the earlier broad release checklist (it stays in git history, commit `4c214ce` and before). Nothing here is implemented, tested, deployed, merged or accepted: no merge to `main` (stays at `f73bfe5`), no production deployment or activation, no DEV or existing-host change, no firewall change, no security waiver or production security acceptance, no certificate grant, no protected-branch change. `docs/release/finding-register.json` is not modified. C0 to C8, the **2,933 qualified regression events** and all acceptance evidence (including every failed attempt) are preserved and not reopened.

## 1. The revised scope

| Release | Content | State |
|---|---|---|
| **R6.3 (this release, frozen at C8)** | Managed Unbound (C1 discovery, C2 install, C3 adoption, C4 configuration lifecycle, C7 update lifecycle, C8 role qualification), the AdGuard-to-Unbound plain loopback upstream (C5, see decision D2) and ordinary DNS management (servers, zones, records, filters, load balancers and plain-DNS directors, provisioning, backups). **Encrypted DNS stays locked.** | to do: sections 3 to 5 |
| R6.4 | Production certificate activation and DoT (C6 certificates, local DoT upstream, R-CERT) | deferred, locked |
| R6.5 | DoH and DoQ | deferred, locked |
| R6.6 | Advanced encrypted-DNS HA (multi-director and multi-backend encrypted services) | deferred, locked |

No new feature is added and no completed checkpoint is reopened. The R-UI, R-PROV, R-RET and R-CERT requirements in `r63-consolidated-roadmap.md` stay requirements only.

## 2. How the lock works today, and what that means for "demonstrably disabled"

Read from the code (not newly tested):

- Every encrypted protocol is off unless an operator grant exists. The manager issues grants only through `POST /api/encrypted-dns/authorization/{protocol}` (admin only) into `EncryptedActivation`; `encrypted.active_grants()` is the single source the manager uses to push grants to agents (`hosts.py`) and to allow the local DoT upstream (`unbound_dot.py`).
- On the agent, the compile-time flags `certificates.Available`, `keepalived` `dotAvailable`/`dohAvailable`/`doqAvailable`, `adguard.EncryptedListenersAvailable`, `adguard.DoHBackendAvailable` and `dohgateway.Available` are all `false`, **but** `keepalived.kindAvailable()` also returns true for an encrypted kind when `activation.Authorized(kind)` holds, i.e. when a grant has been delivered.
- Therefore the features are **disabled by default but not inaccessible**: an administrator can still issue a grant (including scope `release`, up to 365 days), and the page `/encrypted-dns` and the zone configuration endpoint remain reachable.

Consequence: a blocker can be deferred only if the release makes the grant path unreachable (item L1 below) and shows that no grant exists in the deployed database. Operator discipline ("do not click authorize") is not a demonstration.

## 3. The ten production blockers, individually

| # | Blocker | Applies to R6.3? | Reason | Closing evidence required (nothing waived) |
|---|---|---|---|---|
| 1 | **B2 rollback and reboot** | **Yes** | Plain-DNS directors (keepalived/IPVS reload) and the managed Unbound host are shipped; rollback and reboot recovery are rollback/data-integrity requirements. | One focused scripted live rollback test and one live reboot test, both must pass (`encrypted-dns-release-roadmap.md`); record `ipvsadm -Ln --daemon` and `net.ipv4.vs.backup_only` before and after each reload; the reboot test also covers a managed Unbound host. |
| 2 | **B5 fresh provisioning on web port 3000** | **Yes** | Ordinary AdGuard provisioning; the C2 live runs fixed the port-53 case, not this one. | Live fresh-host provisioning on a disposable host with the corrected code. |
| 3 | **B8 DEV isolation** | **Yes** | An isolation requirement and the precondition for trusting every later live result. | Evidence plus re-established isolation, **without touching the production manager, NPMplus or the live KMS firewall** (`encrypted-dns-r0.md` section 4). Operator-side network work; I cannot do it. |
| 4 | Dual-stack encrypted interoperability | **Deferred (R6.4/R6.5)** | Concerns real DoT/DoH/DoQ listeners over IPv4 and IPv6. Managed Unbound listens on loopback only. | Condition: L1 and the lock audit (A1). |
| 5 | DoH external admin exposure | **Deferred (R6.5)** | Needs the DoH gateway, which is locked. Plain-DNS VIP services carry DNS only. | Condition: L1, A1, and A2 (the plain-DNS service list exposes no admin port). |
| 6 | Client identity | **Deferred (R6.5)** | The gap is client identity behind DoT/DoH/DoQ gateways. Plain DNS keeps client addresses (direct routing); Unbound sees AdGuard Home by design. | Condition: L1, A1. |
| 7 | Certificate renewal and generation race | **Deferred (R6.4)** | Requires the certificate role (`certificates.Available = false`) and an activation grant; no certificate is used in R6.3. | Condition: L1, A1; the five trust domains stay separate; the FourNine/NPMplus sync is untouched. |
| 8 | Multi-director and multi-backend HA | **Split.** Encrypted HA: deferred (R6.6). **Automatic agent upgrade with more than one director: applies** if R6.3 claims multi-director zones. | The recorded limitation (`encrypted-dns-r627.md` section 11) concerns upgrades, which are shipped and not encrypted-only. | Decision D4: either one two-director lab test of the upgrade path, or R6.3 states single-director zones only (and I verify the product does not silently allow what the release notes disclaim). |
| 9 | DoQ/QUIC limits | **Deferred (R6.5)** | Needs a DoQ listener; locked. | Condition: L1, A1. |
| 10 | Production security assessment | **Yes, narrowed** | The released surface is still the manager, the agent, the image and the Unbound role. | Assessment of the R6.3 surface with the encrypted features locked; includes the base-image findings (section 4, S1 to S3). Production acceptance remains your decision. |

Also in scope, not numbered blockers: **OR-1** (read-only verification of forwarding and remote-control configuration, which gates the production qualification of C5) and the **two-image qualification scope of C8** (final-candidate decision). Both are in section 4.

## 4. The minimum remaining work, in order

Each line waits for your approval. "Dev" means evidence on disposable or TEST hosts only.

**Stage 0: decisions (approved 2026-12-21)**
- D1 approved (scope and deferrals). D2 approved: C5 plain loopback upstream is in R6.3; OR-1 is prepared as a proposal (`encrypted-dns-r63-or1-proposal.md`), not implemented. D3: stable Debian base retained; findings assessed individually, no blanket acceptance, no gate weakening. D4: single-director zones for R6.3, multi-director automatic upgrade deferred to R6.6, existing configurations preserved. D5: two-image qualification retained plus one focused final-image acceptance combined with B5 and B2 where their checks overlap; no repeat of C0 to C8.
- Original wording of the decisions, kept for the record:
- **D1** Approve this scope and the deferrals in section 3.
- **D2** Is the plain loopback upstream (C5) part of R6.3? Recommended **yes**: it is what makes managed Unbound useful, and it is plain DNS. If yes, OR-1 (item V4) is required; if no, C5 would need to be locked, which is a change.
- **D3** Production position on the base-image findings: accept with evidence, require fixes, or change base (`encrypted-dns-r63-security-remediation-plan.md` section 5). Your risk decision.
- **D4** Multi-director upgrade: lab test, or single-director statement.
- **D5** Final candidate: fresh GAP-1/GAP-3 on the release image, or an explicit acceptance of the two-image scope.

**Stage 1: smallest code change (one candidate image)**
- **L1 (implemented, see `encrypted-dns-r63-l1-release-lock.md`; one normal CI pending) Manager-side lock of encrypted DNS.** `encrypted.authorize()` refuses every protocol and scope, `active_grants()` returns nothing, the page shows "locked until R6.4", and a release check verifies that no grant row exists. Manager only: no agent change, so the agent identity and the C8-R2 agent qualification are not disturbed (verify before implementing). This is a restriction, not a feature. New tests are added; the 2,933 existing events stay and keep passing.
- **S1** Two dated TEST-only register entries for CVE-2026-154739/154740: **approved 2026-12-21 and added** (isolated TEST only, expire 2027-01-15, re-review by 2027-01-08, no automatic renewal, not for production). Mitigation evidence confirmed: `test_backup.py::test_a_file_that_declares_a_virtual_table_is_refused_before_anything_touches_it` passes, `backup.py` refuses a virtual-table declaration before anything can connect FTS5, and the new `test_r63_sqlite_fts_scope.py` shows the backend has no FTS table or MATCH query and the schema it creates has no virtual table.
- **S2** Re-review of the entries expiring on 2027-01-15 (dpkg 91094, sqlite 119586 and the two new SQLite entries) by **2027-01-08**; renewal only by an explicit new acceptance, never automatic.
- **S3** Re-pin the base digest when Debian 13.9 or a trixie security update lands, then re-scan.

**Stage 2: live evidence on TEST, on that candidate**
- **V1** B8 isolation evidence (first; every later run depends on it).
- **V2** B5 fresh provisioning on port 3000.
- **V3** B2 scripted rollback test and reboot test.
- **V4** OR-1: design of a read-only check, tests, one disposable-host run (if D2 is yes).
- **V5** Multi-director upgrade lab test (if D4 chooses it).

**Stage 3: audit and release candidate**
- **A1** Read-only lock audit: list every API route, UI action and agent role that can reach DoT, DoH, DoQ or the certificate role, and show each is refused with L1 in place (existing lock tests plus the new ones).
- **A2** Confirm the plain-DNS service list exposes DNS ports only.
- **A3** Release-security run on the final image (target: `FIXABLE 0`, `UNREVIEWED 0`, `RELEASE BLOCKERS 0`) and the final-candidate qualification chosen in D5.
- **A4** Production security assessment of the R6.3 surface (blocker 10).
- **A5** Operator review of `docs/unbound.md`, release notes with the known limitations below; merge and deployment only on a separate authorization.

## 5. Critical path

D1 to D5, then L1 with S1, then V1 to V3 (V4 and V5 if chosen), then A1 to A5. L1 comes before the live runs so that the evidence is gathered on the image that will be released. The long poles are outside the code: the Debian fixes for the base-image findings (no date), the operator-side network work for B8, and the 2027-01-15 expiries.

## 6. Restrictions kept in force

- Production certificate role lock intact (`certificates.Available = false`); no activation grant and no certificate use. The temporary TEST-scope `dot` grant is a TEST artefact and is not part of the release (L1 and A1 cover its removal from any release database).
- Open production decision for R6.4: the DoT key copy readable by the `unbound` group (`encrypted-dns-r63-c6.md` section 3).
- Five trust domains stay separate and never share a key or CA: public DNS wildcard certificate, local Unbound DoT CA, Management CA, Internal Hop CA, Agent CA.
- OR-1 is outstanding; do not disable Unbound remote control, do not use `unbound-control`, do not modify distribution-managed `remote-control.conf`; a host with `control-enable: yes` stays refused for upstream integration.

## 7. Known limitations to carry into the R6.3 release notes (none closed)

The `attempt_id` field, which an older agent rejects (HTTP 400 from `DisallowUnknownFields`, nothing changed, apply refused), so manager and agent are upgraded together; release and rollback failure reporting (including "ROLLBACK FAILED" wording when only verification probes time out); the bare refusal when a background hold makes the agent answer 429; the C7 `retained_packages` reporting limitation; package rollback depending on the archive; standalone Unbound on a load balancer without a server record deferred; Ubuntu 24.04 the only live-evidenced platform for C5 to C8; the disposable-guest IPv6 preparation not being evidence for hosts with working IPv6; operator-supplied (not independently captured) evidence for C1 to C4; the two unclassified browser E2E findings of run `50688031742` (and C7 run `50640931497`); the disclosed C6 and C7 harness exceptions; and the ten blockers and 49 TEST-only acceptances stay recorded as they are.
