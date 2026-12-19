# R6.3 C6: DoT between AdGuard Home and Unbound, prerequisite verification

**Status: C6 is blocked by an existing certificate activation restriction. Nothing was implemented.** This record was made after C5-R2 development qualification (`encrypted-dns-r63-c5.md` section 13) and before any C6 code.

## 1. Documented scope (verified in the documents)
- `r63-managed-unbound-proposal.md` section 8 and section 17 decision 4; `encrypted-dns-r63-c0-findings.md` sections 6 and 8; roadmap row C6.
- A DoT listener on Unbound, **loopback only**, off by default, shipped as a separate step after everything else, and **plain DNS on 5335 must not depend on it** (C0: a DoT startup failure with a missing or bad certificate takes the whole Unbound daemon down, so DoT must be a separate, explicitly enabled configuration).
- Trust model **B** (operator decision): an existing certificate and a local hostname that resolves to loopback for AdGuard Home's upstream (`tls://<name>:8535`), validated against the system trust store (or the IP form with an IP SAN). No new private CA. No skip-verify, ever. The product never edits the hosts file or the system trust store; it verifies and reports.
- Certificate pre-validation before staging: parse, chain, key match, SAN covers the name, expiry margin, key readable by the `unbound` user, AppArmor path allowed (checkconf validates none of these). Lifecycle: stage, `unbound-checkconf`, atomic publish, **restart** (a reload is not reliable, C0), verify a DoT handshake with full verification, restore the previous generation on failure.

## 2. Prerequisites and their state in the code
| Prerequisite | State |
|---|---|
| Certificate source: `certstore` generation via the `certificates` role (`cert_source kind: store`) | **Locked.** `agent/internal/roles/certificates/certificates.go`: `Available = false` in every production build; an enabled spec is refused unless a grant exists (`!Available && !activation.Any()`). The proposal says this lock "is not lifted by this proposal" and that `dot.enabled` with `kind: store` is "a blocked prerequisite" until it is. |
| Operator authorization for the `dot` protocol | **Absent.** `agent/internal/activation` needs a per-protocol grant with a mandatory expiry (a test-scope grant lasts at most 30 days), sent after an explicit operator action. No grant exists for this work and none was requested or created. |
| Unbound role support for DoT and certificates | Not present: the role's header says it never touches certificates or DoT, and ports 853 and 8535 are reserved. This is C6 work itself. |
| R-CERT (NPMplus centralized certificate import) | Requirement only; separate formal checkpoint, not started. It is the intended future certificate source. |

## 3. Why this stops C6
Implementing C6 as documented needs a validated certificate generation from the locked `certificates` role. Without lifting the lock or granting activation, the only ways to get a certificate onto Unbound are workarounds: reading the receiver's files directly (explicitly forbidden: "never from the receiver's files directly"), a new private CA (rejected by decision 4), or writing certificates by hand (certificate-management workaround). All of these are excluded by your instruction and the documented decisions. Writing the DoT code behind the lock would also be unverifiable: it could not run end to end in any production-shaped build, and its strict-verification behaviour could not be accepted live.

## 4. Dependency report (what is needed to proceed)
1. A separately approved change that lifts the `certificates` role lock, or an explicit operator `dot` activation grant (scope, expiry), per the R5 activation requirements.
2. A certificate source: an existing certificate whose SAN covers the local name (or an IP SAN), delivered into `certstore` by the unlocked role.
3. Confirmation that the local name resolves to loopback for AdGuard Home without editing the hosts file (operator-provided), or the IP-literal form with an IP SAN.
4. Approval of the C6 design: separate DoT drop-in, a preparatory step order (validate, stage, checkconf, publish, restart, handshake verification, restore), and the AdGuard Home side adding `tls://` only through the existing C5 approval flow with strict verification (no `insecure_skip_verify`).

No firewall change, TEST host change, DEV deployment, waiver, production deployment or merge was made, and C7 was not started.
