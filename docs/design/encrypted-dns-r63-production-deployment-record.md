# R6.3 production manager deployment record

Recorded 2026-12-22 (Paris time, after 21:47) from the **operator's report**. Documentation only. Claude did not perform, observe or verify the deployment: every measured value below was supplied by the operator and is recorded as reported. No test, CI run, image build, agent upgrade, merge or implementation was done for this record.

## 1. What the operator reported
| Item | Reported value |
|---|---|
| Deployment | R6.3 production **manager** on KMS, completed successfully, 22 December 2026 |
| Container / project / port | `adguard-admin`, Compose project `aa-prod`, port 8080 |
| Image | `sha256:b27871b09801dae8f1dfc5745cac3c3da1ef8a530c26624b805514876c639106` (the exact frozen, qualified digest) |
| Health | container healthy; dashboard operational |
| Process hardening | UID 10001, `CapEff` 0, `NoNewPrivs` 1 |
| Agents | `AGENT_AUTO_UPDATE=false`; existing agents unchanged |
| Encrypted-DNS lock | `ENCRYPTED_DNS_RELEASE_LOCK=true`; release eligibility: `locked=true`, `eligible=true`, `blockers=[]`, `inert=[]` |
| Data | obsolete TEST registrations removed from production; LAB, LAN, IoT and TEST zones preserved |
| DEV | DEV managers and existing agents unchanged |

## 2. Against the acceptance record's deployment conditions (`docs/release/r63-security-review-and-acceptance-record.md` section 6)
| # | Condition | Status from this report |
|---|---|---|
| C1 | exact image digest | **reported met** (digest as qualified) |
| C2 | no `--privileged`, no `CAP_SYS_ADMIN`, no shared namespaces, `no-new-privileges`, capabilities dropped | **partly reported**: `CapEff` 0 means no effective capability (so no `CAP_SYS_ADMIN`) and `NoNewPrivs` 1; `--privileged` and shared PID, network or cgroup namespaces were **not stated** |
| C3 | uid 10001 | **reported met** |
| C4 | no set-id file in the image | follows from C1 (release-security run 51140426758 on that digest) |
| C5 | lock on and `eligible: true` | **reported met** (`locked=true`, `eligible=true`, no blockers) |
| C6 | at most one director per zone | **not reported** |
| C7 | SQLite backup-restore rule acknowledged | **not reported** |
| C8 | 2027-01-08 review and 2027-01-15 expiry diarised | **not reported** |
| C9 | operator's final deployment approval | the operator performed the deployment; no separate approval message is in this session's record, so none is asserted here |

The acceptance of the 16 CVEs (re-review 2027-01-08, expiry 2027-01-15, no automatic renewal) applies to this digest and is unchanged by the deployment.

## 3. What this deployment does not establish
- **Agents are not upgraded.** The manager is the R6.3 candidate; the agents are whatever they were before (`AGENT_AUTO_UPDATE=false`). The known limitation applies until they are upgraded together with the manager: an older agent rejects the newer manager's `attempt_id` field (HTTP 400, nothing changed, the apply is refused), and managed-Unbound and director features depend on the R6.3 agent (`0.6.0-rc1-dev.25f8a3820750`). The R6.3 agent behaviours qualified in this cycle (B5 correction, L1 empty-grant report, managed Unbound) are **not in effect on hosts that keep their old agent**. Agent upgrades need your separate approval and are not part of this record.
- **Eligibility with older agents:** the report says `eligible=true`. The release check treats a host that does not report its grants as `agent_unconfirmed`; I cannot tell from the report which agents are enrolled, in which versions and what they report, so I make no statement about it. It is worth recording the enrolled list and agent versions with the eligibility response.
- **B8:** unchanged. Historical contact is unverified and isolation if a DEV manager is restarted is unverified; neither DEV manager is to be restarted without a separate approved isolation review; no firewall change.
- **Production qualification** of features beyond what the live evidence covered stays as written in the release notes (Ubuntu 24.04 the only live-evidenced platform for C5 to C8; B2 on one director on a disposable guest; single-director scope).
- **Rollback** remains as documented (redeploy the previous manager digest; restore the data volume and `.env` backup). The previous digest and the pre-upgrade backup were not part of the report; keep them.

## 4. Preserved
Frozen candidate `b611445` (agent commit `b8923581`), image `sha256:b27871b0…`; 3,036 regression events; all live runs and their failures (50826827083, 51143261417, 51146720205, 51149870630); `aa/main` at `f73bfe5`; the TEST-only register (53 entries) unchanged; the signed acceptance record; B8 scoped decision.

## 5. Still open
Handwritten signature on the acceptance record; C6, C7, C8 confirmations; agent upgrade decision and plan (separate approval); B8 (unverified); dates 2027-01-08 and 2027-01-15; deletion of the listed acceptance and live-test branches by the operator.
