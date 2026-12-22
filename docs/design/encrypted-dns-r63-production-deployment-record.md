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
| C2 | no `--privileged`, no `CAP_SYS_ADMIN`, no shared namespaces, `no-new-privileges`, capabilities dropped | **confirmed by the operator (second report, 21:50)**: network `aa-prod_default` (the project's own network, not the host's), `Privileged=false`, PID mode default, IPC private, `CapDrop=ALL`, no `CAP_SYS_ADMIN`, `no-new-privileges=true`; with `CapEff` 0 and `NoNewPrivs` 1 from the first report. The cgroup namespace setting was not named separately; the default applies when no mode is set |
| C3 | uid 10001 | **reported met** |
| C4 | no set-id file in the image | follows from C1 (release-security run 51140426758 on that digest) |
| C5 | lock on and `eligible: true` | **reported met** (`locked=true`, `eligible=true`, no blockers) |
| C6 | at most one director per zone | **confirmed by the operator (21:50)**: LAB, LAN, IoT and TEST each have **zero** directors, so the single-director scope holds (it is met trivially: no zone has any director today) |
| C7 | SQLite backup-restore rule acknowledged | **not reported** |
| C8 | 2027-01-08 review and 2027-01-15 expiry diarised | **not reported** |
| C9 | operator's final deployment approval | the operator performed the deployment; no separate approval message is in this session's record, so none is asserted here |

The acceptance of the 16 CVEs (re-review 2027-01-08, expiry 2027-01-15, no automatic renewal) applies to this digest and is unchanged by the deployment.

## 2a. Additional facts reported at 21:50
- **Rollback target:** previous production manager image `sha256:b601516e82806b6ea7d489beaf919ef414be6fc2b37f04084627f32c9631e921`.
- **Backup:** the operator created a pre-upgrade backup (location and contents not stated in the report; the README procedure is the data volume together with `.env`).
- Rollback is therefore: redeploy that digest and, if needed, restore that backup (section 4.3 of the decision document). Not exercised.

## 2b. Closure of the technical production manager deployment
On the operator's reports of 21:47 and 21:50, the technical deployment of the production **manager** is **closed**: exact qualified digest, healthy, hardened (C1, C2, C3, C5, C6 met; C4 follows from the digest), rollback digest and pre-upgrade backup recorded. The closure is of the manager deployment only, on the operator's measurements; Claude verified none of them. Obligations that remain open are in section 5 and are not closed by this.

## 3. What this deployment does not establish
- **Agents are not upgraded.** The manager is the R6.3 candidate; the agents are whatever they were before (`AGENT_AUTO_UPDATE=false`). The known limitation applies until they are upgraded together with the manager: an older agent rejects the newer manager's `attempt_id` field (HTTP 400, nothing changed, the apply is refused), and managed-Unbound and director features depend on the R6.3 agent (`0.6.0-rc1-dev.25f8a3820750`). The R6.3 agent behaviours qualified in this cycle (B5 correction, L1 empty-grant report, managed Unbound) are **not in effect on hosts that keep their old agent**. Agent upgrades need your separate approval and are not part of this record.
- **Eligibility with older agents:** the report says `eligible=true`. The release check treats a host that does not report its grants as `agent_unconfirmed`; I cannot tell from the report which agents are enrolled, in which versions and what they report, so I make no statement about it. It is worth recording the enrolled list and agent versions with the eligibility response.
- **B8:** unchanged. Historical contact is unverified and isolation if a DEV manager is restarted is unverified; neither DEV manager is to be restarted without a separate approved isolation review; no firewall change.
- **Production qualification** of features beyond what the live evidence covered stays as written in the release notes (Ubuntu 24.04 the only live-evidenced platform for C5 to C8; B2 on one director on a disposable guest; single-director scope).
- **Rollback** remains as documented and is now identified (section 2a); it was not exercised.

## 4. Preserved
Frozen candidate `b611445` (agent commit `b8923581`), image `sha256:b27871b0…`; 3,036 regression events; all live runs and their failures (50826827083, 51143261417, 51146720205, 51149870630); `aa/main` at `f73bfe5`; the TEST-only register (53 entries) unchanged; the signed acceptance record; B8 scoped decision.

## 5. Still open
Operator obligations: handwritten signature on the acceptance record; **C7** (SQLite backup-restore rule acknowledged) and **C8** (2027-01-08 review and 2027-01-15 expiry diarised) not yet reported; C9 (final deployment approval) not asserted by this record; the agent upgrade decision and plan (separate approval; mixed-version limitation until then); deletion of the listed acceptance and live-test branches. **B8** historical contact and DEV isolation stay unverified (neither DEV manager restarts without a separate approved isolation review; no firewall change). **Dated security acceptance conditions:** re-review 2027-01-08, expiry 2027-01-15, no automatic renewal, a fixed package ends the applicable acceptance, SQLite restores only from trusted internally generated backups, acceptance for this digest only.
