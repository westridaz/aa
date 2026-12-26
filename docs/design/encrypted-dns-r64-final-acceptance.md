# R6.4 final acceptance: result

> **Since then:** the real NPMplus files, a public certificate and one real DNS server were used on 25 and 26 December 2026, operator-confirmed. State and open points: [consolidated R6.4 roadmap](r64-consolidated-roadmap.md). The text below is kept as it was.

**PASSED, 25 December 2026 (00:27 to 00:57 CET).** One run on one disposable GitHub-hosted machine, approved by the operator on 24 December 2026. One attempt, no retry. 232 checks, 0 failed, all 27 requirements proved, IPv4 and IPv6. This is not an approval to deploy, activate or merge anything.

| | |
|---|---|
| Run | [51686292891](https://github.com/westridaz/aa/actions/runs/51686292891), attempt 1 |
| Source | `e2569c7b771e9c2d421c9bfdd8eb594ba3d1660a` |
| Image | `ghcr.io/westridaz/aa@sha256:8a7b227fb95574b79a88a0bf70308195a2d90b0ac7c09120ea3aace26a8fe77b` |
| Agent and importer, both from that image | `0.6.0-rc1-dev.875ffce2077a`, `1.0.0-rc1-dev.afde21c3663d` |
| Harness | `c64270b1c1afe90872e5ab30db3ed7b0b6ef1728c9387c80663edcda8b4578b4`, the rehearsed one, unchanged |
| Machine | ubuntu-24.04, kernel 7.0.0-1020-azure, IPv6 present |
| Evidence | [full log](live-test/r64-final/evidence/run-51686292891-full.log), [workflow as run](live-test/r64-final/evidence/r64-live-once.workflow.yml.txt) |

The four checks more than in the rehearsal (228) are the ones on the published image: digest, commit, checksums. Two lines `FAIL [reboot] x` and `FAIL [rollback] x` near the start of the log are printed by the harness's own tests, which feed it failures on purpose.

## How it was started

The prepared `workflow_dispatch` file could not have been used: GitHub offers that trigger only for workflows on the default branch, and `main` was not to be changed. The run used the guarded one-time mechanism of the R6.3 runs instead: branch `acceptance/r64-once`, one commit on top of the qualified source that adds only the workflow, started by its push. A guard job refused anything but the approval sentence, one marker, that parent, that single file, attempt 1 and a branch without earlier runs. No other workflow started. The branch stays as evidence and must not be merged.

Before that, the harness ran locally in image mode with a real Docker daemon and a stand-in image. The first of those rehearsals **failed**, the second passed (168 checks, IPv6 not possible there). The cause of the failure is a weakness of the harness: when AdGuard Home is just being configured, the agent answers the approved restart with "try again in a moment" and changes nothing, and the harness takes that as the end. It was left as it is, because the approval was for exactly this source, and it did not occur in the real run. It should be fixed before the harness is used again.

## Covered

Import, renewal (90 to 45 days), refusals, a manager outage, authorised distribution with a first host, offline recovery, rollback and roll-forward, a restart, local Unbound DoT on `127.0.0.1` and `::1`, and **DoT from clients directly to the DNS servers** on port 853, over IPv4 and IPv6, with chain and name verified. DoH and DoQ stayed off. No secret was found in logs, journals, database, state, argument lists or answers.

## Not qualified

- **DoT through the directors (IPVS) and their virtual addresses, IPv4 or IPv6.** Clients asked the DNS servers directly. The only thing shown about a director is that it is refused as a receiver of the certificate. DoT on a virtual address needs its own acceptance before it is used.
- The real NPMplus files, sync host and FourNine service, and a certificate from a public CA. The lab had stand-ins.
- The real DNS root and Ubuntu archive in this run. Earlier live runs showed them.
- AdGuard Home in Docker, DoH, DoQ: deferred.

## For the production review: the importer's privileges

None of this was changed or accepted here. It needs a decision before the importer is installed on the real sync host. **R6.4.6 removes points 1 and 2**; qualified on 25 December 2026, see its [record](encrypted-dns-r64-6-qualification.md). Points 3 and 4 remain. The text below is what this run accepted.

1. **It can read every file on that host.** Its service has `CAP_DAC_READ_SEARCH`, because key and token belong to root. The sandbox stops it from writing, gaining other rights or loading modules, but not from reading, so a flaw in the importer would expose the host's other secrets too, including the FourNine credentials.
2. **It is not limited to the manager's address.** The unit restricts address families, not destinations. Together with point 1 this is the main risk.
3. **It sends the wildcard private key to the manager**, by design, over verified HTTPS. The manager keeps it encrypted; whoever controls the manager and its keys has the certificate.
4. **The import token allows pushing certificates** for its source, within the allowed names, roots and addresses. It cannot read anything back or start a distribution.

Options for the review: let systemd hand over only the three files (`LoadCredential=`) and drop the capability, at the cost of leaving a renewal caught half written to the next run; or give one group read access to the two certificate files; and add `IPAddressDeny=any` with `IPAddressAllow=` for the manager and the DNS servers it needs. Each is a change that needs its own qualification.

## Earlier evidence

Kept unchanged: the [R6.4.5 record](encrypted-dns-r64-5-qualification.md) with its CI runs, the emulated rehearsal in `live-test/r64-final/rehearsal/`, the records of R6.4.1 to R6.4.4, and the evidence of C0 to C8 and R6.3.

Not touched by this run: production, DEV and TEST hosts, NPMplus, the FourNine synchronisation, `main`, and any firewall. The lab switched off one kernel setting for bridges on the disposable machine, as the plan says.
