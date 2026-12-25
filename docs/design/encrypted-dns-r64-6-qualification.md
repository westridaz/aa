# R6.4.6 record: the certificate importer, confined

**Status: QUALIFIED AND CLOSED, 25 December 2026**, on synthetic data, at `629f48a93a0c3f1146f00e9a80f0f5b515753560`, by the second CI cycle (section 6), which the operator approved. This is development qualification, not approval to install or deploy. Sections 2 to 4 keep the record of the first cycle, in which one job failed.

**Not done, by instruction:** no production deployment, no firewall change, no change on an existing host, no merge, no real certificate, no repetition of the live acceptance.

## 1. What changed

It answers points 1 and 2 of the [production review list](encrypted-dns-r64-final-acceptance.md#for-the-production-review-the-importers-privileges). Points 3 and 4 (the key goes to the manager by design; what a stolen import token can do) are unchanged and still for the review.

| Requirement | Built |
|---|---|
| Dedicated, unprivileged account | `aa-cert-importer`: no login, no other group, no capability (R6.4.5: a throw-away account with `CAP_DAC_READ_SEARCH`). An account of that name that somebody else made is neither used nor removed. |
| Only the certificate files and the token | systemd passes copies of exactly these files (`LoadCredential=`). The account itself can read none of them, and their owners and permissions are not changed. |
| Nothing of FourNine, no other key | the service has a root directory of its own with its program, the public CA list and its state. The host's files are not there, whatever their permissions. |
| Only the authorised manager | the service has no network. One socket leads to a separate link service, `systemd-socket-proxyd`, fixed to one address and one port. It sees encrypted traffic only and is given no secret. The address is looked up once, at setup. |
| Renewal of 45-day wildcard certificates | tested with wildcard certificates: 90 to 45 days, by the timer alone |

**The importer checks this from the inside at every start** and stops with `not_confined`, before it reads or sends anything, when one of these limits is missing. That is there for a reason: while this was built, systemd left out both an isolation setting and its own address filter on a test machine without an error. That is also why the network limit is a missing network and not a filter rule. The link service has the address filter in addition; nothing depends on it.

Only the importer, its tests and one point of the acceptance harness changed. `agent/`, the manager and the frontend are the code of R6.4.5.

## 2. Security tests

A hostile program is put in the importer's place and started by the importer's own unit. It tried to read the FourNine stand-in's credentials, other private keys (some deliberately readable by everybody), `/etc/shadow` and the import token's file; to reach other services on the host, other addresses and the internet; to open network sockets of any kind and the local sockets of systemd, D-Bus and Docker; to write outside its state; and to gain rights. **Nothing worked.** It saw its credentials, its program, the link and its state. The link ended at the manager. Started without limits, the same program could read all of them, so the test can tell the difference.

Seven units with one limit taken away each were all noticed by the importer: a capability, a network, a network family, the root directory, another group, root, the system call filter.

This passed on a real virtual machine with systemd 255 (Ubuntu 24.04, in CI). On systemd 249 (Ubuntu 22.04) installation, account, first import, unchanged runs, renewal and the secret scan passed; the hostile program and the seven units did not run there in the first cycle. **They did in the second, and passed.**

## 3. The 232 acceptance checks

The complete rehearsal passed with the new importer: **228 checks, 0 failed, all 27 requirements, IPv4 and IPv6**, in the emulated machine, manager from source ([log](live-test/r64-final/rehearsal/2026-12-25-r646-emulated.log)). Compared by name with the live run of the night before, every check is there. The four that are missing look at a published image (digest, digest after the pull, commit, checksums) and exist only in image mode.

Two changes in the harness, `aebe87ffa713c747ab7fa92fbbc32da4c980e5c68724ef2b79b7b02830305233`:

- the check on the importer's account asks for the new, stricter unit;
- it repeats a request when the product says "try again in a moment" (the weakness noted in the acceptance record).

A new live acceptance is not needed for this change in our view: the agent, the manager and the frontend are the accepted code, and what changed was covered by the rehearsal and, under a real systemd on a virtual machine, by CI. The image of R6.4.6 itself has not been through the harness; the accepted image is still that of R6.4.5.

## 4. CI record

Commit `68e48e866151a49cda39fe8793bde1e2fa15b7b7`, one cycle, first attempt.

| Workflow | Run | Result |
|---|---|---|
| CI | 51762960315 | **failure**: 10 of 11 jobs passed, `certificate importer (ubuntu-22.04)` failed |
| Build and publish image | 51762960346 | success |
| Release security assessment | 51762960294 | success |

The failure: before the hostile program runs confined, the test runs it without limits, for comparison. On that machine it then walked the whole disk and hit the test's own limit of two minutes. Without limits it no longer walks the disk.

| Suite | R6.4.5 | R6.4.6 |
|---|---|---|
| Go agent | 1,148 | 1,148 |
| Backend | 1,783 | 1,783 |
| Browser | 161 | 161 |
| Frontend unit | 119 | 119 |
| Acceptance self-test | 31 | 31 |

By name none is missing and none failed. In steps of their own: the importer's tests (8 new functions), 2 with the real manager, 1 under systemd, 13 harness self-tests. One existing importer test and the systemd test asked for the old account and its capability; they now ask for the new, stricter unit.

Image `ghcr.io/westridaz/aa@sha256:0d1528e60a983e1df77fe84ad6034dc4d74d8650e877ce9054ec13884cb2700f`, importer `1.0.0-rc2-dev.1b24c0c5b61a`. Not accepted for anything; replaced by the one in section 6.

**New since the day before, not from this change:** 19 more CVEs, all in SQLite (120 CVEs, 233 findings, 53 high, 0 critical, 0 fixable). They are described [separately](../release/r64-sqlite-findings-2026-12-24.md). No waiver was granted.

## 5. Limits

* If the manager or the proxy in front of it gets another address, imports fail until `setup --manager-address` is run again.
* A renewal that is half written at the start of a run is left to the next run; R6.4.5 looked again for some seconds.
* A certificate file that is missing keeps the service from starting. It cannot report that itself: the manager shows *No longer reports* after a while, and `status` on the host says why.
* A host that cannot offer the confinement, such as some containers, cannot run the importer. Whether the real sync host can is not known; it was not looked at. `check` answers it without sending a certificate.

## 6. Second CI cycle: green

Commit `629f48a93a0c3f1146f00e9a80f0f5b515753560`, started by manual dispatch, all on the first attempt.

| Workflow | Run | Result |
|---|---|---|
| CI | 51766281745 | success, 11 of 11 jobs |
| Build and publish image | 51766284599 | success |
| Release security assessment | 51766287651 | success; 0 fixable, 0 unreviewed |

* **Ubuntu 22.04** (systemd 249.11) and **24.04** (systemd 255.4): the complete test passed on both, with the hostile program and the seven weakened units.
* **Product unchanged since the first cycle.** `agent/`, `backend/`, `frontend/`, `importer/cmd`, `importer/internal/imp`, the Dockerfile and the workflows are the same git objects. Built the same way, the importer of both commits is the same file, bit for bit. Only the hostile test program and two documents differ. The version text of the importer in the image does change, because it is made from the whole `importer/` directory.
* **Regression, by name:** no Go, browser, frontend or self-test of R6.4.5 is missing and none failed; the backend has the same 1,783. The 232 acceptance checks were not run again and their harness did not change since the rehearsal in section 3.
* **Image:** `ghcr.io/westridaz/aa@sha256:d87d2e7bcf2cf6eb22f937eb94a691a1553704955b764262c94d32a336a86a74`, agent `0.6.0-rc1-dev.875ffce2077a`, importer `1.0.0-rc2-dev.031cfde0e0f8`. For TEST only; no production decision exists for it, and it has not been through the acceptance harness itself.

Next, for the operator to approve and run: [the TEST with the real NPMplus certificate](live-test/r64-npmplus-test/RUNBOOK.md).
