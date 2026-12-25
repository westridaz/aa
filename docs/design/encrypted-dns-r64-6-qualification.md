# R6.4.6 record: the certificate importer, confined

**Status, 25 December 2026: built and tested, NOT YET QUALIFIED.** The one approved CI cycle ended with 10 of 11 jobs green. The importer job on Ubuntu 22.04 failed through a fault of the test, described in section 4. The test is corrected on the branch; the corrected version has not run in CI. A second cycle needs the operator's approval.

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

This passed on a real virtual machine with systemd 255 (Ubuntu 24.04, in CI). On systemd 249 (Ubuntu 22.04) installation, account, first import, unchanged runs, renewal and the secret scan passed; the hostile program and the seven units have not run there yet.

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

Image `ghcr.io/westridaz/aa@sha256:0d1528e60a983e1df77fe84ad6034dc4d74d8650e877ce9054ec13884cb2700f`, importer `1.0.0-rc2-dev.1b24c0c5b61a`. Not accepted for anything; the next cycle makes another one.

**New since yesterday, not from this change:** the scan names 19 more CVEs, all in SQLite, unrated, without a fix in the distribution (120 CVEs, 233 findings, 53 high, 0 critical, 0 fixable). Every image with that package has them, and the earlier production decisions do not cover them.

## 5. Limits

* If the manager or the proxy in front of it gets another address, imports fail until `setup --manager-address` is run again.
* A renewal that is half written at the start of a run is left to the next run; R6.4.5 looked again for some seconds.
* A certificate file that is missing keeps the service from starting. It cannot report that itself: the manager shows *No longer reports* after a while, and `status` on the host says why.
* A host that cannot offer the confinement, such as some containers, cannot run the importer. Whether the real sync host can is not known; it was not looked at. `check` answers it without sending a certificate.
