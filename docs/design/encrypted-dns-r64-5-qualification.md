# R6.4.5 record: the certificate importer and the final acceptance harness

**Status: QUALIFIED on synthetic data, 24 December 2026**, at `e2569c7b771e9c2d421c9bfdd8eb594ba3d1660a` (branch `testing/r64`), one CI cycle, first attempt. This is development qualification, not approval to activate, install or deploy. The final acceptance was prepared here, not dispatched; it ran later and passed, see its [result](encrypted-dns-r64-final-acceptance.md).

**Not done, by instruction:** no contact with NPMplus, no real certificate, no change on an existing host, the FourNine service, a firewall or production, no merge, no live acceptance.

## 1. The importer

A separate Go program (standard library only) with its own service, timer, settings and account. Operator guide: [certificate-importer.md](../certificate-importer.md).

| Requirement | Built |
|---|---|
| Interval, default 15 minutes; source paths | `setup --interval`, `--certificate`, `--private-key`; 1 to 1440 minutes |
| Authenticated HTTPS, strict verification | `https` only, TLS 1.2 or newer, system roots or one named CA file; no redirects, no proxy from the environment, no switch to skip verification |
| Token storage | its own file, 0600 in a 0700 folder; read from standard input only; a readable file is refused |
| Consistent pair | both files read twice; key must belong to the leaf; chain order, dates and names checked; a half-written renewal is read again, then left to the next run |
| Leaf and chain changes, duplicates, stale | compares both fingerprints with the manager's and sends only a difference; a known or withdrawn certificate is not sent again; an older unknown one is refused |
| Bounded retry, failure reporting | 4 attempts, at most 5 minutes; result on the host and reported to the manager, which shows it and can notify when it keeps failing or falls silent |
| No secrets in logs, arguments, answers | tested in the journal, argument lists, state, database, audit log and API answers |
| Any lifetime | see 2 |
| FourNine untouched | own names throughout; a unit it did not write is never replaced or removed; shown beside a stand-in under real systemd |

The service runs as a throw-away account whose only privilege is reading files whatever their permissions, because key and token belong to root. The program is carried in the image with checksums (`/app/importer-bin`, version `1.0.0-rc1-dev.afde21c3663d`); the manager neither runs nor serves it.

## 2. Defects found and fixed

| Defect | Effect | Fix |
|---|---|---|
| A 45-day certificate that replaces a 90-day one ends sooner and was refused as stale | the change of lifetimes would have stopped renewals | issued clearly later and living shorter is a renewal; an old certificate pushed again stays stale; hosts are told the earlier end date is meant |
| **A host that is offline took the DoT listener out of the settings of the other hosts in its zone** (found by the rehearsal) | the next renewal was only "stored" on a healthy host, AdGuard Home was not reloaded, and the old certificate stayed in service with no error shown | a listener a host already has stays while it is wanted and authorised; a delivery only stored on a host with a listener is sent once more |
| `remove` did not stop a running import (found by the rehearsal) | the run outlived its unit | stopped first |

The second one is in code from R6.1 that R6.4.3 relied on. It has an effect only where encrypted DNS is authorised and no director serves the zone yet, so not in production, where the release lock is on. All three fixes are in the manager or the importer; `agent/` is unchanged.

## 3. The acceptance harness

[ACCEPTANCE-PLAN.md](live-test/r64-final/ACCEPTANCE-PLAN.md): 15 phases, 27 requirements, real programs under real systemd, in a lab without a way out. Import, renewal, authorised distribution, offline recovery, rollback, client DoT and local Unbound DoT, over IPv4 and IPv6.

The complete rehearsal passed: 228 checks, 0 failed, in an emulated machine with IPv6 (`rehearsal/2026-12-24-emulated.log`), with the manager from source. Earlier rehearsals failed; what they found in the product is in section 2, the rest were mistakes in the harness. For the first time the `::1` listener of Unbound was exercised with the real programs.

## 4. CI record

| Workflow | Run | Result |
|---|---|---|
| CI | 51604141104 | success, 10 of 10 jobs |
| Build and publish image | 51604141124 | success |
| Release security assessment | 51604141106 | success; `npm audit` 0, `govulncheck` clean for agent and importer |

Image `ghcr.io/westridaz/aa@sha256:8a7b227fb95574b79a88a0bf70308195a2d90b0ac7c09120ea3aace26a8fe77b`. Agent `0.6.0-rc1-dev.875ffce2077a`, commit stamp `86e92bfaad489954f42e40b5c4bf85e260266958`: the same as R6.4.4. The scan has 214 findings (53 high, 0 critical, 0 fixable), the same 101 CVEs as for R6.4.4; three moved from "unknown" to "medium". No production decision covers this image.

| Suite | R6.3 | R6.4.4 | R6.4.5 |
|---|---|---|---|
| Go agent | 1,095 | 1,148 | 1,148 |
| Backend | 1,659 | 1,768 | 1,783 |
| Browser | 146 | 160 | 161 |
| Frontend unit | 105 | 118 | 119 |
| Acceptance self-test | 31 | 31 | 31 |

By name, no Go, browser, frontend or self-test of R6.4.4 is missing and none failed. No existing test file was changed except by adding tests at the end of two frontend files. In steps of their own, and not in these figures: 14 importer tests, 2 with the real manager and importer over HTTPS, 1 under systemd, 13 harness self-tests.

## 5. Limits and what comes first in a real installation

* The harness ran the manager from source. The published image runs in it for the first time in the real acceptance.
* Clients ask the hosts directly. DoT through the directors and their virtual addresses is not covered.
* The real NPMplus file layout, how that host reaches the manager, and the real FourNine unit are not known to the project and were not looked at.
* Every existing native AdGuard Home needs one operator step before DoT: its own HTTPS port to 0 (`tls.port_https`). A new one has 443 there and the agent refuses until it is cleared.
* If the manager is behind a reverse proxy, `TRUSTED_PROXIES` must be set, or every import is refused.
* For certificates of a few days the warning days of the import source must be lowered; the page says so. The zone's own DoT thresholds are separate.
* The agent keeps AdGuard Home's login in a settings file only root can read, as before.
