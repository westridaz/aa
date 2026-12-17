# Retirement of `FourNine-DNS-Deployment-V1.0.0.zip`: coverage matrix (17 December 2026)

**Rule.** The package is **not** marked obsolete until every capability and every recovery procedure below is implemented, qualified and accepted in AdGuard Admin. This document is a coverage matrix, not a decision to retire anything.

**What this matrix is built from, and what it is not.** The package itself is not in this repository and has not been read for this document. The rows come from the capability list the operator gave and from what the repository implements. Anything about *how the package does a thing* is therefore marked **to confirm against the package**; nothing about its contents is assumed. Before retirement the operator or we compare this matrix line by line with the package's files and add every capability it has that is missing here.

Status words: **Implemented** (code and tests exist), **Live-accepted** (the operator accepted it on TEST), **Planned** (a named checkpoint), **Gap** (nothing planned yet), **Confirm** (needs the package to answer).

| # | Capability | In AdGuard Admin today | Plan | Retirement condition |
|---|---|---|---|---|
| 1 | Host preparation (OS settings, prerequisites, users, directories) | Implemented for the agent and for the Unbound installation (C2: platform checks, packages from the host's own authenticated repositories); live-accepted for C2 | R-PROV adds the per-host overview | Every preparation step the package performs is listed and covered. **Confirm** the list |
| 2 | AdGuard Home installation | Implemented (agent `adguard` role, first-run provisioning incl. the systemd-resolved stub case, section 16 of the C2 doc) | none | Live acceptance of a fresh-host AdGuard Home on CLEAN servers, which needs its own authorization |
| 3 | Unbound installation and configuration | Fresh host: implemented and live-accepted (C2). Existing host: implemented, live acceptance pending (C3) | C4 editing | C3 live-accepted; the package's Unbound settings compared with what C2 and C4 can express. **Confirm** |
| 4 | DNSSEC validation | Verified by the agent's own checks (signed name must validate, bogus name must fail) in C2 | C4, C8 | Same checks pass on every managed host, IPv4 and IPv6 |
| 5 | Local encrypted upstream transport (AdGuard Home to Unbound over DoT) | Unbound can run local DoT on an adopted host (preserved by C3); not managed | C5, C6 | C5 and C6 accepted; certificates by the local Unbound DoT CA, kept apart from the public wildcard |
| 6 | Keepalived and IPVS (VIP failover, direct routing) | Implemented (R1 to R5, live-accepted per the roadmap) | none | Confirm every package option has an equivalent. **Confirm** |
| 7 | IPv4 and IPv6 VIP management | IPv4 implemented; IPv6 support for zone VIPs is planned work | A named IPv6 checkpoint | IPv6 VIPs implemented and live-accepted |
| 8 | Certificate reception and distribution | Implemented in part (certificate role, R6.1); today the FourNine scripts under `/opt/fournine-cert-sync/` still do the delivery | R-CERT | R-CERT accepted **and** the scripts' behaviour (15-minute timer, SSH delivery, `adguard-cert-deploy`) reproduced, then switched over under a reversible, approved cut-over |
| 9 | Automatic renewal | The wildcard is renewed by NPMplus; propagation to hosts is by the scripts above | R-CERT | Renewal propagation measured end to end on TEST, including an offline-agent recovery |
| 10 | Monitoring and statistics | Implemented in part (sync status, health checks, query log and statistics through AdGuard Home); no Unbound statistics yet | R-UI statistics | Everything the package monitored is listed (**Confirm**) and shown |
| 11 | Updates | Agent self-update with rollback is implemented and accepted; AdGuard Home update implemented; Unbound updates not managed | C7 | C7 accepted |
| 12 | Backups | C3 takes a verified backup before any adoption change (unencrypted, root-only; disclosed). A general backup and restore story for the manager and hosts is not complete | **Gap**: needs a named checkpoint | A tested backup and a tested restore for every state the package backed up. **Confirm** what it backs up |
| 13 | Rollback | Per feature: install rollback (C2), adoption rollback (C3), agent self-update rollback. No single operator-facing rollback story | C8 | Every procedure in the package's rollback documentation has a tested equivalent. **Confirm** |
| 14 | Recovery and reboot persistence | C2 reboot persistence live-accepted on TEST-UNBOUND and tested on QEMU guests; C3 adds the same test for adoption; other roles per their acceptance | C8 | A real reboot of each role on TEST, with the same checks as before it |

**Recovery procedures.** Every recovery procedure in the package (for example restoring a DNS host after failure, re-seeding certificates, recovering a lost VIP owner) needs a row of its own once the package is read. They are listed as **Gap** until then; none is assumed covered.

**How to finish this matrix.** (1) Read the package and add every script, option and procedure as a row. (2) Mark each row with the checkpoint that covers it. (3) Retire only when no row is Gap, Planned or Confirm. (4) Retire by marking the package obsolete in the documentation and keeping it available; nothing is deleted.
