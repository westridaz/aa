# R6.4.4 record: Unbound's own DoT certificate and a private, limited CA

> **Live, 26 December 2026:** passed on AA-DNS, operator-confirmed ([record](live-test/r64-aa-dns/local-dot/ACCEPTANCE-RECORD.md)). **Permanent use is blocked:** the end of a DoT authorisation cuts DNS on a host that uses the link.

**Status: QUALIFIED on synthetic data, 24 December 2026**, at `9ba1c4f849ed32c01f70d9d1738398b80e0211bd` (branch `testing/r64`), one CI cycle, first attempt. This is development qualification, not approval to activate or deploy.

Commits: axios pin; implementation `86e92bfaad489954f42e40b5c4bf85e260266958`; agent stamp `9ba1c4f`.

**Not done, by instruction:** no real wildcard import, NPMplus contact, firewall change, existing-host change, production deployment or merge. TEST grants existed only inside isolated fixtures.

## 1. The operator's decisions and what was built

| Decision | Built |
|---|---|
| Q1: trust only inside AdGuard Home | The CA sits in its own folder. A systemd setting for AdGuard Home alone adds that folder after the normal ones. The host's trust store is not touched |
| Q2: separately approved restart, one host at a time | Preview, then apply with the preview's hash and an explicit approval of the restart. Plain DNS is proved before and after; otherwise everything is put back and the result says whether that was proved. An unfinished or unproven change blocks every other host. No automatic pass ever does this |
| Q3: native only | A container install is refused with the reason, by manager and agent |
| Q4: no wildcard route | The Unbound role no longer reads the public certificate store. A copy left by an older agent is withdrawn and deleted. The capability is now `resolver.unbound.dot.v2`, so older agents are no longer offered DoT |
| Q5: own names, operator's mapping | One label directly below `unbound.fournine.ltd`, unique across hosts, checked by the manager. The product never writes a hosts file; it reads the one AdGuard Home's own process sees |

The CA: critical name limit to that namespace, every IP address excluded, no sub-CAs. The agent refuses any CA without those limits. A name limit also permits names below the namespace itself; the manager signs only single labels. Host keys are made on the host and never sent. Leaf 90 days, renewed at 30.

## 2. Proof with the real programs

CI job "real AdGuard Home and Unbound over local DoT", on a disposable VM with real systemd: AdGuard Home v1.0.2 and v0.107.73, Unbound 1.19.2, the agent's production wiring and the manager's own CA code. Both versions:

| Shown | Result |
|---|---|
| Listener before trust, and after installing the CA without a restart | refused, unknown authority |
| Listener after the approved restart | accepted |
| Certificate from the normal root folder: before, during, after | accepted each time |
| Another program on the host (openssl) | does not trust the private CA |
| Another host's name; a public name; an IP address, signed by the private CA | refused |
| A name only Unbound knows, over DoT only | resolved |
| Keys | the `unbound` account reads its own and not the public one; no copy of the public key under `/etc/unbound` |
| Renewal | new certificate served, AdGuard Home not restarted |
| Failed renewal; failed trust change (failures injected) | previous state back and working |
| Withdrawal | trust gone, normal roots intact |

"Normal roots" was tested with a synthetic CA placed in the system folder, not with a public website.

## 3. CI record

| Workflow | Run | Result |
|---|---|---|
| CI | 51467606019 | success, 9 of 9 jobs |
| Build and publish image | 51467605957 | success |
| Release security assessment | 51467605907 | success; 0 fixable, 0 unreviewed, 0 blockers; `npm audit` 0 |

Image `ghcr.io/westridaz/aa@sha256:a1e7b3212cde05a4fd8852efe7b023b5049beebc0e4348e921aba8d7f2b7fbbf`, agent `0.6.0-rc1-dev.875ffce2077a`. 214 findings (53 high, 0 critical), the same set as R6.3.1. No production decision covers this image.

| Suite | R6.3 | R6.4.3 | R6.4.4 |
|---|---|---|---|
| Go agent | 1,095 | 1,132 | 1,148 |
| Backend | 1,659 | 1,748 | 1,768 |
| Browser | 146 | 158 | 160 |
| Frontend unit | 105 | 117 | 118 |
| Acceptance self-test | 31 | 31 | 31 |

By name, no earlier Go, browser or self-test is missing and none failed. The 3,036 historical and 150 later events are preserved; R6.4.4 adds 39. Two manager-to-agent boundary tests and the real-program test run in steps of their own and are not in these figures.

## 4. Changed historical tests

**Assertions changed (3):**

| Test | Before | Now |
|---|---|---|
| `TestTheManagedPublicCertificateIsNeverCopiedForUnbound` | refusal text names the public certificate | refusal says the host has no certificate of its own; the "nothing copied" checks are unchanged |
| `TestMTLSPolicy` (capability list) | `resolver.unbound.dot.v1` | `resolver.unbound.dot.v2` |
| `test_no_route_can_change_unbound_configuration` | list of allowed routes | plus the two trust routes |

**Fixtures changed, assertions as they were:** the Go DoT tests put their certificate in the host's own store and use a name-limited test CA; `test_c6_unbound_dot.py` and `unbound-dot.e2e.mjs` use names below the new namespace, a native install and a report that includes identity and trust; `conftest.py` lists the new test file.

## 5. Limits

* Not run on any existing host. IPv6 loopback (`::1`) for this link was not exercised with the real programs.
* AdGuard Home ran as root in the fixture. The CA file is public and readable by any account.
* Changing the CA later means withdrawing DoT and the trust per host first; there is no automatic changeover.
* The CA key is stored encrypted in the manager's database, like the other CA keys. Someone holding it could vouch only for names in this local namespace.
* The old C6 live-acceptance script still uses the former names and certificate route. It is dispatch-only and must be rewritten before any new live run.
* The hosts entries are the operator's work on each host. Encrypted DNS stays locked.
