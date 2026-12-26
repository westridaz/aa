# R6.4 consolidated roadmap, and the way to R6.5 and production

**As of 26 December 2026.** One page for the state of R6.4; details stay in the linked records. It continues the [R6.3 roadmap](r63-consolidated-roadmap.md) and the [release split](encrypted-dns-r63-release-readiness.md). Documentation only: nothing here approves a deployment, a merge, new development or a security waiver.

## 1. In short

* **R6.4 works on one real DNS server.** NPMplus, importer, manager, agent, AdGuard Home and clients over DoT, IPv4 and IPv6.
* **R6.4 is not ready for production.** Two things in the product or its proof stand in the way: the local link's outage when an authorisation ends, and a real renewal, which nobody has seen yet. Then come the security decision, the roll-out decisions and a merge.
* **Production runs R6.3** with encrypted DNS locked. Its security approval **ends on 15 January 2027**. That is the most urgent date, and it has nothing to do with R6.4.

## 2. Milestones

| Milestone | Content | Synthetic | Live |
|---|---|---|---|
| R6.4.1 | [certificate design](encrypted-dns-r64-1-npmplus-certificate-design.md) | done | |
| R6.4.2 | [import and storage](encrypted-dns-r64-2-qualification.md) | qualified | AA-DNS manager, operator-confirmed |
| R6.4.3 | [delivery to hosts](encrypted-dns-r64-3-qualification.md) | qualified | one host, first delivery only |
| R6.4.4 | [local DoT, private CA](encrypted-dns-r64-4-qualification.md) | qualified | **[closed](live-test/r64-aa-dns/local-dot/ACCEPTANCE-RECORD.md), as a test. Permanent use blocked (P1)** |
| R6.4.5 | [importer](encrypted-dns-r64-5-qualification.md), [final acceptance](encrypted-dns-r64-final-acceptance.md), 232 checks | passed | |
| R6.4.6 | [confined importer](encrypted-dns-r64-6-qualification.md) | qualified, closed at `629f48a` | [KMS](live-test/r64-npmplus-test/STAGE1-RECORD.md), then the AA-DNS manager |
| Deployment | [new manager and AA-DNS](live-test/r64-aa-dns/DEPLOYMENT-RECORD.md) | rehearsed | operator-confirmed |

## 3. What stands between R6.4 and production

**Blockers**

| # | Blocker | Closed by | Who |
|---|---|---|---|
| **P1** | **The end of a DoT authorisation cuts DNS** on a host that uses the local link. For the local link only | a product change, tests, one CI cycle, a short live test; or R6.4 is released **without** the local link | development, after approval |
| **P2** | **No real renewal has been seen.** The import runs by itself. On AA-DNS the delivery needs `authorise` and `deliver` by hand. Automatic delivery exists in the code, is off by default, and has not been used on a real host | the renewal around 8 February, recorded from NPMplus to the client, and a decision: by hand or automatic | operator |
| **P3** | **Authorisations end.** For client DoT AdGuard Home goes on serving, but no new certificate is delivered. If nobody acts, clients meet an expired certificate | an agreed length (scope `release`, up to 365 days) and a reminder that reaches somebody | decision |
| **P4** | **Security findings.** 19 SQLite findings are open for every image, and there is no production approval for the R6.4 image | a fixed Debian package and a new image, or a decision per finding | operator, Debian |
| **P5** | **The importer's rights:** the wildcard key goes to the manager, and what a stolen import token can do ([points 3 and 4](encrypted-dns-r64-final-acceptance.md#for-the-production-review-the-importers-privileges)) | review and decision | operator |
| **P6** | **Agents.** The existing production agents are older and unchanged. R6.4 needs its own agent on each host, one host at a time, with a way back | a plan and an approval | operator |
| **P7** | **Merge and release.** `main` is still `f73bfe5`. R6.4 has no release image, release notes or production runbook | release candidate, then approval | both |

**Not covered, so to be left out of an R6.4 release or tested first**

* DoT through the load balancers and their virtual addresses. Clients asked the DNS server directly.
* More than one DNS server on one certificate on real hosts, with a first host and a pause.
* The hosts that FourNine serves today. FourNine and the agent must not both be in charge of one host. Retiring FourNine has its [own matrix](fournine-zip-retirement-matrix.md).
* AdGuard Home in Docker for the local link.
* AdGuard Home v1.0.3; the evidence is for v1.0.2.

**Known faults, smaller**

* Deleting a DNS server that ever had a certificate gives error 500.
* A changed private CA needs the link taken away and set up again on each host.
* Changing AdGuard Home's upstream between plain and DoT goes through the list from before Unbound for a moment.

**The ten earlier blockers** (B2, B5, B8 and the others) keep the state in the [R6.3 decision](encrypted-dns-r63-final-operator-decision.md). For R6.4: "certificate renewal and generation race" is P2. "Dual-stack encrypted interoperability" is shown for DoT asked directly on one host; through load balancers, and for DoH and DoQ, it is open. B8 stays open.

## 4. Proposed order

| Step | What | Needs |
|---|---|---|
| **1. Production R6.3** | Decide the 8 January review. Deploy R6.3.1, or decide on something else before 15 January. The 19 SQLite findings are not in either approval | operator |
| **2. Scope of R6.4** | Release with client DoT and plain loopback to Unbound first, and leave the local link locked until P1 is solved. **Recommended** | decision |
| **3. P1 and the error 500** | Design first, for approval. Then code, tests and one CI cycle | approval |
| **4. The real renewal** | Early February on AA-DNS | operator |
| **5. R6.4 release candidate** | New image with fixes known by then, security review, release notes, production runbook, way back | after 2 to 4 |
| **6. First production host** | One host, then a pause, then the others. `main` only after your approval | approval |
| **7. R6.5** | Starts with a design | approval |

Steps 1, 2 and 3 do not wait for February. If the local link stays out of the release, step 3 does not hold it up either.

**Directions for P1, not decided and not designed:** (a) the agent keeps an existing link alive when the authorisation ends, and refuses only new ones; (b) the host goes back to plain by itself before the port is taken away, and proves DNS; (c) the manager refuses to withdraw while the link is in use, and warns early. (b) with (c) looks safest: DNS survives, and an ended authorisation still means "off". (a) is smaller, but weakens what an authorisation means.

## 5. Dates

| Date | What |
|---|---|
| **8 January 2027** | review of the security approvals (R6.3, R6.3.1, the KMS TEST manager) |
| **15 January** | **the approvals for R6.3 in production and for R6.3.1 end.** No automatic extension |
| about 25 January | AA-DNS: the DoT authorisation ends, **if** it was given on 26 December for 30 days. Not reported. Client DoT goes on; no delivery after that |
| about 8 February | expected renewal by NPMplus. Then `authorise` and `deliver` on AA-DNS |
| 28 February | the approval for the KMS TEST manager ends; the same date was proposed for the new manager |
| **10 March** | the present wildcard certificate ends |
| about 25 April | the certificate and private CA of the manager at `10.0.20.100` end, 120 days after they were made. The importer then refuses to connect; the manager needs new ones before that |

## 6. Not reported, so open

1. The security approval for the manager at `10.0.20.100` with AA-DNS, and its end date. The approval of 25 December excludes DNS hosts and delivery.
2. When AA-DNS's DoT authorisation ends.
3. Whether AA-DNS is out of reach from the internet over IPv6 (step C8).
4. For production R6.3: that only its own backups are ever restored, and that the two January dates are in a calendar.

## 7. R6.5: DoH and DoQ

**Not started as a release.** Code for both exists since R3 and R4, is locked, and was tried on TEST hosts in the R6.2 series. That is not a production qualification. The gateway and the listeners were built before the R6.4 certificate chain.

| # | Work | Why |
|---|---|---|
| 1 | Design and scope: which of the two first, directly or only through load balancers | DoH and DoQ have little in common in risk |
| 2 | DoH: only `/dns-query` may be reachable, never AdGuard Home's administration; checked from outside | earlier blocker |
| 3 | DoH and DoQ: the real client address in logs and rules | earlier blocker |
| 4 | DoQ: limits against flooding and amplification; a renewal while AdGuard Home reads two files | earlier blocker |
| 5 | Both on the R6.4 certificate chain, with a real renewal | builds on P2 |
| 6 | DoT, DoH and DoQ through virtual addresses, IPv4 and IPv6. One load balancer here; several belong to R6.6 | not shown for R6.4 |
| 7 | One CI cycle, one live acceptance, a security review | as for R6.4 |

**What R6.5 needs from R6.4:** P1, P2 and P3 answered, because DoH and DoQ use the same authorisations and certificates. Its design can start earlier.

**After that, R6.6:** encrypted DNS with several load balancers. Still requirements only: the resolver page (R-UI), provisioning overview (R-PROV), and retiring FourNine (R-RET).
