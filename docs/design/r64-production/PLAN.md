# R6.4 for production: scope, lock and plan

**26 December 2026. The scope is approved by the operator; the plan is a proposal.** No deployment, merge, CI or live test is approved by this page.

# 1. Scope

| In R6.4 | Not in R6.4 |
|---|---|
| Certificates from NPMplus, with the confined importer | permanent local DoT between AdGuard Home and Unbound (P1) |
| Delivery to hosts you authorised one by one, automatic for renewals | DoH and DoQ (R6.5) |
| DoT for clients, asked **directly** at the DNS server, IPv4 and IPv6 | DoT through load balancers and their virtual addresses |
| Plain DNS from AdGuard Home to its own Unbound | AdGuard Home in Docker with certificates; several load balancers per zone (R6.6) |

**One exception to know:** reverse lookups of private addresses go past Unbound, to the resolver of the machine. That is AdGuard Home's default, and the release notes will say so.

# 2. The present lock is too coarse

R6.3's lock is one switch for all encrypted DNS. Client DoT needs it **off**. Then today an administrator could also authorise DoH and DoQ, and set up the local DoT link with a few clicks. So R6.4 needs a finer lock.

**It is written and tested here, and waits for your approval:** [`scope-lock.patch`](scope-lock.patch). It is not applied to `testing/r64`, which stays exactly the qualified code.

| Setting | Default | Effect |
|---|---|---|
| `ENCRYPTED_DNS_RELEASE_LOCK` | on | as today, comes first |
| `ENCRYPTED_DNS_PROTOCOLS` | `dot` | only these can be authorised. An unknown word opens nothing |
| `LOCAL_DOT_ENABLED` | `false` | no new local link: not the listener, not the trust, not the switch of the upstream. The page says why |

* These are settings of the deployment. Nothing in the interface or the API changes them.
* **Nothing that runs is taken away.** An existing link stays, stays visible, and can be taken off. Cutting it would cause the very outage of P1.
* Manager only. **The agent stays the one that AA-DNS runs.**
* Someone who may change the deployment's settings can still open it. That is meant for TEST.

**Tested in the workspace:** 1,796 backend tests passed, 0 failed: the 1,783 of R6.4.6 and 13 new ones. **Not run:** CI, the browser tests, the acceptance harness. **Tests that changed:** the common test settings and the one of the R6.3 lock now name all protocols, because they test exactly what is outside this scope. No check in them was changed. The patch also sets the two values for the browser tests and the harness, and adds the settings to `docker-compose.yml`, which could not pass them on before.

# 3. What else the release needs

| # | Work | Blocker | State |
|---|---|---|---|
| 1 | Scope lock | scope | patch ready, waits for approval |
| 2 | Standing authorisation, automatic renewals, messages: [design](LIFECYCLE-DESIGN.md) parts 1 to 3 | P2, P3 | design, waits for decisions D1 to D4 |
| 3 | [Deleting a server](SERVER-DELETION-DESIGN.md) | error 500 | design, waits for approval |
| 4 | **A release check for R6.4.** The present one calls a deployment ready only when **no** encrypted DNS exists. For R6.4 it must ask: only DoT authorised, no local link, only authorised hosts hold a certificate, automatic distribution and messages on, the importer reports | P7 | to do with 1 to 3 |
| 5 | A real renewal seen on AA-DNS | P2 | around 8 February |
| 6 | Security: [19 SQLite findings](../../release/r64-sqlite-findings-2026-12-24.md), the 53 known ones, and the importer's rights | P4, P5 | your decisions; the same package as in R6.3.1 |
| 7 | Release image from one CI cycle, then the 232 checks **once** on that image | P7 | separate approval |
| 8 | Release notes, production runbook, way back | P7 | outline below |
| 9 | Plan for the agents, one host at a time | P6 | outline below |

Items 1 to 4 belong in one change with one CI cycle.

# 4. Which manager becomes production?

This decides how the runbook looks, and it is yours.

| | A. Upgrade the manager on KMS | B. Move to the one on `10.0.20.100` |
|---|---|---|
| Hosts, zones, records | stay | every host is enrolled again |
| Agents | need the R6.4 agent, one by one | the same |
| HTTPS for the importer | must be added. The importer accepts nothing else | there already |
| Keys | in `.env` on disk today | in memory only; after a restart you paste them |
| Way back | old image and backup, **as long as no agent was updated** | the old manager keeps running |
| Importer | moves once more | stays |

**Proposed: A**, with AA-DNS and its manager kept as TEST. Your hosts, records and the agents' trust stay where they are.

# 5. Outline of the production runbook

1. Release check on the present manager. Backup of volume and `.env`. Snapshots without memory.
2. New image with everything locked. Compare with before: hosts, zones, records, DNS answers. **Stop.**
3. HTTPS for the manager; importer source; first import. Nothing is delivered. **Stop.**
4. One DNS server that is not the only one in its zone: agent, AdGuard Home's own HTTPS port off, authorise, deliver, DoT, checks from a client over IPv4 and IPv6, reboot. **Stop, and wait at least a week.**
5. The others, one a day at most.
6. Automatic distribution on, messages tested.
7. FourNine: a host leaves FourNine's list **before** the manager delivers to it, never both. FourNine itself stays until its own [plan](../fournine-zip-retirement-matrix.md) is done.

**Way back per host:** DoT off for clients that use it, withdraw the certificate, put the host back in FourNine's list. An older manager with newer agents was never tested. So the agents wait until the new manager has proved itself.

# 6. Earliest dates

| | |
|---|---|
| Decisions on this page | now |
| Code, tests and one CI cycle for items 1 to 4 | after approval |
| Real renewal | about 8 February |
| Release candidate and security decision | after both |
| First production host | after your approval, not before mid-February |

# 7. To decide

| # | Question | Proposed |
|---|---|---|
| S1 | Apply the scope lock, with items 2 to 4, on `testing/r64`? | yes, one CI cycle |
| S2 | Production manager: A or B? | A |
| S3 | The 232 checks once on the release image? | yes, because the manager changes |
