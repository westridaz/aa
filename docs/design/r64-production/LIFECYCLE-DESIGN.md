# Design: authorisation, renewal and delivery without recurring work, and P1

**Design only, 26 December 2026. Nothing is implemented.** Covers P1, P2 and P3 of the [roadmap](../r64-consolidated-roadmap.md). Everything under "today" was read in the code.

## In short

| | Today | Proposed | Where |
|---|---|---|---|
| New certificate from NPMplus to the manager | by itself | the same | |
| Manager to authorised hosts | exists, off by default; stops when the authorisation has ended | by itself, for hosts you authorised one by one | manager |
| Authorisation | ends after 30 or at most 365 days, whatever happens | stands until you withdraw it. Each host gets a short lease that the manager renews | manager |
| Local DoT link when an authorisation ends | **DNS on that host stops** | the host goes back to plain first, and proves it | agent and manager |

**Parts 1 to 3 need no new agent.** So R6.4 can be released with the agent that AA-DNS runs now, and its evidence stays valid. Part 4 (P1) needs a new agent and is not part of R6.4.

# Part 1. Authorisation (P3)

## Today

* One authorisation per protocol, for the whole manager. Test: at most 30 days. Release: at most 365.
* It is sent to **every** host, also to hosts without a certificate.
* When it ends: AdGuard Home goes on serving client DoT, but the agent refuses new certificates. Nobody is told that it is about to end.

## Proposed

**You decide who; the manager keeps the clock.**

1. **Standing authorisation**, scope `release` only. No end date. It exists until you withdraw it.
2. **Lease.** The manager gives each host an authorisation of 30 days and renews it when 15 are left, as long as (a) yours stands, (b) the host is still authorised for a certificate, and (c) the manager works. For the agent this is an ordinary release authorisation, so it needs no change, and an end date stays mandatory there.
3. **Only hosts that need it** get one: those you authorised for a certificate, or that already hold one so that withdrawing really reaches them.
4. **Test** stays as it is: a fixed date, 30 days at most, no lease.

| What happens | Effect |
|---|---|
| you withdraw one host | its lease ends at the next contact, minutes later |
| you withdraw the protocol | every host, the same |
| a host cannot be reached | its lease ends by itself, within 30 days |
| the manager is away for more than 15 days | leases run out. Client DoT goes on; delivery waits for the manager anyway |

**The price:** a mistake no longer ends by itself after a year. Against that: hosts are authorised one by one, everything is in the audit log, and **once a year the manager asks you to confirm the list**. Not answering gives reminders and **does not stop anything**.

# Part 2. Renewal and delivery (P2)

## Today

Automatic distribution is there: "Distribute renewals automatically" on the certificate page, with a first host. It acts on renewals only, never on the first distribution, and never twice for the same certificate. These gaps remain:

| Gap | Effect |
|---|---|
| the authorisation has ended | the distribution stops at the first host, "blocked". After a new authorisation somebody must press Resume |
| the first host is offline | **all other hosts wait.** There is a message that the host is down, none that a renewal waits for it |
| "blocked" on a single host | shown on the page, no message |
| no message channel set up | nobody hears anything |

## Proposed

One rule: **a problem that has gone goes on by itself. A host that refused a certificate waits for a person.**

| State | What the manager does |
|---|---|
| renewal imported | starts with the first host. Verified on IPv4 and IPv6, then the others in small groups |
| blocked: authorisation, no agent | message after 1 hour; goes on by itself when the reason is gone |
| first host offline | message after 24 hours. After 72 hours, or with 14 days left, the next authorised host goes first. **Never without a first host** |
| another host offline | the others go on; it gets the certificate when it is back, as today |
| a host refused or went back | stops everywhere, message, waits for a person, as today |
| 14 and 5 days before the end | message for each host that still has the old one, as today |
| importer silent | message, as today |

**Two switches must be on for production**, and the release check says so when they are not: automatic distribution with a first host, and at least one message channel that was tested.

**The first distribution stays yours.** After that, a newly authorised host gets the current certificate by itself, as today. So authorising a host is the one action, once.

## Seeing it with a real renewal

AA-DNS can show the automatic path in February with the software it runs now, **if you approve it as a live test**:

1. Between 10 and 25 January, best around 22 January: `aa.py authorise 30`. The present one ends on **25 January 2027, 10:15:36 UTC**, before the expected renewal of 8 February. One given on 22 January lasts until 21 February.
2. On the certificate page: AA-DNS as first host, then "Distribute renewals automatically".
3. Do nothing. Record from NPMplus to the client: when it was renewed, imported, delivered and served.

If NPMplus renews later than 21 February, step 1 is needed once more. That is what part 1 removes.

# Part 3. Messages

New: authorisation ends in 14, 5 and 1 days (test and old release ones); lease could not be renewed; first host changed by the manager; distribution blocked; yearly confirmation due. Each once per change, in English and Dutch, in the existing channels.

# Part 4. P1: the local link must never take DNS with it

## Today

The agent takes Unbound's DoT port away while AdGuard Home still asks it, in more cases than the end of the authorisation:

1. the authorisation ends or is withdrawn
2. the link's own certificate has expired, for example when the manager was away for more than 60 days
3. that certificate is missing, unreadable or not the host's own
4. the manager was restored from an older backup, or is a new one that knows nothing of the authorisation

The manager refuses to switch the link off while it is used. It does not refuse to withdraw the authorisation.

## Proposed: plain first, proof, then the port

**On the host (agent).** Before it takes the port away, for whatever reason:

1. Does AdGuard Home ask `tls://NAME:8535`? If not, go on as today.
2. If so, put `127.0.0.1:5335` in the place of exactly that entry. Other entries stay. No restart.
3. Prove it: read the list back, and ask AdGuard Home for a new name.
4. Only then take the port away, and report it.
5. If 2 or 3 fails: **the port stays**, and the state is "critical". It is on loopback only and has its own key. Working DNS weighs more here than closing in time.

The agent already holds AdGuard Home's login for its present tasks. This must work **without the manager**, because cases 2 and 4 happen just then.

**In the manager:**

* Withdrawing the authorisation while a host uses the link asks for the way back first, host by host, and shows which ones.
* It learns from the host that it went back, and does not try to restore the link by itself. Coming back is your step, with preview and approval.
* Messages at 14, 5 and 1 days when no lease renews it.

**Not chosen:** keeping the link alive after its authorisation ends. It is smaller, but then "ended" would no longer mean off. Longer authorisations only postpone the outage.

## What must be shown before it may be supported

Each of the four cases with the link in use, with and without a manager: at one question a second, **no more failures than for an ordinary change of the upstream**, and none that lasts. Also: AdGuard Home does not accept the change; the agent stops half-way; AdGuard Home and the host restart half-way; somebody changed the list by hand; both address families; Ubuntu 24.04 and 26.04. Then a live test on AA-DNS, with an authorisation that really ends.

# Size and order

| Step | Content | Needs |
|---|---|---|
| L1 | parts 1 to 3 and the [deletion fault](SERVER-DELETION-DESIGN.md) with the [scope lock](PLAN.md) | manager only, additive database columns, one CI cycle |
| L2 | part 4 | new agent, one CI cycle, live test. **After R6.4** |

# To decide

| # | Question | Proposed |
|---|---|---|
| D1 | Standing authorisation with leases? | yes, release scope only |
| D2 | Lease of 30 days, renewed at 15? | yes |
| D3 | Yearly confirmation as a reminder that stops nothing? | yes |
| D4 | First host offline: another one after 72 hours or with 14 days left? | yes |
| D5 | P1: go back to plain, and keep the port if that fails? | yes |
| D6 | P1 after R6.4? | yes |
| D7 | Automatic path on AA-DNS for the February renewal, as a live test? | yes, separate approval |
