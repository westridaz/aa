# Design: deleting a DNS server without error 500

**Design only, 26 December 2026. Nothing is implemented.** Manager only; no agent change.

## What is wrong

It is more than the certificate case we knew. I tried every kind of record that can point at a server, against the real database rules:

| Points at the server | Today |
|---|---|
| `certificateassignment`, also a withdrawn one | **error 500** |
| `unboundconfig`, `unboundobservation` | **error 500**. One look at Unbound on the host is enough |
| `upstream`, `forwardzone`, `filterlist`, `blockedservice`, `domainlist` made for this one server | **error 500** |
| `provisioningtoken`, `settingsprofile`, `managedclient`, `loadbalancerbackend` | deleted properly |

**The failed deletion also does damage.** `release_references` saves its part first. When the server itself then cannot be deleted, it stays in the list, but its own settings are gone and it has lost its place behind the load balancer. Shown in a test. R6.3 in production has the same code for this.

A third, smaller point: a certificate remembers its first host by number only. After that host is gone, the number can later belong to another server.

## What it should do

**One transaction.** Everything, or nothing.

**First, reasons to refuse** (409, with a sentence that says what to do):

| Reason | Why |
|---|---|
| the server is authorised for a certificate | its key is still on that host. Withdraw it first, knowingly |
| AdGuard Home there asks Unbound over the local DoT link | go back to plain first, or the host could be left without DNS |
| a certificate distribution is running with this host | cancel it or let it finish |

**Then, what goes and what stays:**

| Record | Proposal |
|---|---|
| `unboundconfig`, `unboundobservation` | deleted. The Unbound on the host is not touched |
| withdrawn `certificateassignment` | deleted. Who authorised and withdrew stays in the audit log |
| `upstream`, `forwardzone`, `filterlist`, `blockedservice` for this server only | deleted, as its own settings are today |
| `domainlist` aimed at this server | **kept, but switched off and aimed at nobody**: somebody may have written it by hand |
| a certificate's first host | cleared, **and automatic distribution of that certificate is switched off, with a message**. Without a first host it would otherwise go to all hosts without a trial |

The confirmation in the interface lists what will be deleted before you confirm. The audit log gets one line with the counts.

## So that it does not come back

A test goes through all tables and fails when a new kind of record points at a server without a rule. Any other database refusal becomes a 409 with a sentence, never a 500.

## Tests

Each kind alone and all together; each refusal; nothing changed after a refusal and after a forced failure in the middle; the load balancer keeps its server then; deletion of a host (`force`) followed by its server; English and Dutch texts; one browser test.

## To decide

1. Refuse while a certificate is authorised (proposed), or withdraw it on the way?
2. Lists of this server: keep them switched off (proposed), or delete?
3. Also as a fix for production R6.3.x, or only in R6.4? It is a separate small change. **Proposed: in the next R6.3 image, if one is built for SQLite anyway.**
