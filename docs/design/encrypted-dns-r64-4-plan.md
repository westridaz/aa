# R6.4.4 plan: Unbound's own DoT certificate and a private, limited CA

**Status: DONE.** The operator answered section 5 on 24 December 2026 (Q1 to Q5 as recommended; Q5 with a unique name per host). Result: `encrypted-dns-r64-4-qualification.md`. This page is kept as the plan.

## 1. Goal

The local encrypted link between AdGuard Home and Unbound stops using the public wildcard. Each host makes its own key; the manager signs it with a CA that can only vouch for `unbound.fournine.ltd`.

## 2. The open question, answered: what does AdGuard Home trust?

Read in the source of v0.107.73 (dnsproxy v0.78.2) and v1.0.2 (dnsproxy v0.87.0):

* There is **no setting for a CA or a pinned key per upstream**. DoT upstreams use Go's system roots.
* Trap: if `/opt/etc/ssl/certs` exists and holds certificates, AdGuard Home uses **only** those.
* Go reads the roots **once per process**. A CA added later is not seen until AdGuard Home restarts; the SIGHUP used in R6.4.3 is not enough.

Synthetic experiment with Go 1.26.12 (a small Go client, **not** AdGuard Home itself):

| Case | Result |
|---|---|
| CA not installed | refused, unknown authority |
| CA in its own folder, `SSL_CERT_DIR=/etc/ssl/certs:<folder>` for that one process | `unbound.fournine.ltd` accepted; the 116 normal roots kept |
| Same CA signs `dns.fournine.ltd` or `example.com` | refused, name not permitted |
| CA installed while the process runs | still refused |

So trust can be given to AdGuard Home alone, without adding the CA to the whole host.

## 3. Proposed design

| Part | Proposal |
|---|---|
| CA | New purpose `dot` beside `management` and `hop`: own key, critical name constraint for exactly `unbound.fournine.ltd` (that also permits names below it; the manager signs only the exact name), all IP addresses excluded, no sub-CAs |
| Leaf | Key made on the host and never sent. Only a signing request leaves. The manager ignores names in the request |
| Renewal | Leaf 90 days, renewed at 30 left. Restarts Unbound, not AdGuard Home |
| Unbound role | Reads only its own leaf. The code that copies from the certificate store is removed, so the wildcard cannot reach Unbound by any route. Verification uses this CA only |
| Trust for AdGuard Home | A systemd drop-in with `SSL_CERT_DIR`, written, checked and removed like the existing network drop-in. Refused if the operator already set that variable or if `/opt/etc/ssl/certs` is in use |
| Order | Trust and restart first, prove normal DNS, then Unbound DoT, then the upstream change through the existing preview and approval |
| Rollback | Upstream back to plain first, then DoT off, then trust removed. Each step proven |
| Gates | Unchanged: off by default, release lock, `dot` grant |

## 4. Tests (synthetic, isolated)

Name limits refused for other names and IP addresses; key never in requests, logs or database; `unbound` account can read its leaf and cannot read the wildcard, with real accounts; wildcard refused as DoT source; renewal; CA change; rollback at every step; **both pinned real AdGuard Home versions** resolving over DoT through a real Unbound, before and after the restart; all existing tests kept. One consolidated CI cycle.

The C6 tests that install a certificate from the store describe behaviour this milestone removes. They would be adapted to the new source and each changed assertion listed, not silently dropped.

Also proposed: move `testing/r64` from axios 1.22.0 to the 1.23.0 used by the hotfix.

## 5. Decisions needed

| # | Question | Recommendation |
|---|---|---|
| Q1 | Trust the CA in AdGuard Home only, or on the whole host? | AdGuard Home only |
| Q2 | Accept one AdGuard Home restart per host when this is turned on, and again if the CA changes? | Yes; it cannot be avoided. One host at a time |
| Q3 | Support Docker installs now? They need the container recreated with an extra setting and folder | Native first; refuse Docker with a clear reason |
| Q4 | Remove the old certificate-store source from the Unbound role, adapting its tests? | Yes; this is what guarantees the separation |
| Q5 | Who makes `unbound.fournine.ltd` lead to 127.0.0.1 and ::1? | The operator, in each host's hosts file; the product only checks it, as now |

## 6. Not included

No real certificate, NPMplus contact, FourNine change, firewall change, grant outside isolated fixtures, existing-host change, deployment or merge.
