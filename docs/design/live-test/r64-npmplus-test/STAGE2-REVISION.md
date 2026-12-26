# R6.4 stage 2, revised: TEST-DNS already runs on the agent's certificate store

> **Superseded on 26 December 2026.** The operator chose a fresh deployment: a new manager and a new VM, see [r64-aa-dns](../r64-aa-dns/RUNBOOK.md). TEST-DNS stays as it is. The two observations about TEST-DNS itself in sections 3 and 4 still stand.

**Plan for approval, 25 December 2026. Nothing is implemented, rehearsed or run.** It replaces the order of steps in [STAGE2-RUNBOOK.md](STAGE2-RUNBOOK.md), which must not be used on TEST-DNS as it is. What follows was read in the code at `8fccaeed`; where something was only read and not tried, it says so.

## 1. What `look` found (operator, 25 December 2026)

| Fact | Consequence |
|---|---|
| `NOT READY` | nothing was changed; correct |
| Belongs to `https://aa-dns-dev.fournine.cloud` | the DEV manager `aa-dev-manager`, not production |
| Agent `0.6.0-rc1-dev.a185588ef537` | R6.3 C3, commit `4eaecf47`; it knows no managed delivery, so the R6.4 agent is needed |
| DoT and DoQ on port 853 | the old runbook would have switched DoQ off |
| AdGuard Home reads `/var/lib/adguard-admin-agent/certs/live/fullchain.pem` | **the cut-over of the old runbook has already happened, long ago** |
| Both virtual addresses present, FourNine's certificate is generation 1 | the same certificate is in all three places |
| The receiver restarts AdGuard Home | see 3.4 |

Not reported, and needed (section 6): the other `STOP` lines if there were any, the DoT name, whether the DoH gateway runs, and until when the DEV manager's authorisations last. On 16 December this host also served **DoH** on 443; it may still do so.

So stage 2 is no longer "point AdGuard Home at the store". It is: **who fills the store, who looks after the listeners, and how is that proved, without clients noticing.**

## 2. The new order

| Step | What changes | Restart of AdGuard Home | DoT / DoQ / DoH |
|---|---|---|---|
| 1. save, enrol | copies, a second identity | no | as they are |
| 2. switch | the agent belongs to the TEST manager, R6.4 program | no | as they are |
| 3. **Stage 2a: delivery** | the TEST manager fills the store | no | as they are |
| 4. **Stage 2b: listeners** | the TEST manager also looks after DoT **and** DoQ | none expected: the settings are the same already | as they are |
| 5. back | everything as saved | no, if 4 changed nothing | as they are |

**The existing protocols can be kept.** Why no restart is expected in step 4: the agent compares the wanted settings with `AdGuardHome.yaml` and does nothing when they are equal. They are equal only with the same name, both ports 853, the same paths, the web interface on `127.0.0.1` and no HTTPS port. So the name must be exactly the present one.

**The order inside step 4 matters.** The manager sends its wishes every so often, also between two commands. DoT first and DoQ after it could switch DoQ off for a moment, with a restart. The order that avoids it: authorise DoT, then DoQ; wait until the host has both; enable DoQ; then DoT (a DoQ wish carries DoT on 853 by default). Taking back: DoT first, then DoQ. DoQ is authorised last so that it also ends last.

DoH, if the gateway runs: it is a service of its own. It is neither managed nor stopped, and keeps the certificate it has loaded, which is the same one. The agent's management pages are off during the test, as before.

## 3. The four questions

### 3.1 Ownership

| Store `/var/lib/adguard-admin-agent/certs/` | Filled by |
|---|---|
| now | FourNine's files, through the agent of the DEV manager |
| after step 2 | nobody; it stays as it is |
| stage 2a | **the TEST manager alone** |
| stage 2b | the TEST manager, **and FourNine's files again** as a second source. The certificate that ends later wins. |
| after `back` | as now |

The second source in 2b is built into the listener function and cannot be switched off in this version. A real, exclusive transfer would mean taking TEST-DNS out of FourNine's `servers.conf`. That is not proposed. FourNine keeps its own files at all times; the agent only reads them.

### 3.2 Evidence of delivery

Here the old plan was weak. The store already holds this certificate. When the TEST manager delivers the same one, the agent checks it, sees that it is already live and **does not write it**. The record then says "verified", but the store keeps saying `managed: false`. That proves the transport and what is served, not that the TEST manager can fill the store on this host.

**Proposal:** before the delivery, the present store entry is copied under a neutral name and the `live` link is moved to that copy in one step; the old entries are set aside. AdGuard Home always finds the same valid files at the same path. For the agent the store then counts as empty, so the delivery is really written, marked `managed: true`, and becomes live, again in one step.

* Proof: `managed: true`, a time after the start of the test, the delivery's number in the agent's record, generation 1 in the manager, and the same fingerprint served.
* Risk: if this one delivery fails its check, the agent removes the `live` link, because for it there was nothing before. AdGuard Home goes on from memory, but would not find the files at a restart. The tool must watch for this and put the link back at once. FourNine must not deliver in that minute; it does so only for a new certificate.
* Read in the code, not tried. It needs the rehearsal of section 5.
* Without it: the weaker evidence above, no risk.

### 3.3 Service continuity

Shown by, before and after every step: same process number of AdGuard Home, same checksum of `AdGuardHome.yaml`, and a client asking every second over plain DNS, DoT and DoQ, IPv4 and IPv6, with name and chain verified. A strict DoQ client exists already: `probe-dns --proto doq` of the agent program, run from another machine. That DoQ serves exactly this certificate is checked by the agent in stage 2b.

A stop criterion for step 4: **if AdGuard Home restarts or the file changes, go back.**

### 3.4 The way back

`back` restores identity, program, settings, store and, only if changed, `AdGuardHome.yaml`. Two weak points that belong to the host as it is, not to the test:

1. **The DEV authorisations may have ended.** They last at most 30 days, and that manager has been off since 21 December. An agent that is already running goes on after the end. **After a restart of the agent it does not take up its certificate and listener settings any more.** `back` restarts the agent; so does a reboot of the host. AdGuard Home would go on serving DoT and DoQ, but nobody would put a renewed certificate into the store. If that is so, it cannot be put back exactly as it was, with or without this test.
2. **The next real renewal, around 8 February, is at risk today already.** FourNine writes the new files and restarts AdGuard Home at once. The agent needs up to a minute to take them into the store, so AdGuard Home may start with the old certificate. The old agent does not tell AdGuard Home afterwards; the R6.4 agent does. AdGuard Home could then serve the old certificate until the next restart; it ends on 10 March 2027. Concluded from the code of both agents and your report, not observed.

## 4. Can the old manager interfere?

**Not through the agent, once step 2 is done.** The agent accepts only a manager whose certificate comes from the authority in its own configuration, over TLS 1.3 with client certificates. `switch` replaces that authority with the TEST manager's. The DEV manager is then refused before any request is read, even if somebody starts it. AdGuard Home's web interface is on `127.0.0.1`, so it has no second way in. The agent asks only its new manager for programs.

What remains:

| Remaining way | Answer |
|---|---|
| The DEV manager is started **before** step 2 or **after** `back` | it is the rightful manager then. Its last recorded state: stopped on 21 December, restart policy `no`. To be confirmed again (section 6). |
| It is started during the test | it cannot reach TEST-DNS, but still manages **TEST-LB**. It would see TEST-DNS as offline. By the code it then keeps services that already run. Rule: it stays off, as decided earlier. |
| `aa-c4r1s1-test-manager` | was built with its own keys and without network; same rule |

A test for the runbook, without starting the DEV manager: the authority's fingerprint before and after `switch`, and a connection without a client certificate that must be refused. In the rehearsal: the old manager really runs and must be refused.

## 5. What has to be built and rehearsed after approval

Tools of this test only; no product code, no CI.

1. `dnshost.py`: accept DoT with DoQ, print the authorisations' end and the DoH gateway, prepare the store (3.2) with a watch and a repair, record process number, file checksum and the manager's authority around every step.
2. `stage2.py`: `deliver` with DoT authorised only (2a); `takeover` for 2b in the order of section 2; `stop` in the reverse order; no `cutover`.
3. `dotcheck.py`: a continuous mode, and DoQ through the agent's `probe-dns`.
4. Rehearsal in the closed lab, IPv4 and IPv6: AdGuard Home on the store with DoT and DoQ, a receiver that restarts it, the old manager still running, ended authorisations, the failed first delivery of 3.2, 2a, 2b, back.

## 6. Facts still needed (reads only)

On TEST-DNS. It prints no password, key or token:

```bash
sudo python3 - <<'X'
import json, os, datetime as d
S = "/var/lib/adguard-admin-agent"
def j(p):
    try: return json.load(open(f"{S}/{p}"))
    except Exception as e: return type(e).__name__
now = d.datetime.now(d.timezone.utc)
g = j("activation.json")
for x in g if isinstance(g, list) else []:
    e = d.datetime.fromisoformat(x["expires"].replace("Z", "+00:00"))
    print("grant", x["kind"], x["scope"], x["expires"], "IN FORCE" if e > now else "EXPIRED")
if not isinstance(g, list) or not g: print("grants:", g)
for f in sorted(os.listdir(f"{S}/desired")):
    v = j("desired/" + f)
    print("role", f[:-5], "on" if v.get("enabled", True) else "off", v.get("tls_listeners") or v.get("tls_name") or "")
m = j("certs/live/meta.json")
print("store", os.readlink(f"{S}/certs/live"), "managed", m.get("managed", False), "since", m.get("promoted_at"))
X
systemctl show adguard-admin-agent -p ActiveEnterTimestamp
systemctl is-active adguard-admin-doh-gateway
```

And the complete output of `look`. Do not restart the agent or the host before the result is known (3.4).

On KMS:

```bash
for c in aa-dev-manager aa-c4r1s1-test-manager; do docker inspect "$c" --format '{{.Name}} running={{.State.Running}} finished={{.State.FinishedAt}} restart={{.HostConfig.RestartPolicy.Name}}'; done
```

## 7. Alternatives

| | What | Protocols | For | Against |
|---|---|---|---|---|
| **A** | 2a, then 2b with its own approval | all kept | the full proof | DoQ under the TEST manager is outside what R6.4 qualified. The same function runs on this host today, but the R6.4 acceptance had DoQ off. |
| **B** | 2a only | all kept, nobody touches the listeners | inside the qualified scope, smallest risk, only DoT authorised | the agent does not check what is served; `dotcheck.py` from outside does. Renewal is not covered. |
| **C** | 2a and 2b with DoT only | **DoQ off during the test** | qualified scope | two restarts, and a service less |
| **D** | a new small VM instead of TEST-DNS | TEST-DNS untouched | clean, the rehearsed runbook fits | says nothing about a host with a history |

**Recommendation: A, in two steps.** B is its first half and a complete result if you stop there. If the DEV authorisations have ended, `back` cannot be exact; then look at the result of section 6 together before anything starts, or take D.

## 8. Decisions

| # | Decision |
|---|---|
| R1 | A, B, C or D |
| R2 | Only for A: DoQ under the TEST manager, scope "test", 7 days, this host only, as an exception to the R6.4 scope |
| R3 | The stronger evidence of 3.2, or the weaker one without touching the store |
| R4 | Building the tools and the rehearsal of section 5 |
| R5 | Still open from before: the security acceptance extended to TEST-DNS and delivery, at most 7 days; a restore point of TEST-DNS |
