# B8: DEV isolation assessment (for review)

Status: **assessment only, 2026-12-21.** I changed nothing, contacted nothing and have no access to the KMS host, the dev manager, the production agents or any firewall. Every fact below is from the repository documents named in each row; nothing was measured today. No firewall change is proposed for execution; the ruleset steps belong to the operator and need a separate authorization.

## 1. What B8 is

`encrypted-dns-release-roadmap.md`: "Dev manager network isolation not established; no audit evidence that production agents were not contacted (P4B finding 5)". Closing criterion (`encrypted-dns-r0.md` section 4): evidence plus re-established isolation, **without touching the production manager, NPMplus or the live KMS firewall**.

## 2. What is already settled, and what is not

| Question | Answer from the documents | Status |
|---|---|---|
| Can it be claimed that no production agent was ever contacted? | No: isolation rules were removed during the P4B run and effective reachability was never tested (`encrypted-dns-r0.md` section 4) | **Cannot be claimed**, and cannot be proven retroactively unless the logs in section 3 exist |
| What limits the exposure by design? | A manager only calls agents recorded in its own database; a production agent accepts only certificates from its own CA | A mechanism, **not evidence** |
| Which hosts must the allow-list and probes cover? | Four: TEST-LB `10.0.1.170`, TEST-DNS `10.0.1.175`, CLEAN-LB `10.0.1.180`, CLEAN-DNS `10.0.1.185` | Documented (operator-supplied) |
| Is there a reviewed ruleset and a probe? | Yes, prepared and never executed: `live-test/dev-isolation-inspect.sh` (read-only; prints the mapping, chains and a proposed ruleset) and `live-test/r1-acceptance.sh isolation` (negative and positive probes after the operator applied a reviewed ruleset) | **Prepared, not run** |
| Known ruleset defects? | `DOCKER-USER` is evaluated after destination NAT, so a rule on the published port or host address never matches; replies need `ESTABLISHED,RELATED` first; IPv6 needs its own check (`encrypted-dns-r0.md` section 7) | Corrections recorded, unverified live |
| Did later live evidence depend on the dev manager? | C5 to C8 live runs used GitHub runner VMs or disposable guests, not the dev manager (`encrypted-dns-r63-c5.md`, `encrypted-dns-r63-c8.md`). Which manager served the operator-supplied C1 to C4 TEST runs is not recorded in the documents I read | Partly independent; **I do not know** for C1 to C4 |

## 3. Two separate things to close

**3.1 Forward isolation (can be fully closed).** Re-establish the isolation and prove it with probes, so every later run is isolation-verified. This is operator-side network work on KMS:
1. Run `dev-isolation-inspect.sh` (read-only) and review the proposed ruleset against `docker port aa-dev-manager`, `docker inspect`, `iptables -S DOCKER-USER` and `ip6tables -S DOCKER-USER`.
2. The operator applies the reviewed ruleset (idempotent, tested with `iptables -C`, reversible) in `DOCKER-USER` only, scoped to the bridge subnet, in the documented order. **That is a firewall change; it is not authorized by this request and I will not do it.**
3. Run `r1-acceptance.sh isolation`: negative probes from inside the container to a production agent address and to the internet (must fail), positive probes to the four TEST agents and from NPMplus (must succeed). Record the probe output verbatim.

**3.2 Historical contact (can only be partly closed).** Evidence items 1 to 4 of `encrypted-dns-r0.md` section 4: the dev manager's list of agents (expected exactly the four above) and `docker logs aa-dev-manager` outbound targets; KMS flow logs for `172.22.0.0/16` if retained; a read-only journal query on the reachable production agents for handshake rejections from `10.0.10.30` in the run window; the journals of the four dev agents. If an item cannot be produced the report says so, and the claim stays "not verified". **Whether a documented "not verified, bounded by design" is acceptable to close B8 is your decision**; I will not call it closed on my own, and it is not a waiver I can grant.

## 4. Consequence for R6.3

- B8 stays a precondition for trusting any new DEV or TEST live run (first item of Stage 2 in `encrypted-dns-r63-release-readiness.md`).
- The focused final-image acceptance and B5/B2 can instead run on **disposable guests** (the C8 harness style), which do not touch the dev manager; whether the guest kernel supports IPVS for B2 is **not verified** and must be checked before that option is relied on. This would let those runs proceed while B8 is being closed, but it does not close B8.
- Nothing in L1 or OR-1 depends on B8.

## 5. What I need from you

1. Authorization to prepare (not run) an updated read-only evidence checklist and probe script review, **or** confirmation that you will run section 3.1 yourself on KMS and send the outputs.
2. A decision on 3.2: attempt the historical evidence, or record B8's historical part as "not verified" and decide separately whether that is acceptable for release.
