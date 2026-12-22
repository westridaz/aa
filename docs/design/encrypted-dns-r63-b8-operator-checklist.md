# R6.3 B8 operator checklist (dev manager isolation, historical contact)

Status: **SUPERSEDED IN PART (2026-12-22): part B (apply a ruleset, run probes) is withdrawn; use section 2 of `encrypted-dns-r63-final-operator-decision.md`, which is read-only and contains no firewall change and no connectivity probe.** B8 stays UNVERIFIED. This is a checklist for the operator. Claude has not run any of it, has not touched KMS, the dev manager, NPMplus, any firewall or any production agent, and will not. Facts: `encrypted-dns-phase4b-closure.md` finding 5 and `encrypted-dns-r0.md` section 4.

What B8 asks for: evidence whether the dev manager (`aa-dev-manager`, KMS `10.0.10.30:8082`, bridge `br-aa-dns-dev` 172.22.0.0/16) ever contacted a production agent while its isolation rules were absent. Two separate questions:
1. **Historical contact** (did it happen?): answered only from logs and flow records of the run window. If any item below cannot be produced, the report says so and the claim stays "not verified".
2. **Current isolation** (can it happen now?): answered by a reviewed ruleset plus negative and positive probes. A run against the dev manager is "isolation-verified" only after this.

## A. Historical contact (read-only; record the run window first: start and end timestamps, with timezone)
| # | Where | Evidence | Pass means |
|---|---|---|---|
| A1 | dev manager database | list every Agent, Server and Host row (expected exactly TEST-LB `10.0.1.170`, TEST-DNS `10.0.1.175`, CLEAN-LB `10.0.1.180`, CLEAN-DNS `10.0.1.185`) | no other address exists, so the manager had no production agent to call |
| A2 | `docker logs aa-dev-manager` for the whole window | every outbound target address:port (extract unique targets) | only the four addresses above (plus the manager's own CA and registry endpoints if any are logged) |
| A3 | KMS | conntrack or flow logs for source 172.22.0.0/16 if retained (`conntrack -L`, netflow, `journalctl -k`, firewall counters) | no flow to a production agent address; if none are retained, write "no flow records exist" |
| A4 | production agents reachable from KMS (read-only: `journalctl -u adguard-admin-agent --since/--until`) | TLS handshake rejections or connection attempts from `10.0.10.30` in the window | none from the dev manager (a rejected handshake still proves an attempt) |
| A5 | the four dev agents | journals for the window | only the dev manager connected |
| A6 | design argument (already in `encrypted-dns-r0.md`) | a manager only calls agents recorded in its own database; a production agent accepts only certificates from its own CA | supporting argument only; it never replaces A1-A5 |
Verdict wording to use: "verified: no contact" only if A1-A5 are all produced and clean; "not verified" if any is missing; "contact occurred" with the evidence if any shows it.

## B. Current isolation (operator action on KMS; nothing here is done by Claude)
1. Run the read-only inspector `docs/design/live-test/dev-isolation-inspect.sh aa-dev-manager 10.0.10.115 10.0.1.170 10.0.1.175 10.0.1.180 10.0.1.185` and keep the output (it changes nothing and prints a proposed DOCKER-USER ruleset).
2. Review the proposed rules. Required order in DOCKER-USER, scoped to the bridge subnet: (1) accept ESTABLISHED,RELATED; (2) accept TCP from NPMplus `10.0.10.115` to the container's published port 8082; (3) accept the container to the four dev agents' agent port; (4) drop everything else from and to the bridge. The earlier ruleset blocked the web UI, probably because rule (1) or (2) was missing (unconfirmed).
3. Apply by hand, idempotently (`iptables -C` before `-A`), reversibly, with a rollback command ready. Do not touch the production manager, NPMplus or any other chain.
4. Probes from inside the container: positive (reach a dev agent, the dev UI through NPMplus) must pass; negative (a production agent address, the internet) must fail. Then `docs/design/live-test/r1-acceptance.sh isolation aa-dev-manager 10.0.10.115 <agent-ip>...` records them.
5. Record: ruleset text, probe commands and outputs, date, operator.

## C. What to hand back
A short note with: the run window; A1-A5 outputs or "cannot be produced" for each; the verdict wording above; for B the ruleset and probe outputs. Claude then updates the release register. Until then B8 is open, production security acceptance is outstanding, and nothing in the release claims that production agents were never contacted.
