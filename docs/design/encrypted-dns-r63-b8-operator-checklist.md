# B8: read-only operator checklist (R6.3)

Purpose: gather evidence for the B8 finding (DEV manager network isolation; no audit evidence that production agents were not contacted) **without changing anything**. Everything below only reads. Nothing here modifies the KMS firewall, NPMplus, the dev manager, or any TEST/DEV/production host. Applying an isolation ruleset is a separate step that needs its own authorization and is not part of this list.

Record the output of each step verbatim, with the time and the host it came from. If a step cannot be done or its source does not exist (logs not retained), write "not available", not "none found". **Historical contact stays "not verified" unless the evidence below positively shows it; absence of evidence is not evidence of absence.**

Run from the KMS host unless stated. Replace nothing with guesses: the container is `aa-dev-manager`, the dev bridge subnet `172.22.0.0/16`, the manager address in production logs `10.0.10.30`, the four dev hosts TEST-LB 10.0.1.170, TEST-DNS 10.0.1.175, CLEAN-LB 10.0.1.180, CLEAN-DNS 10.0.1.185. If any of these is different on the machine, record what is there.

## A. Current state (read-only)
1. `bash docs/design/live-test/dev-isolation-inspect.sh` (read-only: prints the mapping, chains and a proposed ruleset; it applies nothing). Keep the whole output.
2. `docker port aa-dev-manager` and `docker inspect aa-dev-manager --format '{{json .NetworkSettings.Networks}}'`.
3. `iptables -S DOCKER-USER`, `iptables -S FORWARD`, `ip6tables -S DOCKER-USER`, `ip6tables -S FORWARD`; `iptables -t nat -S | grep -i 172.22`. Note which rules exist today; do not edit them.
4. Which networks the container can reach by routing, not by rules: `docker exec aa-dev-manager ip route` and `ip -6 route` (read-only).

## B. Historical contact (evidence items; any may be unavailable)
5. The dev manager's agent list: `docker exec aa-dev-manager python -c "from sqlmodel import Session, select; from app.database import engine; from app.models import Agent; s=Session(engine); [print(a.name, a.url, a.address) for a in s.exec(select(Agent)).all()]"`. Expected: exactly the four hosts above. Any other address is a finding.
6. Outbound targets in the manager log: `docker logs aa-dev-manager 2>&1 | grep -Eo 'https?://[^/ "]+' | sort | uniq -c | sort -rn`. Record the log's first and last timestamp too, because a log that starts late proves nothing about earlier time.
7. KMS flow or firewall logs for `172.22.0.0/16` if any are retained (conntrack accounting, ulogd, the router's flow export). If none are retained, write "not retained".
8. On each reachable production agent: a read-only journal query for TLS handshake rejections or unknown-client messages from `10.0.10.30` for the run windows (use `journalctl -u <agent unit> --since <start> --until <end>`; the exact message text is in the agent's logs, search for `10.0.10.30`). Record the host, window and the number of matches.
9. On the four dev agents: their journals for the same windows (read-only).

## C. What the result means
- Items 1 to 4 describe today only; they establish how exposed the dev manager is **now**.
- Items 5 to 9 can show contact (any production address in 5, 6 or 8, any production agent log line from `10.0.10.30`) and can only ever bound the answer. If all are empty and the logs cover the window, the report says "no evidence of contact in the retained logs, period X to Y"; if a source is missing the report says "not verified".
- Whether "not verified, bounded by design" is acceptable for the release is the owner's decision; it is not a waiver this checklist grants.

## D. Not part of this checklist
- Applying the isolation ruleset and running `r1-acceptance.sh isolation` (needs a firewall change on KMS; separate authorization).
- Any change to NPMplus, the dev manager, the dev hosts or production agents.

## E. Remaining acceptance without touching the above
The focused final-image acceptance, B5 and B2 run on **disposable isolated guests** (the C8 harness style), which never talk to the dev manager. For B2 first check, in the guest, that the kernel offers IPVS (`modprobe -n -v ip_vs` and `ls /proc/net/ip_vs` after loading it in the guest): this is not verified yet and must be before B2 is planned on a disposable guest.

Update 2026-12-21: IPVS is not available in this workspace's kernel (`CONFIG_IP_VS is not set`, no module directory); for the runner and the guest it is not verified, and the combined acceptance (`encrypted-dns-r63-combined-acceptance.md`) begins with the IPVS gate and does not run B2 if it fails.
