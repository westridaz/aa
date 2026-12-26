# R6.4 record: the dedicated manager and AA-DNS

**PASSED, operator-confirmed, 26 December 2026.** Claude prepared the [runbook](RUNBOOK.md) and did not perform, see or verify anything on the hosts. The table holds what the operator reported. No output was sent along.

| Item | Result | Source |
|---|---|---|
| Manager at `10.0.20.100:8084` | accepted | operator |
| AA-DNS, `10.0.1.205` and `2a02:a469:614a:1001::205` | accepted, on **Ubuntu 26.04.1 LTS** | operator |
| NPMplus importer moved to the new manager | accepted | operator |
| Managed Unbound | accepted | operator |
| Wildcard certificate delivered to AA-DNS | accepted | operator |
| Client DoT over IPv4 and IPv6 | accepted | operator |
| Persistence after a reboot | accepted | operator |

**This is the first real host with the whole R6.4 certificate chain:** NPMplus, importer, manager, agent, AdGuard Home, client.

## Different from the runbook

The runbook asked for Ubuntu 24.04, because the live evidence came from there. AA-DNS runs 26.04.1, which the product supports and which had passed installation and reboot in virtual machines before. For managed Unbound with AdGuard Home as its client there was no live acceptance on 26.04 until now. This one covers 26.04.1 on amd64 with the versions on this host, nothing wider.

## Not reported, so not recorded as done

| Question | Why it matters |
|---|---|
| The security approval for **this** manager (G1, question 1): given, with which end date? | The approval of 25 December excludes DNS hosts and delivery. The proposal was until 28 February 2027, looked at again on 8 January. |
| When does the DoT authorisation end? | `aa.py status` shows it. 30 days from 26 December would be 25 January. |
| Is AA-DNS unreachable from the internet over IPv6 (C8)? | It answers whoever reaches it. |
| Which DoT name was chosen? | The runbook proposed `aa-dns.fournine.cloud`. |

## Still to come

* **The first real renewal**, expected around 8 February 2027: imported by itself, then `authorise` and `deliver` by the operator, before 10 March.
* The manager on KMS keeps generation 1 and gets no renewals.
* The local DoT link between AdGuard Home and Unbound: **test passed and closed** on 26 December 2026, then taken away again; see its [record](local-dot/ACCEPTANCE-RECORD.md). Permanent use is blocked, because the end of an authorisation would cut DNS.
* The way ahead: [consolidated R6.4 roadmap](../../r64-consolidated-roadmap.md).
