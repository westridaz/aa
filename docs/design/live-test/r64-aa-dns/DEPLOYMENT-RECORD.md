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

## Reported later, 26 December 2026, 16:58

| Question | Operator's answer |
|---|---|
| Security approval for this manager with AA-DNS | **approved for TEST** until 28 February 2027, looked at again on 8 January 2027 |
| End of the DoT authorisation | **25 January 2027, 10:15:36 UTC** |
| AA-DNS out of reach from the internet over IPv6 | the firewall protection is **operator-confirmed. An independent test from outside has not been recorded** |
| DoT name for clients | still not reported |

## Still to come

* **The first real renewal**, expected around 8 February 2027: imported by itself, then `authorise` and `deliver` by the operator, before 10 March.
* The manager on KMS keeps generation 1 and gets no renewals.
* The local DoT link between AdGuard Home and Unbound: **test passed and closed** on 26 December 2026, then taken away again; see its [record](local-dot/ACCEPTANCE-RECORD.md). Permanent use is blocked, because the end of an authorisation would cut DNS.
* The way ahead: [consolidated R6.4 roadmap](../../r64-consolidated-roadmap.md).
