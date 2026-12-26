# R6.4.4 live acceptance record: AdGuard Home to Unbound over DoT, on AA-DNS

**CLOSED: PASSED, operator-confirmed, 26 December 2026.** Claude prepared the [runbook](RUNBOOK.md) and the checks, and did not perform, see or verify anything on the hosts. No output was sent along. This closes the live acceptance of the local link as a **test**. It does not approve the link for permanent or production use: see "Open production blocker".

Host: AA-DNS, `10.0.1.205` and `2a02:a469:614a:1001::205`, Ubuntu 26.04.1 LTS. Manager: `10.0.20.100:8084`. Image as prepared: `sha256:d87d2e7bcf2cf6eb22f937eb94a691a1553704955b764262c94d32a336a86a74`, agent `0.6.0-rc1-dev.875ffce2077a`, product code of `629f48a`.

## Result

| Item | First run | Final run | Source |
|---|---|---|---|
| Listener, private CA limited to `unbound.fournine.ltd`, trust for AdGuard Home only | passed | passed | operator |
| Keys apart, DNSSEC | passed | passed | operator |
| No connection to a DNS server elsewhere | **FAILED**: `213.244.171.241:443` | passed, with the corrected check | operator |
| `bypass`: nothing else can answer while Unbound is away | did not exist | passed | operator |
| Client DoT unchanged, IPv4 and IPv6 | passed | passed | operator |
| Reboot of AA-DNS with the link on | not reached | passed | operator |
| Way back to `127.0.0.1:5335` | passed | passed | operator |
| Private CA, listener and hosts lines taken away; final check | not reached | passed | operator |

**State afterwards:** AdGuard Home asks `127.0.0.1:5335` again. Client DoT and the certificate from NPMplus are in service.

## The failure of the first run, kept

The first version of `localcheck.py` (at `a351124` and `71c2d5d`, sha256 `2dc7897246f3a227b8595973a309156f6d202183478dde2d274c3bcb71673863`) took every connection to port 443 for a DNS server. It failed on `213.244.171.241:443`. AdGuard Home's journal showed an update check at 13:03:40.

* **Cause:** a mistake in the check, not in the product. AdGuard Home looks for a new version over HTTPS after each restart.
* **Correction:** `a6e3ff3`, sha256 `8f7ca2ef54db2381700993e500d41546c7c10a11f68d72b5c74b28616460190e`. It reads all resolver settings, counts bytes per connection, and takes Unbound away to see whether anything else answers. It is stricter than before; port 443 is judged by use. The [finding](BYPASS-CHECK.md) has the reasoning, the lab result (43 passed, 0 failed; four real ways around were caught) and the limits.
* **Not proved:** that this address was the update server. The time and port fit; no result of the certificate command was reported.

## Disclosed exception: reverse lookups of private addresses

With AdGuard Home's default setting, reverse lookups of **private** addresses go to the resolver in `/etc/resolv.conf`, in plain DNS and past Unbound, with or without the local link. The check accepts only these, and only when it saw the question itself. So the accepted statement is: **all other names go through Unbound**, not "every query does". Whether the setting stays is the operator's choice.

## Open production blocker: the link ends with the authorisation

**Not solved.** When the DoT authorisation ends or is withdrawn, the agent takes Unbound's DoT port away while AdGuard Home still depends on it. **AdGuard Home then cannot resolve new names.** Nothing goes back to plain by itself. Shown in the [rehearsal](logs/rehearsal-ipv4-ipv6.log); not tried on AA-DNS.

A TEST authorisation lasts at most 30 days, one of scope `release` at most 365. A longer one postpones the outage and does not prevent it. **Permanent use of the local link stays blocked** until this is changed in the product and qualified. Plain DNS over loopback, as AA-DNS uses it now, is not affected.

## Not covered

* **A real renewal**, of the NPMplus certificate or of the link's own 90-day certificate.
* The end of an authorisation on a real host.
* Other systems than Ubuntu 26.04.1 amd64, AdGuard Home in Docker, more than one DNS server, load balancers.
* AdGuard Home v1.0.3. It was available and was not installed.

## Evidence, all kept

[Rehearsal, 57 checks](logs/rehearsal-ipv4-ipv6.log), [bypass check, 43 checks](logs/rehearsal-bypass-ipv4.log), the [finding](BYPASS-CHECK.md), both versions of the check in git, the [deployment record](../DEPLOYMENT-RECORD.md), and the [synthetic qualification of R6.4.4](../../../encrypted-dns-r64-4-qualification.md).
