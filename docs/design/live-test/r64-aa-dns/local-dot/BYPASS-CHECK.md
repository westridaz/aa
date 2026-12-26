# The 443 connection in the live run, and a check that can tell

**26 December 2026. Finding confirmed in code and lab.**

> **Later that day:** the operator used the new method on AA-DNS and it passed, before and after the reboot. See the [acceptance record](ACCEPTANCE-RECORD.md). The text below was written before that.

## What happened (operator)

Every check passed except "none to 5335 or to a DNS server elsewhere", which found `213.244.171.241:443`. AdGuard Home's journal has an update check at 13:03:40 that found v1.0.3. The connection was gone afterwards. The way back to `127.0.0.1:5335` worked and all plain checks passed.

## Yes, the check was wrong

It called every connection to port 443 a DNS server. A port number cannot tell DoH from any other HTTPS. In the lab an ordinary download that stayed open, to a server that got no DNS question at all, fits the old rule exactly.

**Why at that moment.** AdGuard Home asks `static.adtidy.org` over HTTPS for a new version. It keeps the answer for 8 hours, in memory only. The manager asks for it on each pass. So the first pass after **every restart** of AdGuard Home opens this connection, and `trust-apply` had just restarted it. **It will most likely come back after the reboot.** Filter lists are fetched over 443 too.

**What is not proved:** that this address was the update server. Time and port fit. To make sure, on AA-DNS:

```bash
openssl s_client -connect 213.244.171.241:443 -servername static.adtidy.org -verify_hostname static.adtidy.org -verify_return_error </dev/null 2>&1 | grep -E 'Verification|subject='
```

`Verification: OK` means that the server has a valid certificate for that name. An allowlist of names or addresses is **not** the solution: a DoH server could sit behind the same address.

## The old check also missed things

| Gap | Now |
|---|---|
| Only the upstream and fallback lists were read | also the upstream file, upstreams of single clients, the proxy, and Browsing Security and Parental Control, which ask AdGuard's servers over DoH |
| It looked for a connection, not at whether it was used | bytes sent are counted per connection |
| A quiet fallback is invisible while Unbound works | `bypass` takes Unbound away |

## The method: three independent proofs

| | Question | How | Changes anything? |
|---|---|---|---|
| 1 | Is another resolver configured? | every such setting of v1.0.2 | no |
| 2 | Where do questions go? | 20 new random names. Bytes to `8535` on loopback must rise with them, and no other connection may send a single byte. Any use of 53, 853, 5335, 784 or 8853, or any other UDP, still fails at once | no |
| 3 | Could anything else answer? | Unbound is stopped; 12 new names must all fail. A name that does not exist gives "no such name" from any working resolver and SERVFAIL without one, so one hidden way out is enough to fail. None of the names may leave the machine in readable form | **Unbound is away, about a second in the lab, and always started again** |

A connection to 443 is no longer a failure by itself, and never a pass by itself. If something is sent over it during proof 2, the check waits and tries again, six times at most, and then **fails**. If proof 1 or 2 fails, proof 3 does not begin and nothing is stopped.

## Tried in the lab

[43 checks passed, 0 failed](logs/rehearsal-bypass-ipv4.log) ([`rehearsal_bypass.py`](rehearsal_bypass.py)). An ordinary HTTPS server and a real DoH resolver shared **the same address and port 443**:

| Case | 1 settings | 2 bytes | 3 Unbound away |
|---|---|---|---|
| ordinary HTTPS connection stays open | pass | pass | pass |
| DoH beside Unbound | **caught** | **caught** | **caught** |
| DoH as fallback | **caught** | not visible | **caught** |
| plain DNS as fallback | **caught** | not visible | **caught** |
| DoH for one client | **caught** | **caught** | **caught** |

"Not visible" is right: a fallback sends nothing until it is needed. That is why proof 3 exists.

**Limits.** Proofs 2 and 3 ask from AA-DNS itself; an upstream set for another client is found by proof 1 only. The lab machines had IPv4 only; the reading of IPv6 packets and addresses was tested with made-up input. Ubuntu 26.04 was not in the lab.

## One real exception: reverse lookups of private addresses

By default AdGuard Home sends reverse lookups of **private** addresses (such as `5.1.0.10.in-addr.arpa`) to the machine's own resolver in `/etc/resolv.conf`, in plain DNS and past Unbound, with the local DoT link and without it. The check now says so when the setting is on. It accepts only questions that it saw on the wire and that are of this kind; anything else to port 53 fails. This does not concern public names. Whether you want to keep that default is a separate choice.
