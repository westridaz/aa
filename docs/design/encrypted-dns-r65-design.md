# R6.5: DoH and DoQ, first design

**Start of the design, 26 December 2026. No code, no test, no activation.** DoH and DoQ stay locked. It builds on R3 (DoH gateway), R4 (DoQ) and R5 (certificates), which exist in the code, and on R6.4.

# 1. Starting point

| | DoH | DoQ |
|---|---|---|
| How | a small separate gateway on each DNS server answers 443 and passes `/dns-query` to AdGuard Home on loopback | AdGuard Home itself, UDP 853 |
| Why so | AdGuard Home serves its administration on the same HTTPS port as DoH. The gateway keeps the two apart | QUIC has to end where the query is answered |
| In the code since | [R3](encrypted-dns-r3.md) | [R4](encrypted-dns-r4.md) |
| Tried | on TEST hosts in the R6.2 series, as a first look | the same |
| Not shown | outside view of the administration, client addresses in the query log, behaviour under load, a real renewal | limits against floods, client changes address, load, a real renewal |

Both were tried with certificates from FourNine and before R6.4's delivery existed.

# 2. Proposed scope

1. **DoH first, then DoQ, each with its own lock and authorisation.** The finer lock of R6.4 already separates them (`ENCRYPTED_DNS_PROTOCOLS`).
2. **Directly at the DNS server first**, as in R6.4. Load balancers come as a second step, together with DoT, because that is one test for three protocols.
3. **Only R6.4's certificates.** No second way to get a key.
4. Not in R6.5: DoH over HTTP/3, moving a running QUIC connection to another server, several load balancers (R6.6), access from the internet.

# 3. DoH

| Question | Direction |
|---|---|
| **Administration must stay out of reach** | keep the gateway: exactly one path, two methods, a fixed target on loopback. AdGuard Home's own HTTPS port stays 0. New: a check **from another machine** before activation is confirmed, for every address of the host. The host alone cannot see its firewall |
| **Real client address** | the gateway tells AdGuard Home, which believes loopback only. To show: query log, client rules and rate limits see the client and never `127.0.0.1`; a forged header from outside changes nothing |
| **Port 443** may be taken | refuse with the name of what holds it. Never move something that is there |
| **Renewal** | the gateway reloads by itself. To show with R6.4's delivery: old connections finish, new ones get the new certificate, and going back works |
| **Limits** | the present ones (connections, per client, in flight, sizes) measured under load. Too low hurts a network behind one address |
| **Who may use it** | the same clients as plain DNS. AdGuard Home's list of allowed clients must work through the gateway |

# 4. DoQ

| Question | Direction |
|---|---|
| **Floods and amplification** | measure AdGuard Home as it is: bytes sent before a client address is proved (the standard allows three times what was received), connections and streams per client, memory. If it does not limit enough, DoQ stays for known networks only, or waits |
| **Renewal** | AdGuard Home reads certificate and key as two files. R6.4 changes them together through one link and checks what is served. To show for QUIC too |
| **Client changes its address** | the connection may break and the client connects again. Accepted for the first release, documented |
| **UDP 853 blocked on the way** | the client's matter; most fall back to DoT. The page says so |
| **Real clients** | at least two different ones, besides our own probe |

# 5. Shared

* **Authorisation and delivery** as in the [R6.4 design](r64-production/LIFECYCLE-DESIGN.md): standing, with leases, per host. One delivery serves DoT, DoH and DoQ, and all that are on are checked before it counts.
* **The end of an authorisation must not cut a running service**, but it must stop new ones. For DoH this needs a look: the gateway is a service of ours and could be stopped at the end, unlike AdGuard Home's own DoT.
* **The release check** learns the new protocols.
* **Page:** per host and protocol: off, waiting, serving, with what was checked and when.

# 6. What has to be found out first

Small experiments in the lab, after approval, before the design is final:

| # | Question | Decides |
|---|---|---|
| E1 | Does AdGuard Home v1.0.2 (and v1.0.3) accept DoH on loopback with its HTTPS off, and keep the client's address? | whether the gateway can stay as it is |
| E2 | What does AdGuard Home send to an unproved QUIC address, and how many connections does it take? | whether DoQ may face larger networks |
| E3 | Do all three survive a delivery without a restart? | the renewal path |
| E4 | DoT, DoH and DoQ through one load balancer, both address families | the second step |

# 7. Earlier blockers that end here

| Blocker | Closed by |
|---|---|
| DoH and the administration (5) | section 3, checked from outside |
| Client identity (6) | E1 and a live test |
| DoQ limits (9) | E2 and a live test |
| Encrypted DNS over both address families (4) | live test per protocol, then E4 |
| Security review (10) | a review of the gateway and QUIC of its own |

# 8. Order

Design and decisions; E1 to E4 in the lab; final design; DoH with one CI cycle; live test on AA-DNS; DoQ the same way; load balancers for all three. **It does not start before R6.4's manager change is qualified**, because it uses the same authorisation and delivery.

# 9. To decide

| # | Question | Proposed |
|---|---|---|
| V1 | DoH before DoQ? | yes |
| V2 | Direct first, load balancers as a second step? | yes |
| V3 | Local network only in R6.5? | yes |
| V4 | Lab experiments E1 to E4 now, without product code? | yes |
