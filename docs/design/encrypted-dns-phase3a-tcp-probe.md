# Encrypted DNS load balancing: Phase 3A, real DNS-over-TCP health check

Branch `testing/encrypted-dns`, starting from `0bbce532e47114b7087686af32b7fc269f277cec`. Nothing
merged, deployed or activated. Encrypted services are still refused by the agent.

## The defect

A virtual service on TCP/53 was health-checked with `probe-dns host:53`, which sends a **UDP**
query. A backend whose UDP/53 answered but whose TCP/53 was down (or the reverse) stayed in the TCP
service with full weight. The baseline goldens recorded this on purpose.

## The change

`probe-dns` gains `--proto udp|tcp`. The default is `udp` with the original behaviour, so every
existing command line, including the dnsdist VRRP track script, works unchanged. The renderer adds
`--proto tcp` to the check of every TCP virtual service, legacy and explicit models alike.

TCP probe (`dnsprobe.ProbeTCPAvoiding`):

* one deadline bounds connect, write and read together; a trickling or stalled server cannot hold
  the check past `--timeout`; a zero timeout is refused;
* two-byte length prefix and message in a single write; the response is read with `io.ReadFull`, so
  partial and fragmented segments are handled, and an early close is an error;
* a response length below a DNS header is rejected;
* checks (`ValidTCP`): transaction ID, QR set, opcode QUERY, TC clear, exactly one question equal to
  the one sent (case-insensitive name), minimum header length;
* **response code**: any code is accepted, as in the existing UDP policy (a SERVFAIL or REFUSED
  still proves a DNS server parsed and answered). Tightening this is a policy change for both
  transports and is not part of this checkpoint;
* the connection is closed on every path (`defer`), tested against a fixture that observes EOF;
* no fallback: `--proto tcp` never sends UDP, and an unknown `--proto` is an error;
* IPv6 source selection is shared with UDP (`sourceAvoiding`): the VIP is never the source.

UDP behaviour is untouched: `Probe`, `ProbeAvoiding` and `Valid` have the same semantics. (The
only edit to that path moves the source-address lookup into a shared helper.)

## Intentional golden changes

17 lines in 6 agent render goldens plus 2 lines in the inline `goldenIPVS` of `ipvs_test.go`. Every
changed line is the `misc_path` of a real server inside a `protocol TCP` virtual server, and
nothing else; verified by script (changed lines equal TCP probe lines in each file, 0 unexpected).

| File | changed lines |
| --- | --- |
| render-ipv4-only-single-lb.conf | 2 |
| render-ipv4-only-two-lb.conf | 2 |
| render-ipv6-only.conf | 2 |
| render-dual-stack.conf | 4 |
| render-dual-stack-backend-without-ipv6.conf | 3 |
| render-explicit-five-services-dual-stack.conf | 4 |

Pattern, IPv4 and IPv6:

```
-      misc_path ".../adguard-admin-agent probe-dns 192.0.2.11:53"
+      misc_path ".../adguard-admin-agent probe-dns --proto tcp 192.0.2.11:53"
-      misc_path ".../adguard-admin-agent probe-dns --avoid 2001:db8:0:1::53 [2001:db8:0:1::11]:53"
+      misc_path ".../adguard-admin-agent probe-dns --proto tcp --avoid 2001:db8:0:1::53 [2001:db8:0:1::11]:53"
```

Unchanged byte for byte: `render-vrrp-only-with-track-script.conf`, the three status goldens, both
drain command files, all 7 backend spec goldens (so manager specs and hashes are unchanged: the
agent renders the probe, the manager spec did not change).

## Compatibility and rollout effects (not activated anywhere)

* Rendered configs differ, so an agent running this build rewrites `keepalived.conf` and restarts
  keepalived once on each director. Reload behaviour is deliberately not changed here.
* After that, a backend with TCP/53 down loses weight in the TCP virtual service only (it keeps UDP
  if UDP is healthy). That is the intended correction.
* The binary that renders `--proto tcp` is the binary that runs it (one self-update replaces both).
  An older binary would exit 2 on the unknown flag, i.e. fail closed.
* Any change under `agent/` changes the agent version and triggers a fleet update once on `main`
  (see `agent-release-versioning-roadmap.md`).

## Release gates recorded for later checkpoints (not implemented here)

1. Fresh capability verification across all enabled directors immediately before encrypted-service
   activation (not the last recorded status).
2. Safe handling of capability loss and downgraded active or standby directors.
3. Preventing an incompatible director from becoming MASTER with incomplete encrypted services.
4. Applied-service verification after an agent restart (`applied_services` is in memory today).
5. Preventing false convergence during recovery.
6. Artifact-based agent release versioning.

## Test environment note

The sandbox has no IPv6 stack, so the two IPv6 fixture tests skip locally (`CI` unset) and **fail
instead of skipping when `CI` is set**. They are exercised only in GitHub CI.
