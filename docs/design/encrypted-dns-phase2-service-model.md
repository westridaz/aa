# Encrypted DNS load balancing: Phase 2, explicit services and capability negotiation

Branch `testing/encrypted-dns`. Nothing merged, deployed or activated. Encrypted services are
**not activatable**: the agent refuses `dot`, `doh` and `doq` (`encryptedKindsAvailable = false`),
and no model field, API or UI on the manager can send an `ipvs.services` list.

## `ipvs.services`

Each entry is `{id, kind, proto, port, enabled}`; `kind` is `dns`, `doh`, `dot` or `doq`.

| `ipvs.services` | meaning |
| --- | --- |
| absent | legacy `ports` x `protocols` (the default, byte-identical output) |
| `null` | rejected |
| `[]` | valid: explicit model with no virtual services (VIPs stay managed) |
| list | exactly these services; `ports` and `protocols` must be absent |

Rules: id `^[a-z][a-z0-9-]{0,31}$` and unique; dns is UDP or TCP on 53; doh and dot are TCP; doq is
UDP; ports 1-65535; one service per (protocol, port), so DoT (TCP 853) and DoQ (UDP 853) coexist;
unknown fields in an entry are rejected. A disabled or removed service renders nothing, and the
whole file is rewritten, so no definition outlives its service.

Rendering is canonical (kind, protocol, port, id), so list order never changes the file or the
hash input. Explicit dns-udp + dns-tcp renders byte-identically to the legacy 53/udp+tcp zone.
LVS-DR, scheduler and weights are the zone's; the real-server port equals the service port.
Encrypted kinds get a fail-closed `/bin/false` check, never the UDP DNS probe. Drain, re-apply and
undrain edit every enabled service. Status of an explicit zone counts plain DNS only.

## Capability negotiation

* The agent lists `capabilities` in `/v1/info` (`ipvs.services.v1`). Older agents have no key.
* A spec declares `requires`; the agent refuses an unknown requirement, and `services` without
  `requires: ["ipvs.services.v1"]`, in `Decode`, so `Put` never replaces the last working config.
* The manager (`app/capabilities.py`) sends a spec needing a capability only to an agent that
  lists it, and only when every other enabled director in the zone is online and lists it
  (unreachable or never seen = unsupported). Agent version is never consulted.
* Accepted is not applied: an explicit zone is in sync only when the agent's status also echoes
  `service_model: explicit` and `applied_services` equal to the enabled service ids.

## Known limitations

* The zone gate uses the last recorded `Agent.status`/`info`; a stale record can delay a push but
  cannot cause an unsupported push, because the target agent's own fresh `info` is checked too.
* A director that loses the capability after applying keeps running its last config; the manager
  stops pushing and reports not in sync.
* `applied_services` is in memory and set after a successful converge; after an agent restart it
  is empty until the next converge (within 30 s), so the zone shows not in sync briefly.
* The explicit model has no health probe for encrypted kinds yet (fail closed), no gateway for
  DoH, and no TCP/53 probe correction. Those are later checkpoints.
* The `server` package and others need CI to compile: the sandbox cannot download Go modules.
