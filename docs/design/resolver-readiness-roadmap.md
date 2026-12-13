# Roadmap item: configurable resolver-readiness checks and stricter response-code policy

Status: recorded, not scheduled, not implemented. Phase 3B deliberately keeps the existing policy.

## Current policy (UDP, TCP and DoT probes alike)

A probe passes when the endpoint returns a well-formed DNS response to the query it was sent
(matching ID, QR set, and for TCP and DoT opcode, TC clear and the same question). **Any response
code passes.** A valid SERVFAIL or REFUSED therefore establishes transport availability and DNS
framing, not that the server can resolve anything: a resolver with a dead upstream or a broken
blocklist load can still pass the health check.

## Why it was left alone

Changing the policy for one transport would make UDP, TCP and DoT disagree about the same backend,
and a stricter default could take every backend of a zone out of service at once during an upstream
outage. It is a deliberate decision for all transports together.

## Scope of the future item

* A per-zone readiness mode, default = today's behaviour: `transport` (any valid response),
  `no-servfail` (reject SERVFAIL), `resolve` (a configured name must return NOERROR, optionally with
  an answer).
* Queried name and type configurable per zone; documented effect of a failing upstream: all
  backends fail together, so an "all down" guard (keep the last good set rather than empty the
  service) is part of the design.
* Same policy code shared by every transport; golden files and acceptance tests per mode.
* Separate checkpoint, own approval; no change to existing zones until a mode is chosen.
