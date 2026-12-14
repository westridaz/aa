"""Agent capability negotiation.

A specification feature is sent to an agent only when that agent *lists* the
capability in /v1/info. The agent version is never used as proof: a version
says which code is installed, not which spec features it can apply, and an
older agent has no ``capabilities`` key at all, which means "supports none".

Two things are kept apart on purpose:

* acceptance: the agent stored the spec (its hash is in ``desired_hashes``);
* application: the agent converged to it and reports so (``applied_hash`` and,
  for the explicit service model, ``applied_services``).

Only application counts as in sync.
"""
from __future__ import annotations

from dataclasses import dataclass

CAP_IPVS_SERVICES = "ipvs.services.v1"
# The native DNS-over-TLS probe and the `tls_name` of a dot service. No agent
# lists it while encrypted services are locked, so a spec needing it is never sent.
CAP_IPVS_DOT_PROBE = "ipvs.dot-probe.v1"
# Encrypted kinds. `ipvs.dot-probe.v1` is the capability bundle for every one of
# them: an agent lists it only when it also implements the encrypted-service gate
# (the `verify-services` check that keeps a director with an incomplete service
# set from holding the VIPs). A spec with any enabled encrypted service therefore
# needs it, and so needs freshly verified capabilities on every director.
ENCRYPTED_KINDS = frozenset({"dot", "doh", "doq"})


def spec_requirements(spec: dict | None) -> set[str]:
    """The capabilities a keepalived spec needs: what it declares, plus what it uses."""
    if not spec:
        return set()
    needs = {c for c in (spec.get("requires") or []) if isinstance(c, str)}
    ipvs = spec.get("ipvs")
    if isinstance(ipvs, dict) and "services" in ipvs:
        needs.add(CAP_IPVS_SERVICES)
        for svc in ipvs.get("services") or []:
            if isinstance(svc, dict) and (svc.get("tls_name") or svc.get("kind") in ENCRYPTED_KINDS):
                needs.add(CAP_IPVS_DOT_PROBE)
    return needs


def agent_capabilities(info: dict | None) -> set[str]:
    """What an agent says it can do. Missing or malformed means nothing."""
    caps = (info or {}).get("capabilities")
    if not isinstance(caps, list):
        return set()
    return {c for c in caps if isinstance(c, str)}


def missing_capabilities(spec: dict | None, info: dict | None) -> list[str]:
    return sorted(spec_requirements(spec) - agent_capabilities(info))


def needs_fresh_verification(spec: dict | None) -> bool:
    """Whether the capabilities of every director must be read just now.

    True for a spec with an encrypted service. Plain DNS specs keep using what the
    control plane last recorded, exactly as before.
    """
    return CAP_IPVS_DOT_PROBE in spec_requirements(spec)


@dataclass
class PeerAgent:
    """Another director in the same zone, as the control plane last saw it."""
    name: str
    online: bool
    info: dict | None
    url: str = ""
    # True only when `info` was read from the agent for this decision, not taken
    # from what an earlier poll recorded.
    fresh: bool = False


def zone_blockers(spec: dict | None, peers: list[PeerAgent], *, require_fresh: bool = False) -> list[str]:
    """Why a spec must not be pushed yet because of the *other* directors.

    A VRRP standby takes over the VIPs when the owner fails. If it cannot apply
    the spec it would become owner of a configuration without the new services,
    so the spec waits until every enabled director in the zone is known to be
    online and capable. An unreachable or never-seen agent counts as incapable.
    """
    needs = spec_requirements(spec)
    if not needs:
        return []
    out = []
    for peer in peers:
        if not peer.online:
            out.append(f"{peer.name}: not reachable, so its capabilities are unknown")
            continue
        if require_fresh and not peer.fresh:
            out.append(f"{peer.name}: capabilities were not verified just now")
            continue
        gap = sorted(needs - agent_capabilities(peer.info))
        if gap:
            out.append(f"{peer.name}: does not support {', '.join(gap)}")
    return out


def expected_service_ids(spec: dict | None) -> list[str] | None:
    """Ids of the enabled explicit services, or None for the legacy model."""
    ipvs = (spec or {}).get("ipvs")
    if not isinstance(ipvs, dict) or "services" not in ipvs:
        return None
    return sorted(s["id"] for s in (ipvs.get("services") or []) if s.get("enabled", True))


def services_applied(spec: dict | None, role_state: dict | None) -> tuple[bool, str | None]:
    """Whether the agent reports having *applied* the explicit services.

    Legacy specs have nothing to check and always pass, so their behaviour is
    exactly what it was. For the explicit model the role status must echo the
    same services: an agent that merely stored the hash (or an old agent that
    ignores the field) cannot report convergence.
    """
    want = expected_service_ids(spec)
    if want is None:
        return True, None
    status = role_state or {}  # GET /v1/keepalived returns the role status flat
    if status.get("service_model") != "explicit":
        return False, "the agent has not reported the explicit service model"
    got = status.get("applied_services")
    if not isinstance(got, list) or sorted(got) != want:
        return False, f"the agent applied {sorted(got) if isinstance(got, list) else 'no'} services, expected {want}"
    return True, None


def capability_loss(spec: dict | None, info: dict | None, role_state: dict | None) -> str | None:
    """Describe an agent that applied a spec and no longer lists what it needs.

    That is a downgrade (an older binary, a rollback of the agent) or an agent
    whose capability list went wrong. The configured services are never removed
    because of it: the control plane stops pushing, reports the loss, and the
    director's own check script keeps it from holding the VIPs. Only meaningful
    for specs that need capabilities and agents that report applied services.
    """
    gap = missing_capabilities(spec, info)
    if not gap:
        return None
    applied = (role_state or {}).get("applied_services")
    if isinstance(applied, list) and applied:
        return (f"capability lost: the agent applied services {sorted(applied)} but no longer lists "
                f"{', '.join(gap)}; the configured services were not changed")
    return None
