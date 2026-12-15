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

import ipaddress
import re
from dataclasses import dataclass

CAP_IPVS_SERVICES = "ipvs.services.v1"
# The native DNS-over-TLS probe and the `tls_name` of a dot service. No agent
# lists it while encrypted services are locked, so a spec needing it is never sent.
CAP_IPVS_DOT_PROBE = "ipvs.dot-probe.v1"
# Each encrypted kind has its own capability and none implies another: an agent
# that implements DoT lists only `ipvs.dot-probe.v1` (which names the DoT service,
# its probe and the `tls_name` field) and does not thereby satisfy a DoH or DoQ
# requirement. No agent lists DoH or DoQ yet. Any spec with an encrypted service needs
# freshly verified capabilities on every director.
CAP_IPVS_DOH = "ipvs.doh.v1"
CAP_IPVS_DOQ = "ipvs.doq.v1"
KIND_CAPABILITY = {"dot": CAP_IPVS_DOT_PROBE, "doh": CAP_IPVS_DOH, "doq": CAP_IPVS_DOQ}
ENCRYPTED_KINDS = frozenset(KIND_CAPABILITY)
ENCRYPTED_CAPABILITIES = frozenset(KIND_CAPABILITY.values())


def spec_requirements(spec: dict | None) -> set[str]:
    """The capabilities a keepalived spec needs: what it declares, plus what it uses."""
    if not spec:
        return set()
    needs = {c for c in (spec.get("requires") or []) if isinstance(c, str)}
    ipvs = spec.get("ipvs")
    if isinstance(ipvs, dict) and "services" in ipvs:
        needs.add(CAP_IPVS_SERVICES)
        for svc in ipvs.get("services") or []:
            if not isinstance(svc, dict):
                continue
            # Only a dot service needs the DoT probe. A doh service may carry a tls_name too,
            # and that must not make it require (or be satisfied by) the DoT capability.
            if svc.get("kind") == "dot" and svc.get("tls_name"):
                needs.add(CAP_IPVS_DOT_PROBE)
            if svc.get("kind") in KIND_CAPABILITY:
                needs.add(KIND_CAPABILITY[svc["kind"]])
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
    return bool(spec_requirements(spec) & ENCRYPTED_CAPABILITIES)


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


# ----------------------------------------------------------------- service list validation
_SERVICE_ID = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_KIND_PROTO = {"dns": "udp tcp", "dot": "tcp", "doh": "tcp", "doq": "udp"}
# Kinds the control plane will send. DoH and DoQ are refused here as they are by the agent.
SENDABLE_ENCRYPTED_KINDS = frozenset({"dot"})


def valid_tls_name(name: object) -> str:
    """The name used for SNI and certificate verification of a DoT service.

    Same rules as the agent: a plain lower-case DNS name, no IP literal, wildcard,
    trailing dot, port or quoting. Returns the normalised name or raises ValueError.
    """
    if not isinstance(name, str) or not name:
        raise ValueError("the TLS name is empty")
    n = name.lower()
    if len(n) > 253:
        raise ValueError("the TLS name is longer than 253 bytes")
    try:
        ipaddress.ip_address(n.strip("[]"))
    except ValueError:
        pass
    else:
        raise ValueError("the TLS name must be a DNS name, not an IP address")
    for label in n.split("."):
        if not _LABEL.match(label):
            raise ValueError(f"the TLS name has an invalid label {label!r}")
    return n


def validate_services(services: list[dict], allow: frozenset[str] = frozenset()) -> list[dict]:
    """Check an explicit service list before it is put in a spec; raise ValueError.

    ``allow`` names encrypted kinds beyond the always-sendable ones that the caller has
    verified are operator-authorized and fully provisioned (app.encrypted.director_services).
    Nothing else passes it, so DoH and DoQ stay refused everywhere by default.

    Returns the list with dot names normalised. Rules: known kinds on their protocols,
    unique ids and one service per protocol and port, a valid ``tls_name`` for dot and
    none elsewhere (DoH and DoQ may carry one for their native probe), native DoQ on UDP 853 only, DoH and DoQ refused unless allowed, and plain DNS on UDP and TCP 53 kept whenever an
    encrypted service is enabled (an encrypted service never replaces port 53).
    """
    out: list[dict] = []
    ids: set[str] = set()
    slots: dict[tuple[str, int], str] = {}
    for i, svc in enumerate(services):
        where = f"services[{i}]"
        if not isinstance(svc, dict):
            raise ValueError(f"{where}: must be an object")
        sid, kind, proto, port = svc.get("id"), svc.get("kind"), svc.get("proto"), svc.get("port")
        if not isinstance(sid, str) or not _SERVICE_ID.match(sid):
            raise ValueError(f"{where}: invalid id {sid!r}")
        if sid in ids:
            raise ValueError(f"{where}: duplicate id {sid!r}")
        ids.add(sid)
        if kind not in _KIND_PROTO:
            raise ValueError(f"{where} ({sid}): unsupported kind {kind!r}")
        if proto not in _KIND_PROTO[kind].split():
            raise ValueError(f"{where} ({sid}): {kind} runs over {_KIND_PROTO[kind]}, not {proto!r}")
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise ValueError(f"{where} ({sid}): invalid port {port!r}")
        if kind == "dns" and port != 53:
            raise ValueError(f"{where} ({sid}): plain DNS stays on port 53")
        if kind == "doq" and port != 853:
            raise ValueError(f"{where} ({sid}): native DoQ stays on UDP port 853 (RFC 9250)")
        if (proto, port) in slots:
            raise ValueError(f"{where} ({sid}): {proto} port {port} is already used by {slots[(proto, port)]!r}")
        slots[(proto, port)] = sid
        if kind in ENCRYPTED_KINDS and kind not in SENDABLE_ENCRYPTED_KINDS and kind not in allow:
            raise ValueError(f"{where} ({sid}): {kind} services are not available")
        item = dict(svc)
        if kind == "dot":
            # DoT: the name is required (SNI and certificate verification of its native probe).
            try:
                item["tls_name"] = valid_tls_name(svc.get("tls_name"))
            except ValueError as exc:
                raise ValueError(f"{where} ({sid}): tls_name: {exc}") from None
        elif kind in ("doh", "doq"):
            # DoH and DoQ: optional, exactly as the agent decodes them (services.go). With a name the service
            # gets its native probe; without one it stays unverified and fails closed on the agent. A name
            # that is present is validated and normalised like a DoT name; it is never dropped to get past
            # validation (R6.2.3: this branch used to reject every DoH and DoQ name).
            if svc.get("tls_name"):
                try:
                    item["tls_name"] = valid_tls_name(svc.get("tls_name"))
                except ValueError as exc:
                    raise ValueError(f"{where} ({sid}): tls_name: {exc}") from None
            else:
                item.pop("tls_name", None)
        elif svc.get("tls_name"):
            raise ValueError(f"{where} ({sid}): tls_name only applies to dot, doh and doq services")
        out.append(item)
    if any(s["kind"] in ENCRYPTED_KINDS and s.get("enabled", True) for s in out):
        have = {(s["proto"], s["port"]) for s in out if s["kind"] == "dns" and s.get("enabled", True)}
        if {("udp", 53), ("tcp", 53)} - have:
            raise ValueError("an encrypted service needs plain DNS enabled on UDP and TCP port 53 as well")
    return out
