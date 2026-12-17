"""Read-only discovery of an existing Unbound on an agent-managed DNS server (R6.3 C1).

What this module does: asks an agent that *lists* the discovery capability for its observation, sanitizes the answer into a fixed
shape (unknown fields are dropped, sizes are bounded, anything that looks like key material is refused), keeps it as an
*observation*, and works out the manager's state for it.

What it never does: write desired configuration, adopt, install, apply, restart or reload anything, or turn the managed role on.
Discovery of an existing installation leaves ``UnboundConfig.managed`` False and ``desired`` null, always.
"""
from __future__ import annotations

import json
import logging
import time
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlmodel import Session, delete, select

from .agent_client import AgentClient, AgentError
from .capabilities import agent_capabilities
from .models import Agent, Server, UnboundConfig, UnboundObservation, utcnow

logger = logging.getLogger("adguard_admin.unbound")

CAP_UNBOUND_DISCOVERY = "resolver.unbound.discovery.v1"
SCHEMA_VERSION = 1
KEEP_OBSERVATIONS = 20
MAX_PAYLOAD_BYTES = 192 * 1024
MIN_INTERVAL_SECONDS = 3.0

# The states the manager can show. The last two are reserved for later checkpoints; no code path in C1 produces them.
STATES = ("not_installed", "discovered_unmanaged", "existing_unsupported", "unreachable", "unknown")
RESERVED_STATES = ("observed_only", "adopted_fragment", "managed")
ADOPTED_STATES = ("observed_only", "adopted_fragment")

# --------------------------------------------------------------------------- #
# Support matrix: tested support is kept apart from planned or unverified support
# --------------------------------------------------------------------------- #
# status: tested_partial  = real packages were installed and exercised in C0 on this platform, with the gaps listed in `unverified`
#         reference_host  = observed read-only on a real host; no package-level evidence yet
#         planned         = intended, nothing verified
#         unsupported     = not a target
# "Unverified" lists are copied from the C0 findings and the operator's C1 instruction; none of them may be reported as passed.
SUPPORT_MATRIX: dict[tuple[str, str], dict[str, Any]] = {
    ("debian", "12"): {"status": "tested_partial", "evidence": ["C0: plain container (no init): install, start suppression, config, reload, DoT, rollback"],
                       "unverified": ["real systemd behaviour", "reboot persistence", "ARM and armhf"]},
    ("debian", "13"): {"status": "tested_partial", "evidence": ["C0: plain container (no init): install, start suppression, config, reload, DoT, rollback"],
                       "unverified": ["real systemd behaviour", "reboot persistence", "ARM and armhf"]},
    ("ubuntu", "22.04"): {"status": "tested_partial", "evidence": ["C0: runner VM with systemd: install, units, rollback, AppArmor"],
                          "unverified": ["real-root DNSSEC", "reboot persistence", "ARM and armhf"]},
    ("ubuntu", "24.04"): {"status": "tested_partial", "evidence": ["C0: runner VM with systemd: install, unpack-then-configure, reload, real-root DNSSEC, rollback, AppArmor"],
                          "unverified": ["local signed-zone DNSSEC harness", "reliable certificate reload", "reboot persistence", "ARM and armhf"]},
    ("ubuntu", "26.04"): {"status": "reference_host", "evidence": ["Read-only discovery of the existing TEST-DNS host (Unbound 1.24.2, distribution package)"],
                          "unverified": ["package installation", "trust-anchor package set", "systemd behaviour of a fresh install", "reboot persistence", "ARM and armhf"]},
}
TESTED_ARCH = {"amd64"}


def support_for(os_id: str, version_id: str, arch: str) -> dict[str, Any]:
    entry = SUPPORT_MATRIX.get(((os_id or "").lower(), version_id or ""))
    out = dict(entry) if entry else {"status": "unsupported", "evidence": [], "unverified": []}
    out["os"] = f"{os_id or 'unknown'} {version_id or ''}".strip()
    out["arch"] = arch or "unknown"
    out["arch_status"] = "tested" if (arch or "") in TESTED_ARCH else "unverified"
    return out


# --------------------------------------------------------------------------- #
# The sanitized observation. Only these fields survive, with bounded sizes.
# --------------------------------------------------------------------------- #
S = Field(default="", max_length=300)
LONG = Field(default="", max_length=600)


class _M(BaseModel):
    model_config = ConfigDict(extra="ignore")


class Host(_M):
    os_id: str = Field(default="", max_length=40)
    version_id: str = Field(default="", max_length=40)
    codename: str = Field(default="", max_length=40)
    pretty_name: str = Field(default="", max_length=80)
    arch: str = Field(default="", max_length=20)
    systemd: bool = False


class PackageEntry(_M):
    name: str = Field(default="", max_length=60)
    version: str = Field(default="", max_length=80)
    status: str = Field(default="", max_length=8)


class Package(_M):
    source: str = Field(default="none", max_length=40)
    binary_path: str = S
    version: str = Field(default="", max_length=80)
    packages: list[PackageEntry] = Field(default_factory=list, max_length=20)


class Service(_M):
    unit: str = Field(default="", max_length=40)
    active_state: str = Field(default="", max_length=40)
    sub_state: str = Field(default="", max_length=40)
    unit_file_state: str = Field(default="", max_length=40)
    main_pid: int = 0
    active_enter_timestamp: str = Field(default="", max_length=80)
    fragment_path: str = S
    drop_ins: list[str] = Field(default_factory=list, max_length=20)
    user: str = Field(default="", max_length=60)


class Listener(_M):
    address: str = Field(default="", max_length=80)
    port: int = 0
    proto: str = Field(default="", max_length=8)
    loopback: bool = False
    role: str = Field(default="", max_length=16)
    sockets: int = 0


class File(_M):
    path: str = S
    kind: str = Field(default="", max_length=16)
    owner: str = Field(default="", max_length=60)
    group: str = Field(default="", max_length=60)
    mode: str = Field(default="", max_length=8)
    size: int = 0
    sha256: str = Field(default="", max_length=64)
    symlink: bool = False
    followed: bool = False
    note: str = Field(default="", max_length=80)


class Validation(_M):
    ran: bool = False
    valid: bool = False
    errors: list[str] = Field(default_factory=list, max_length=5)


class Config(_M):
    files: list[File] = Field(default_factory=list, max_length=64)
    effective: dict[str, list[str]] = Field(default_factory=dict)
    validation: Validation = Field(default_factory=Validation)
    include_issues: list[str] = Field(default_factory=list, max_length=20)


class PathFact(_M):
    path: str = S
    exists: bool = False
    owner: str = Field(default="", max_length=60)
    group: str = Field(default="", max_length=60)
    mode: str = Field(default="", max_length=8)
    size: int = 0
    symlink: bool = False
    writable_by_unbound: bool = False


class DNSSEC(_M):
    auto_trust_anchor: PathFact = Field(default_factory=PathFact)
    trust_anchor_file: str = S
    root_hints: PathFact = Field(default_factory=PathFact)
    validator_module: str = Field(default="unknown", max_length=16)


class Settings(_M):
    plain_ports: list[int] = Field(default_factory=list, max_length=16)
    tls_ports: list[int] = Field(default_factory=list, max_length=16)
    threads: int = 0
    msg_cache_bytes: int = 0
    rrset_cache_bytes: int = 0
    prefetch: str = Field(default="", max_length=16)
    prefetch_key: str = Field(default="", max_length=16)
    serve_expired: str = Field(default="", max_length=16)
    qname_minimisation: str = Field(default="", max_length=16)
    dnssec: DNSSEC = Field(default_factory=DNSSEC)
    so_reuseport: str = Field(default="", max_length=16)
    username: str = Field(default="", max_length=60)
    chroot: str = S
    log_queries: str = Field(default="", max_length=16)
    cache_min_ttl: str = Field(default="", max_length=16)
    cache_max_ttl: str = Field(default="", max_length=16)
    configured_bindings: list[str] = Field(default_factory=list, max_length=64)


class KeyFile(_M):
    path: str = S
    exists: bool = False
    owner: str = Field(default="", max_length=60)
    group: str = Field(default="", max_length=60)
    mode: str = Field(default="", max_length=8)
    size: int = 0
    readable_by_unbound: bool = False


class TLSProbe(_M):
    address: str = Field(default="", max_length=80)
    port: int = 0
    status: str = Field(default="not_checked", max_length=16)
    detail: str = S
    verified_with: str = Field(default="none", max_length=40)
    tls_version: str = Field(default="", max_length=16)
    cipher: str = Field(default="", max_length=60)
    served_matches_file: bool = False


class Cert(_M):
    role: str = Field(default="", max_length=30)
    path: str = S
    exists: bool = False
    owner: str = Field(default="", max_length=60)
    group: str = Field(default="", max_length=60)
    mode: str = Field(default="", max_length=8)
    size: int = 0
    parsed: bool = False
    problem: str = Field(default="", max_length=120)
    subject: str = S
    issuer: str = S
    not_before: str = Field(default="", max_length=40)
    not_after: str = Field(default="", max_length=40)
    days_remaining: int = 0
    expired: bool = False
    dns_names: list[str] = Field(default_factory=list, max_length=20)
    ip_addresses: list[str] = Field(default_factory=list, max_length=20)
    serial_hex: str = Field(default="", max_length=80)
    sha256_fingerprint: str = Field(default="", max_length=64)
    self_signed: bool = False
    covers_loopback: bool = False
    key: KeyFile = Field(default_factory=KeyFile)
    key_match: str = Field(default="not_verified", max_length=20)
    tls: list[TLSProbe] = Field(default_factory=list, max_length=16)


class Control(_M):
    enabled: bool = False
    interface: str = S
    reachable: bool = False
    version: str = Field(default="", max_length=40)
    threads: int = 0
    modules: list[str] = Field(default_factory=list, max_length=10)
    uptime_s: int = 0
    options: list[str] = Field(default_factory=list, max_length=20)


class System(_M):
    resolv_conf: str = Field(default="", max_length=16)
    resolv_conf_target: str = S
    systemd_resolved: str = Field(default="", max_length=40)
    policy_rc_d: PathFact = Field(default_factory=PathFact)
    policy_rc_d_sha256: str = Field(default="", max_length=64)


class Check(_M):
    status: str = Field(default="not_checked", max_length=16)
    detail: str = LONG


class Checks(_M):
    config_valid: Check = Field(default_factory=Check)
    process_running: Check = Field(default_factory=Check)
    sockets_listening: Check = Field(default_factory=Check)
    transport_verified: Check = Field(default_factory=Check)
    dns_resolution: Check = Field(default_factory=Check)
    dnssec_validation: Check = Field(default_factory=Check)


class Conflict(_M):
    code: str = Field(default="", max_length=60)
    severity: str = Field(default="info", max_length=10)
    detail: str = LONG


class Observation(_M):
    schema_version: int = 0
    observed_at: str = Field(default="", max_length=40)
    state: str = Field(default="unknown", max_length=40)
    state_reason: str = Field(default="", max_length=80)
    host: Host = Field(default_factory=Host)
    package: Package = Field(default_factory=Package)
    service: Service = Field(default_factory=Service)
    listeners: list[Listener] = Field(default_factory=list, max_length=128)
    config: Config = Field(default_factory=Config)
    settings: Settings = Field(default_factory=Settings)
    certificates: list[Cert] = Field(default_factory=list, max_length=8)
    control: Control = Field(default_factory=Control)
    system: System = Field(default_factory=System)
    checks: Checks = Field(default_factory=Checks)
    conflicts: list[Conflict] = Field(default_factory=list, max_length=40)
    truncated: bool = False
    discovery_hash: str = Field(default="", max_length=64)


class Rejected(Exception):
    """An agent answer that was not stored, with a reason that is safe to show."""


_KEY_MARKERS = ("PRIVATE KEY", "BEGIN CERTIFICATE", "BEGIN RSA", "BEGIN EC ", "BEGIN OPENSSH", "BEGIN PGP")


def sanitize(raw: Any) -> dict:
    """Validate and rebuild an agent observation. Raises Rejected; the message never repeats the offending content."""
    if not isinstance(raw, dict):
        raise Rejected("the agent answer is not an observation")
    text = json.dumps(raw, default=str)
    if len(text.encode()) > MAX_PAYLOAD_BYTES:
        raise Rejected("the observation is larger than the limit")
    if any(m in text for m in _KEY_MARKERS):
        raise Rejected("the observation contained key or certificate material and was discarded")
    if raw.get("schema_version") != SCHEMA_VERSION:
        raise Rejected(f"the observation schema version is not supported (expected {SCHEMA_VERSION})")
    try:
        obs = Observation.model_validate(raw)
    except ValidationError:
        raise Rejected("the observation did not match the expected shape") from None
    out = obs.model_dump()
    # effective option values are bounded here as well: at most 40 options, 64 values of 200 characters
    eff: dict[str, list[str]] = {}
    for k, v in list(out["config"]["effective"].items())[:40]:
        eff[str(k)[:40]] = [str(x)[:200] for x in (v or [])[:64]]
    out["config"]["effective"] = eff
    if out["state"] not in STATES:
        out["state"] = "unknown"
    return out


def derive_state(obs: dict) -> tuple[str, str]:
    """The manager's state for a sanitized observation: the agent's own reading, then the support matrix on top."""
    state, reason = obs["state"], obs.get("state_reason", "")
    if state != "discovered_unmanaged":
        return state, reason
    host = obs["host"]
    if support_for(host["os_id"], host["version_id"], host["arch"])["status"] == "unsupported":
        return "existing_unsupported", "operating_system_not_in_support_matrix"
    return state, reason


# --------------------------------------------------------------------------- #
# Discovery
# --------------------------------------------------------------------------- #
_last_run: dict[int, float] = {}


class TooSoon(Exception):
    pass


def reset_throttle() -> None:
    _last_run.clear()


def get_config(session: Session, server_id: int) -> UnboundConfig | None:
    return session.exec(select(UnboundConfig).where(UnboundConfig.server_id == server_id)).first()


def _ensure_config(session: Session, server_id: int) -> UnboundConfig:
    cfg = get_config(session, server_id)
    if cfg is None:
        cfg = UnboundConfig(server_id=server_id)
        session.add(cfg)
        session.flush()
    return cfg


def latest(session: Session, server_id: int, ok_only: bool = False) -> UnboundObservation | None:
    q = select(UnboundObservation).where(UnboundObservation.server_id == server_id)
    if ok_only:
        q = q.where(UnboundObservation.ok == True)  # noqa: E712
    return session.exec(q.order_by(UnboundObservation.observed_at.desc(), UnboundObservation.id.desc())).first()


def _prune(session: Session, server_id: int) -> None:
    keep = session.exec(select(UnboundObservation.id).where(UnboundObservation.server_id == server_id)
                        .order_by(UnboundObservation.id.desc()).limit(KEEP_OBSERVATIONS)).all()
    if keep:
        session.exec(delete(UnboundObservation).where(UnboundObservation.server_id == server_id, UnboundObservation.id.not_in(keep)))


def _record(session: Session, server: Server, *, ok: bool, state: str, reason: str, actor: str, agent_version: str | None = None,
            payload: dict | None = None, error: str | None = None) -> UnboundObservation:
    row = UnboundObservation(server_id=server.id, ok=ok, state=state, reason=reason[:80], actor=actor[:80], agent_version=(agent_version or "")[:60] or None,
                             payload=payload, discovery_hash=(payload or {}).get("discovery_hash") or None, error=(error or "")[:300] or None)
    session.add(row)
    cfg = _ensure_config(session, server.id)
    # A host this manager installed Unbound on stays "managed" when a later discovery sees that same installation.
    # An adopted installation (C3) stays "observed_only" / "adopted_fragment" when a later discovery sees that same installation.
    if cfg.managed and state == "discovered_unmanaged":
        cfg.state = "managed"
    elif cfg.state in ADOPTED_STATES and state == "discovered_unmanaged":
        pass
    else:
        cfg.state = state
    cfg.updated_at = utcnow()
    if ok and payload:
        cfg.observed_hash = payload.get("discovery_hash") or None
        cfg.last_observed_at = row.observed_at
    # Discovery never assigns `managed`, `desired` or `desired_hash`: a discovery cannot look like an adoption.
    session.add(cfg)
    session.flush()
    _prune(session, server.id)
    session.commit()
    session.refresh(row)
    return row


async def discover(session: Session, server: Server, actor: str) -> UnboundObservation:
    """One discovery of one server. Raises TooSoon for a repeat inside a few seconds; every other outcome is recorded as an observation."""
    if server.agent_id is None:
        raise ValueError("This server is not managed by an agent")
    agent = session.get(Agent, server.agent_id)
    if agent is None:
        raise ValueError("The agent of this server no longer exists")
    now = time.monotonic()
    if now - _last_run.get(server.id, -1e9) < MIN_INTERVAL_SECONDS:
        raise TooSoon()
    _last_run[server.id] = now
    url, version = agent.url, agent.version
    session.commit()  # release the connection across the network round trip
    try:
        async with AgentClient(url) as client:
            try:
                info = await client.info()
            except AgentError as exc:
                return _record(session, server, ok=False, state="unreachable", reason="agent_unreachable", actor=actor, agent_version=version, error=str(exc))
            version = (info or {}).get("agent_version") or version
            if CAP_UNBOUND_DISCOVERY not in agent_capabilities(info):
                # An older agent: never call a route it does not have, and say plainly why nothing was observed.
                return _record(session, server, ok=False, state="unknown", reason="agent_lacks_capability", actor=actor, agent_version=version,
                               error=f"The agent does not list {CAP_UNBOUND_DISCOVERY}; update the agent to observe Unbound.")
            try:
                raw = await client.unbound_discovery()
            except AgentError as exc:
                state = "unreachable" if exc.status_code is None else "unknown"
                return _record(session, server, ok=False, state=state, reason="discovery_failed", actor=actor, agent_version=version, error=str(exc))
    except Exception as exc:  # noqa: BLE001 - recorded, never raised into the request
        logger.warning("Unbound discovery of server %s failed: %s", server.id, exc)
        return _record(session, server, ok=False, state="unreachable", reason="agent_unreachable", actor=actor, agent_version=version, error=str(exc))
    try:
        obs = sanitize(raw)
    except Rejected as exc:
        return _record(session, server, ok=False, state="unknown", reason="observation_rejected", actor=actor, agent_version=version, error=str(exc))
    state, reason = derive_state(obs)
    obs["state"], obs["state_reason"] = state, reason
    return _record(session, server, ok=True, state=state, reason=reason, actor=actor, agent_version=version, payload=obs)


def preview(cfg: UnboundConfig | None, last_ok: UnboundObservation | None) -> dict:
    """The preliminary preview model. In C1 nothing can be applied, so it states exactly that and what a later approval would bind to."""
    return {
        "available": False,
        "reason": "Adoption and configuration are not available in this release; discovery is read-only.",
        "bound_to": {"discovery_hash": last_ok.discovery_hash if last_ok else None, "observed_at": last_ok.observed_at if last_ok else None},
        "would_change": [],
        "defaults_applied": False,
        "desired": cfg.desired if cfg else None,
        "note": "A later checkpoint will show here the exact change, bound to this discovery hash; a preview whose hash no longer matches the host is refused.",
    }
