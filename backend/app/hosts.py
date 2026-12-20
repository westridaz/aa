"""Agent-managed hosts: desired state for each role, and the reconcile passes
that push it and read it back.

Three things live here:

* **spec builders** — pure functions from database rows to the JSON specs in
  docs/design/agent-api.md. They are what makes this app the authority: a host's
  AdGuard, dnsdist and keepalived configuration is derived from zones, servers
  and balancers, never typed on the box.
* **reconcile_agent** — refresh a host (info + health), push the AdGuard spec
  when its hash moved, record the role status on the Server row, and renew the
  agent's certificate when it is close to expiry.
* **reconcile_load_balancer** — push the dnsdist (and keepalived) spec when the
  hash moved, read the live state back, and fan the per-backend view out to the
  Server rows so the Servers page can show what the balancer thinks.

Like sync.py, each pass reads what it needs in one short transaction, does its
network I/O with no connection checked out, then writes back in another.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from sqlmodel import Session, select

from . import agent_bin, audit, encrypted, health_identity, upgrade_check
from .agent_client import AgentClient, AgentError
from .capabilities import (
    CAP_IPVS_SERVICES, PeerAgent, capability_loss, missing_capabilities,
    needs_fresh_verification, services_applied, spec_requirements, validate_services, zone_blockers,
)
from .config import settings
from .database import engine
from .models import (
    Agent,
    HealthCheckMode,
    InstallMethod,
    IpvsAlgo,
    LbMode,
    LbPolicy,
    LoadBalancer,
    LoadBalancerBackend,
    ManagedClient,
    ProvisioningToken,
    Server,
    SettingsProfile,
    SyncStatus,
    Zone,
)
from .pki import cert_not_after, get_pki, needs_renewal, sign_agent_csr, spec_hash
from .security import decrypt_secret, encrypt_secret, generate_token
from .validators import backend_name_for

logger = logging.getLogger("adguard_admin.hosts")

AGENT_API_SUFFIX = "/v1/adguard/api"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def agent_url(address: str, port: int) -> str:
    from .validators import format_host_port

    return f"https://{format_host_port(address, port)}"


def adguard_url_via_agent(agent: Agent) -> str:
    return agent.url.rstrip("/") + AGENT_API_SUFFIX


def host_of_url(url: str) -> str | None:
    try:
        return urllib.parse.urlsplit(url).hostname
    except ValueError:
        return None


def release_references(
    session: Session, *, agent_id: int | None = None, server_id: int | None = None, lb_id: int | None = None
) -> None:
    """Null out the foreign keys that would block deleting a host, server or
    balancer, and commit.

    SQLite enforces foreign keys here, and SQLAlchemy only orders a flush by
    declared relationships, so the referencing rows must be updated and
    committed before the owning row is deleted.
    """
    tokens = select(ProvisioningToken)
    if agent_id is not None:
        for t in session.exec(tokens.where(ProvisioningToken.agent_id == agent_id)).all():
            t.agent_id = None
            session.add(t)
    if server_id is not None:
        for t in session.exec(tokens.where(ProvisioningToken.server_id == server_id)).all():
            t.server_id = None
            session.add(t)
        for o in session.exec(select(LoadBalancerBackend).where(LoadBalancerBackend.server_id == server_id)).all():
            session.delete(o)
        # Settings and clients aimed at this one server go with it.
        for o in session.exec(select(SettingsProfile).where(SettingsProfile.server_id == server_id)).all():
            session.delete(o)
        for o in session.exec(select(ManagedClient).where(ManagedClient.server_id == server_id)).all():
            session.delete(o)
    if lb_id is not None:
        for t in session.exec(tokens.where(ProvisioningToken.load_balancer_id == lb_id)).all():
            t.load_balancer_id = None
            session.add(t)
        for o in session.exec(select(LoadBalancerBackend).where(LoadBalancerBackend.load_balancer_id == lb_id)).all():
            session.delete(o)
    session.commit()


# --------------------------------------------------------------------------- #
# Spec builders
# --------------------------------------------------------------------------- #
def zone_has_balancer_on_agent(session: Session, agent_id: int) -> bool:
    """True when this host runs a *dnsdist* balancer, which owns :53 and pushes
    the co-located AdGuard to loopback:5335. An IPVS director does not: in
    direct routing the backends, directors included, serve :53 themselves."""
    stmt = select(LoadBalancer.id).where(
        LoadBalancer.agent_id == agent_id, LoadBalancer.enabled == True,  # noqa: E712
        LoadBalancer.mode == LbMode.dnsdist,
    )
    return session.exec(stmt).first() is not None


def zone_mode(session: Session, zone_id: int | None) -> LbMode | None:
    """The balancing mode of a zone (None when it has no balancer)."""
    if zone_id is None:
        return None
    lb = session.exec(select(LoadBalancer).where(LoadBalancer.zone_id == zone_id)).first()
    return lb.mode if lb else None


def zone_vip_address(zone: Zone | None) -> str | None:
    """The IPv4 VIP without its prefix, e.g. 10.0.0.53 from 10.0.0.53/24."""
    if zone is None or not zone.vip:
        return None
    return zone.vip.split("/", 1)[0]


def zone_vip6_address(zone: Zone | None) -> str | None:
    """The IPv6 VIP without its prefix, e.g. 2001:db8::53 from 2001:db8::53/64."""
    if zone is None or not zone.vip6:
        return None
    return zone.vip6.split("/", 1)[0]


def adguard_spec(server: Server, *, colocated: bool, password: str | None, ipvs: bool = False,
                 password_hash: str | None = None) -> dict:
    """The AdGuard role spec for a server that lives on an agent.

    `colocated`: a dnsdist balancer shares the host, so AdGuard moves to
    loopback:5335. `ipvs`: the zone balances with IPVS direct routing, so
    AdGuard must answer on :53 for the VIP's packets, whatever its own setting.
    `password_hash`: the bcrypt hash of `password` once the operator chose their
    own; the agent writes it into AdGuard's config when the login is rejected.
    Left out of the spec otherwise, so untouched hosts keep their spec hash.
    """
    if ipvs:
        dns_bind = ["0.0.0.0"]
        dns_port = 53
    elif colocated:
        dns_bind = ["127.0.0.1"]
        dns_port = settings.adguard_colocated_dns_port
    else:
        dns_bind = ["0.0.0.0"]
        dns_port = int(server.dns_port or 53)
    spec = {
        "enabled": bool(server.enabled),
        "install_method": (server.install_method or InstallMethod.docker).value,
        "image": settings.adguard_image,
        # Host networking: a published port is a DNAT rule in PREROUTING, which
        # hides VIP traffic from IPVS on a director and needs Docker's userland
        # proxy for loopback ports. On the host network AdGuard binds like a
        # native install and the agent manages the binds in its config file.
        "network": "host",
        "web_bind": "0.0.0.0" if server.expose_web_ui else "127.0.0.1",
        "web_port": int(server.web_port or 3000),
        "dns_bind": dns_bind,
        "dns_port": dns_port,
        "admin_username": server.username or "admin",
        "admin_password": password or "",
    }
    if password_hash:
        spec["admin_password_hash"] = password_hash
    return spec


@dataclass
class BackendTarget:
    server_id: int
    server_name: str
    name: str
    address: str
    port: int
    enabled: bool = True
    weight: int = 1
    order: int = 1
    address6: str = ""  # ipvs mode: the backend's IPv6 address, "" when it has none


def zone_has_vip(zone: Zone | None) -> bool:
    """Whether the zone has a VIP of either family."""
    return bool(zone_vip_address(zone) or zone_vip6_address(zone))


def ipvs_backend_spec(zone: Zone | None, *, enabled: bool) -> dict:
    spec = {"enabled": bool(enabled and zone_has_vip(zone)), "vip": zone_vip_address(zone) or ""}
    # Added only when set so IPv4-only zones keep their spec hash.
    if zone_vip6_address(zone):
        spec["vip6"] = zone_vip6_address(zone)
    return spec


def backend_address6(server: Server, agent: Agent | None, zone: Zone | None) -> str:
    """The IPv6 address the director reaches this backend on, or "".

    An address set on the server wins. Otherwise the agent's reported global
    addresses are used: one inside the zone VIP's network first (the VIP is
    on-link, so a direct-routing backend must share that segment), never the
    VIP itself, which a VIP owner or a backend carries too.
    """
    explicit = (server.address6 or "").strip()
    if explicit:
        return explicit
    reported = ((agent.info or {}).get("ipv6_addresses") or []) if agent else []
    vip6 = zone_vip6_address(zone)
    candidates = []
    for raw in reported:
        try:
            ip = ipaddress.ip_address(str(raw))
        except ValueError:
            continue
        if ip.version != 6 or ip.is_link_local or ip.is_loopback or ip.is_multicast or str(ip) == vip6:
            continue
        candidates.append(ip)
    if zone is not None and zone.vip6:
        try:
            net = ipaddress.ip_interface(zone.vip6).network
        except ValueError:
            net = None
        if net is not None:
            for ip in candidates:
                if ip in net:
                    return str(ip)
    return ""


def desired_backends(session: Session, lb: LoadBalancer) -> list[BackendTarget]:
    """Enabled AdGuard servers in the balancer's zone, with overrides applied.

    dnsdist mode: a backend on the balancer's own host is loopback:5335; one on
    another dnsdist host is that host's address:5335; anything else is its
    address and DNS port. IPVS mode: always the host address and port 53, the
    director included, because direct routing delivers the client's packet to
    the backend unchanged.
    """
    if lb.zone_id is None:
        return []
    ipvs = lb.mode == LbMode.ipvs
    overrides = {
        o.server_id: o
        for o in session.exec(
            select(LoadBalancerBackend).where(LoadBalancerBackend.load_balancer_id == lb.id)
        ).all()
    }
    servers = session.exec(
        select(Server).where(Server.zone_id == lb.zone_id, Server.enabled == True)  # noqa: E712
        .order_by(Server.name)
    ).all()
    out: list[BackendTarget] = []
    zone = session.get(Zone, lb.zone_id)
    for s in servers:
        address6 = ""
        if s.agent_id is not None:
            agent = session.get(Agent, s.agent_id)
            if agent is None:
                continue
            if ipvs:
                address, port = agent.address, 53
                address6 = backend_address6(s, agent, zone) if zone_vip6_address(zone) else ""
            elif s.agent_id == lb.agent_id:
                address, port = "127.0.0.1", settings.adguard_colocated_dns_port
            else:
                address = agent.address
                port = (
                    settings.adguard_colocated_dns_port
                    if zone_has_balancer_on_agent(session, agent.id)
                    else int(s.dns_port or 53)
                )
        else:
            address = host_of_url(s.url) or ""
            port = 53 if ipvs else int(s.dns_port or 53)
            if ipvs and zone_vip6_address(zone):
                address6 = backend_address6(s, None, zone)
        if not address and not address6:
            continue
        o = overrides.get(s.id)
        out.append(BackendTarget(
            server_id=s.id, server_name=s.name, name=backend_name_for(s.name, s.id),
            address=address, port=port, address6=address6,
            enabled=o.enabled if o else True,
            weight=o.weight if o else 1,
            order=o.order if o else 1,
        ))
    return out


def _listens_on_ipv6(listen: list[str], vip6: str | None) -> bool:
    """Whether a dnsdist listen list already answers on the IPv6 VIP."""
    for entry in listen:
        entry = entry.strip()
        if not entry.startswith("["):
            continue  # IPv4 listeners never answer on an IPv6 address
        host = entry[1:entry.find("]")] if "]" in entry else entry
        if host in ("::", "0:0:0:0:0:0:0:0") or host == vip6:
            return True
    return False


def dnsdist_listen(lb: LoadBalancer, zone: Zone | None) -> list[str]:
    """The balancer's listen addresses, plus [::]:53 when the zone has an IPv6 VIP.

    dnsdist only answers a family it is bound to. 0.0.0.0:53 (the default) is
    IPv4 only, so a zone with an IPv6 VIP would float an address nothing
    listens on. dnsdist sets IPV6_V6ONLY on its sockets, so [::]:53 coexists
    with 0.0.0.0:53.
    """
    listen = list(lb.listen_addresses or ["0.0.0.0:53"])
    vip6 = zone_vip6_address(zone)
    if vip6 and not _listens_on_ipv6(listen, vip6):
        listen.append("[::]:53")
    return listen


def dnsdist_spec(lb: LoadBalancer, backends: list[BackendTarget], zone: Zone | None = None) -> dict:
    return {
        "enabled": bool(lb.enabled),
        "install_method": (lb.install_method or InstallMethod.docker).value,
        "image": lb.image or settings.dnsdist_image,
        "listen": dnsdist_listen(lb, zone),
        "policy": (lb.policy or LbPolicy.leastOutstanding).value,
        "ecs": bool(lb.ecs),
        "cache": {"enabled": bool(lb.cache_enabled), "max_entries": int(lb.cache_max_entries or 100000)},
        "healthcheck": {
            "name": lb.hc_name or "a.root-servers.net.",
            "interval_s": int(lb.hc_interval_s or 1),
            "max_failures": int(lb.hc_max_failures or 3),
            "rise": int(lb.hc_rise or 2),
            "mode": (lb.hc_mode or HealthCheckMode.auto).value,
        },
        "acl": list(lb.acl or []),
        "backends": [
            {"name": b.name, "address": b.address, "port": int(b.port),
             "weight": int(b.weight), "order": int(b.order)}
            for b in backends if b.enabled
        ],
    }


def ensure_zone_vrrp(session: Session, zone: Zone) -> None:
    """A zone with a VIP needs a router id and an auth password; fill them in once."""
    changed = False
    if zone.vrrp_router_id is None:
        zone.vrrp_router_id = 50 + (zone.id % 200)
        changed = True
    if not zone.vrrp_auth_enc:
        zone.vrrp_auth_enc = encrypt_secret(generate_token(6)[:8])
        changed = True
    if changed:
        session.add(zone)
        session.commit()


def keepalived_spec(
    lb: LoadBalancer, zone: Zone, agent: Agent, peers: list[str],
    backends: list[BackendTarget] | None = None,
    services: list[dict] | None = None,
    allow_encrypted: frozenset[str] = frozenset(),
) -> dict | None:
    """The keepalived role spec.

    ``services`` is the explicit virtual-service list. Nothing in the product
    sets it: no model field, API or UI reaches it, so every production spec is
    the legacy ports x protocols one and keeps its hash. It exists so the
    explicit model can be tested end to end; encrypted kinds are additionally
    refused by the agent.
    """
    if not (zone.vip or zone.vip6):
        return None
    ipvs = lb.mode == LbMode.ipvs
    spec = {
        "enabled": bool(lb.enabled),
        "vip": zone.vip or "",
        "interface": lb.vip_interface or "",
        "router_id": int(zone.vrrp_router_id or 53),
        "priority": int(lb.vrrp_priority or 100),
        "auth_pass": (decrypt_secret(zone.vrrp_auth_enc) or "")[:8],
        "peers": sorted(p for p in peers if p and p != agent.address),
        "src_ip": agent.address,
        # In ipvs mode the local AdGuard is a backend like any other and is
        # health-checked as such; tracking it from VRRP would be double counting.
        "check_dns": "" if ipvs else "127.0.0.1:53",
    }
    # The IPv6 VIP runs as its own VRRP instance beside the IPv4 one. Left out
    # of the spec when unset so existing zones keep their spec hash.
    if zone.vip6:
        spec["vip6"] = zone.vip6
    if ipvs:
        spec["ipvs"] = {
            "enabled": bool(lb.enabled),
            "vip": zone_vip_address(zone) or "",
            "ports": [53],
            "protocols": ["udp", "tcp"],
            "algo": (lb.ipvs_algo or IpvsAlgo.wlc).value,
            "backends": [
                _ipvs_backend_entry(b) for b in (backends or []) if b.enabled
            ],
            "check": {
                "interval_s": int(lb.hc_interval_s or 2),
                "timeout_s": 2,
                "retry": int(lb.hc_max_failures or 2),
            },
        }
        if zone.vip6:
            spec["ipvs"]["vip6"] = zone_vip6_address(zone)
        if services is not None:
            services = validate_services(services, allow_encrypted)
            del spec["ipvs"]["ports"], spec["ipvs"]["protocols"]
            spec["ipvs"]["services"] = services
            need = spec_requirements({"ipvs": {"services": services}})
            spec["requires"] = [CAP_IPVS_SERVICES] + sorted(need - {CAP_IPVS_SERVICES})
    return spec


def _ipvs_backend_entry(b: BackendTarget) -> dict:
    """One real server; address6 is left out when unset so IPv4 specs keep their hash."""
    entry = {"name": b.name, "address": b.address, "port": int(b.port), "weight": int(b.weight)}
    if b.address6:
        entry["address6"] = b.address6
    return entry


DISABLED_DNSDIST = {"enabled": False, "backends": [], "listen": ["0.0.0.0:53"]}
DISABLED_KEEPALIVED = {"enabled": False, "vip": "", "interface": "", "router_id": 1, "priority": 1,
                       "auth_pass": "x", "peers": [], "src_ip": "", "check_dns": ""}
DISABLED_IPVS_BACKEND = {"enabled": False, "vip": ""}


# --------------------------------------------------------------------------- #
# Reconcile: agents
# --------------------------------------------------------------------------- #
@dataclass
class AgentPlan:
    agent_id: int
    name: str
    url: str
    cert_pem: str
    cert_not_after: datetime | None
    arch: str | None = None
    version: str | None = None
    update_attempted_at: datetime | None = None
    # servers on this host: (server_id, spec)
    adguard: list[tuple[int, dict]] = field(default_factory=list)
    # server_id -> spec hash, for servers whose password change is waiting for
    # the host to apply it (the spec in `adguard` then carries the new login)
    pending_password: dict[int, str] = field(default_factory=dict)
    # ipvs_backend spec when this host's AdGuard is a direct-routing backend
    ipvs_backend: dict | None = None
    # Other directors of the zones this host directs, as (name, online, upgrade phase): an
    # automatic upgrade waits while any of them is offline or still unconfirmed, so a zone
    # never has all its directors changing at once.
    peer_directors: list[tuple[str, bool, str | None]] = field(default_factory=list)
    activation: dict | None = None
    encrypted_roles: dict[str, dict] = field(default_factory=dict)
    # R6.2.4: the managed administration listeners of this host (None = none wanted).
    admin_access: dict | None = None
    # R6.2.6: the names this host may carry in each management certificate purpose, derived from the records.
    mgmt_names: dict = field(default_factory=dict)


@dataclass
class AgentOutcome:
    agent_id: int
    name: str
    status: SyncStatus
    error: str | None = None
    info: dict | None = None
    health: dict | None = None
    adguard_status: dict[int, dict] = field(default_factory=dict)
    # servers whose pending password change the host has applied
    password_applied: set[int] = field(default_factory=set)
    ipvs_backend_status: dict | None = None
    renewed_cert: str | None = None
    # Observed status of the encrypted-DNS roles (certificates, DoH gateway) and activation.
    encrypted_status: dict[str, dict] = field(default_factory=dict)
    # Set when a self-update was requested this pass (success or refusal).
    update_requested: bool = False
    update_error: str | None = None
    # R6.2.4: what the admin_access role reported (None: nothing was asked and nothing is held).
    admin_status: dict | None = None


def _agent_plan(session: Session, agent_id: int) -> AgentPlan | None:
    agent = session.get(Agent, agent_id)
    if agent is None:
        return None
    plan = AgentPlan(
        agent_id=agent.id, name=agent.name, url=agent.url,
        cert_pem=agent.cert_pem, cert_not_after=agent.cert_not_after,
        arch=agent.arch, version=agent.version, update_attempted_at=agent.update_attempted_at,
    )
    colocated = zone_has_balancer_on_agent(session, agent.id)
    for s in session.exec(select(Server).where(Server.agent_id == agent.id)).all():
        zone = session.get(Zone, s.zone_id) if s.zone_id is not None else None
        ipvs = zone_mode(session, s.zone_id) == LbMode.ipvs and zone_has_vip(zone)
        pending = bool(s.password_next_enc and s.password_next_hash)
        spec = adguard_spec(
            s, colocated=colocated, ipvs=ipvs,
            password=decrypt_secret(s.password_next_enc if pending else s.password_enc),
            password_hash=s.password_next_hash if pending else s.password_hash,
        )
        plan.adguard.append((s.id, spec))
        if pending:
            plan.pending_password[s.id] = spec_hash(spec)
        if ipvs and s.enabled:
            plan.ipvs_backend = ipvs_backend_spec(zone, enabled=True)
        if zone is not None:
            roles = encrypted.backend_roles(session, zone, s)
            _merge_encrypted_backend(plan, spec, roles, s, zone, agent)
            if "dohgateway" in roles:
                pid = health_identity.probe_client_id_for(session, s.id)
                if pid:
                    plan.encrypted_roles["doh-gateway"]["probe_client_id"] = pid
    # Directors sharing a zone with this host's balancers (for one-at-a-time upgrades).
    seen: set[int] = set()
    for lb in session.exec(select(LoadBalancer).where(LoadBalancer.agent_id == agent.id)).all():
        for other in session.exec(select(LoadBalancer).where(
                LoadBalancer.zone_id == lb.zone_id, LoadBalancer.enabled == True)).all():  # noqa: E712
            if other.agent_id == agent.id or other.agent_id in seen:
                continue
            seen.add(other.agent_id)
            oa = session.get(Agent, other.agent_id)
            if oa is not None:
                up = (oa.info or {}).get("upgrade") if oa.info else None
                plan.peer_directors.append((oa.name, oa.status == SyncStatus.online,
                                            up.get("phase") if isinstance(up, dict) else None))
    # The operator's authorizations go to every host that runs a role needing them, and are
    # kept on a host that still holds one so that revoking really revokes.
    grants = encrypted.activation_spec(session)
    holds = bool((agent.info or {}).get("activation"))
    if grants["grants"] or holds:
        plan.activation = grants
    from . import management  # late: management imports this module
    plan.admin_access = management.agent_spec(session, agent)
    plan.mgmt_names = management.wanted_identities(session, agent)
    return plan


STORE_DIR = "/var/lib/adguard-admin-agent/certs"


def _merge_encrypted_backend(plan: AgentPlan, spec: dict, roles: dict[str, dict], server: Server, zone: Zone, agent: Agent) -> None:
    """Fold a backend's encrypted-DNS roles into the host plan (R6.1).

    The AdGuard spec only gains ``tls_listeners``/``doh_backend`` when the role set says the
    certificate stage is done, so a zone nobody configured keeps its exact AdGuard spec.
    """
    tls = roles.get("adguard_tls")
    if tls:
        if "tls_listeners" in tls:
            spec["tls_listeners"] = dict(tls["tls_listeners"], store_dir=STORE_DIR)
        if tls.get("doh_backend"):
            spec["doh_backend"] = True
    if "certificates" in roles:
        plan.encrypted_roles["certificates"] = roles["certificates"]
    if "dohgateway" in roles:
        gw = dict(roles["dohgateway"])
        addrs = [a for a in (zone_vip_address(zone), zone_vip6_address(zone) if zone.vip6 else "", agent.address, backend_address6(server, agent, zone)) if a]
        gw.update({"addresses": addrs, "web_bind": "127.0.0.1", "web_port": int(server.web_port or 3000)})
        plan.encrypted_roles["doh-gateway"] = gw


_RELEASE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")


def _release_key(version: str | None):
    """(major, minor, patch, is_final, prerelease-label) for an explicit release version, else None.

    Legacy agent versions are commit hashes: they do not order, so they never block an upgrade
    to the first explicit release.
    """
    m = _RELEASE.match((version or "").strip())
    if not m:
        return None
    pre = m.group(4)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), pre is None, pre or "")


def is_downgrade(reported: str | None, shipped: str | None) -> bool:
    """Whether installing ``shipped`` over ``reported`` would go to an older release (R6.5).

    Only versions that order are compared; a development suffix (-dev.<tree>) ranks with its
    base release, so two builds of one release are never ordered against each other.
    """
    a, b = _release_key(reported), _release_key(shipped)
    if a is None or b is None:
        return False
    return b[:3] < a[:3]


def artifact_differs(reported: str | None, reported_commit: str | None, shipped: str, shipped_commit: str | None) -> bool:
    """Whether an agent running the shipped VERSION is nevertheless running a different artifact.

    The version is derived from the source tree of ``agent/`` (R6.4), but the build commit is
    linked into the binary, so a documentation-only commit leaves the version unchanged and
    changes every binary hash. Two different binaries can therefore share one version string,
    and the version alone cannot say they are identical. The build commit the agent reports is
    compared with the one the release manifest names. An agent that reports no commit at all
    cannot prove it runs the shipped artifact, so it is treated as different (an unverified
    identity is not an identical one); the update that follows is itself verified end to end.
    A control plane without a release manifest has no shipped commit to compare and keeps
    the plain version rule.
    """
    if (reported or "").strip() != shipped or not shipped_commit:
        return False
    return (reported_commit or "").strip() != shipped_commit


def update_due(plan_version: str | None, reported: str | None, attempted_at: datetime | None,
               *, force: bool = False, now: datetime | None = None, reported_commit: str | None = None) -> bool:
    """Whether to push the shipped build to an agent reporting `reported` (and `reported_commit`)."""
    shipped = agent_bin.shipped_version()
    if shipped is None:
        return False
    if not force:
        if not settings.agent_auto_update:
            return False
        if attempted_at is not None:
            if attempted_at.tzinfo is None:
                attempted_at = attempted_at.replace(tzinfo=timezone.utc)
            if (now or _now()) - attempted_at < timedelta(minutes=settings.agent_update_retry_minutes):
                return False
    if not force and is_downgrade(reported, shipped):
        # Never an automatic downgrade: an operator forces it, and the agent still refuses
        # one that would lose a capability its configuration needs.
        return False
    if (reported or "").strip() != shipped:
        return True
    return artifact_differs(reported, reported_commit, shipped, agent_bin.release_commit())


def upgrade_peer_blockers(plan: AgentPlan) -> list[str]:
    return [f"{n}: {'offline' if not up else 'upgrade not confirmed yet'}"
            for n, up, phase in plan.peer_directors if not up or phase in ("prepared", "installed")]


async def _self_update_if_due(client: AgentClient, plan: AgentPlan, outcome: AgentOutcome, *, force: bool = False) -> bool:
    reported = str((outcome.info or {}).get("agent_version") or plan.version or "")
    rcommit = str(((outcome.info or {}).get("build") or {}).get("commit") or "")
    if not force and plan.peer_directors and upgrade_peer_blockers(plan):
        if update_due(plan.version, reported, plan.update_attempted_at, reported_commit=rcommit):
            outcome.update_error = "upgrade waits: " + "; ".join(upgrade_peer_blockers(plan))
        return False
    arch = str((outcome.info or {}).get("arch") or plan.arch or "")
    if not update_due(plan.version, reported, plan.update_attempted_at, force=force, reported_commit=rcommit):
        return False
    target = agent_bin.update_for(arch)
    if target is None:
        outcome.update_requested = True
        outcome.update_error = f"no agent build for linux/{arch or '?'} on this control plane"
        return False
    version, url, sha256 = target
    outcome.update_requested = True
    try:
        reply = await client.self_update(version, url, sha256, arch=arch or None, commit=agent_bin.release_commit())
    except AgentError as exc:
        outcome.update_error = str(exc)
        logger.warning("agent %s refused the update to %s: %s", plan.name, version, exc)
        return False
    logger.info("agent %s (%s) is updating to %s: %s", plan.name, reported, version, reply)
    return bool((reply or {}).get("ok", True))


async def _provision_encrypted(client: AgentClient, plan: AgentPlan, outcome: AgentOutcome, desired: dict) -> None:
    """Send the activation grants and the encrypted-DNS roles, in provisioning order, and observe them.

    Order: activation first (no role acts without it), then the certificate role, then the DoH
    gateway. Roles are sent only if the agent offers them (``capabilities``/``roles`` in info),
    so an older agent is left alone and the zone simply stays blocked. Revocation or teardown
    sends the reverse: the gateway and certificate roles are stood down before the grants go.
    Status is only recorded, never trusted as convergence: ``app.encrypted.evaluate`` decides.
    """
    info = outcome.info or {}
    known_roles = set(info.get("desired_hashes") or {})  # every registered role, enabled or not
    if plan.activation is not None and "activation" in known_roles:
        if desired.get("activation") != spec_hash(plan.activation):
            await client.put_role("activation", plan.activation)
        try:
            outcome.encrypted_status["activation"] = await client.get_role("activation")
        except AgentError as exc:
            outcome.encrypted_status["activation"] = {"state": "error", "message": str(exc)}
    for name, role in (("certificates", "certificates"), ("doh-gateway", "doh_gateway")):
        if role not in known_roles:
            continue
        spec = plan.encrypted_roles.get(name)
        held = bool(desired.get(role))
        if spec is None and not held:
            continue
        if spec is None:
            spec = {"enabled": False, "tls_name": "disabled.invalid"} if name == "certificates" else {"enabled": False}
        if name == "doh-gateway" and "probe_client_id" in spec and "doh-probe-identity.v1" not in (info.get("capabilities") or []):
            # An agent that does not know the field would refuse the whole spec (strict decoding): send none of it.
            spec = {k: v for k, v in spec.items() if k != "probe_client_id"}
        if desired.get(role) != spec_hash(spec):
            await client.put_role(name, spec)
        try:
            outcome.encrypted_status["dohgateway" if name == "doh-gateway" else name] = await client.get_role(name)
        except AgentError as exc:
            outcome.encrypted_status[name] = {"state": "error", "message": str(exc)}


async def _confirm_upgrade_if_verified(client: AgentClient, plan: AgentPlan, outcome: AgentOutcome) -> None:
    """Release the preserved previous binary only after a fresh runtime verification (R6.5).

    "Fresh" means this pass: the agent reports the shipped version as running, its
    health answered, and every role it runs is working right now. Anything else
    leaves the upgrade unconfirmed, so a crash-looping or degraded new binary
    is rolled back by the agent itself instead of being declared a success.

    What "working" means is decided per role (``upgrade_check.role_ready``): a DNS backend is judged by its own
    roles and never by director evidence, a director still needs keepalived and dnsdist to report ready. The result of
    each pass is recorded in ``info["upgrade_check"]`` with the exact reason when it did not pass, so the dashboard
    can say what an unconfirmed upgrade is waiting for instead of showing "verifying" for ever (R6.2.5).
    """
    info = outcome.info or {}
    upgrade = info.get("upgrade")
    if not isinstance(upgrade, dict) or upgrade.get("phase") != "installed":
        return

    def record(ok: bool, reason: str | None) -> None:
        if outcome.info is not None:
            outcome.info["upgrade_check"] = {"ok": ok, "reason": reason, "checked_at": _now().isoformat(), "to": upgrade.get("to")}

    shipped = agent_bin.shipped_version()
    if not shipped:
        return record(False, "this manager ships no agent release to verify against")
    running = str(info.get("agent_version") or "")
    if running != shipped or upgrade.get("to") != shipped:
        return record(False, f"the agent runs {running or 'an unknown version'}, the upgrade record targets {upgrade.get('to')}, this manager ships {shipped}")
    if artifact_differs(shipped, str((info.get("build") or {}).get("commit") or ""), shipped, agent_bin.release_commit()):
        return record(False, "the running build is not the shipped artifact")  # the right version, but never confirmed as if it were
    if not outcome.health:
        return record(False, "the agent's health check did not answer")
    for role in info.get("roles") or []:
        try:
            status = await client.get_role(str(role))
        except AgentError as exc:
            return record(False, f"role {role} could not be read: {exc}")
        ok, why = upgrade_check.role_ready(str(role), status)
        if not ok:
            return record(False, why)
    try:
        await client.confirm_upgrade()
    except AgentError as exc:
        logger.warning("could not confirm the upgrade of agent %s: %s", plan.name, exc)
        return record(False, f"verified, but the confirmation could not be delivered: {exc}")
    record(True, None)


async def _renew_if_due(client: AgentClient, plan: AgentPlan, outcome: AgentOutcome) -> None:
    if not needs_renewal(plan.cert_not_after):
        return
    pki = get_pki()
    with Session(engine) as session:
        agent = session.get(Agent, plan.agent_id)
        if agent is None:
            return
        address = agent.address
    csr = await client.renew_csr()
    cert = await asyncio.to_thread(
        sign_agent_csr, pki.ca_cert_pem, pki.ca_key_pem, csr, name=plan.name, address=address
    )
    await client.install_cert(cert, pki.ca_cert_pem)
    outcome.renewed_cert = cert
    logger.info("renewed the certificate of agent %s", plan.name)


def _issue_management_identity(purpose: str, csr_pem: str, names) -> object:
    """Sign one request (blocking: runs in a thread). The only inputs that decide the certificate are ``names`` and the CA."""
    from . import mgmt_pki
    with Session(engine) as session:
        material = mgmt_pki.ca_material(session, mgmt_pki.CA_OF[purpose])
    return mgmt_pki.sign(material, csr_pem, purpose, names)


async def _provision_management_identities(client: AgentClient, plan: AgentPlan, held: dict[str, dict]) -> dict[str, str]:
    """Bring the host's management identities to what the records authorize, BEFORE any listener needs them.

    Returns the purposes that could not be provisioned, with the reason. A host that cannot get an identity is never sent a
    specification that needs it; the page says exactly why.
    """
    from . import mgmt_pki
    failed: dict[str, str] = {}
    with Session(engine) as session:
        fps = {p: mgmt_pki.public_ca_fingerprint(session, mgmt_pki.CA_OF[p]) for p in mgmt_pki.PURPOSES}
    for purpose in mgmt_pki.PURPOSES:
        names = plan.mgmt_names.get(purpose)
        if names is None:
            continue
        why = mgmt_pki.needs_issue(held.get(purpose), purpose, names, fps[purpose])
        if why is None:
            continue
        try:
            csr = await client.mgmt_csr(purpose)
            issued = await asyncio.to_thread(_issue_management_identity, purpose, csr, names)
            await client.mgmt_install(purpose, issued.cert_pem, issued.ca_pem)
            audit.record("system", "management.cert.issue", plan.name,
                         f"purpose={purpose} serial={issued.serial} names={','.join(issued.names)} not_after={issued.not_after.date()} reason={why}")
            logger.info("issued the %s identity of agent %s (%s)", purpose, plan.name, why)
        except (AgentError, mgmt_pki.PkiError) as exc:
            failed[purpose] = f"could not provision the {purpose} identity: {exc}"
            audit.record("system", "management.cert.fail", plan.name, f"purpose={purpose} error={str(exc)[:300]}")
    return failed


async def _retire_management_identities(client: AgentClient, plan: AgentPlan, held: dict[str, dict], spec: dict) -> None:
    """Remove identities nothing refers to any more (only after the spec that stopped using them was applied)."""
    from . import mgmt_pki
    for purpose in mgmt_pki.PURPOSES:
        if purpose in plan.mgmt_names or held.get(purpose, {}).get("state") in (None, "none"):
            continue
        try:
            await client.mgmt_remove(purpose)
            audit.record("system", "management.cert.retire", plan.name, f"purpose={purpose}")
        except AgentError as exc:
            logger.warning("could not retire the %s identity of %s: %s", purpose, plan.name, exc)


async def _provision_admin_access(client: AgentClient, plan: AgentPlan, outcome: AgentOutcome, desired: dict) -> None:
    """Send the managed administration listeners (R6.2.4, R6.2.6). Independent of everything else in the pass.

    It runs after the DNS, certificate and gateway roles and can fail without affecting them: an error here is
    recorded as the management status and never marks the host or its servers failed. An agent that does not list
    the capability is left alone (the page says it must be updated). A spec the agent refuses (422) is recorded
    with the agent's own reason; the agent keeps what it was running.

    R6.2.6: a specification that needs HTTPS, the authenticated hop or the redirect is sent only to an agent that lists
    ``admin-access.v2`` and only once the identities it needs are installed. Otherwise nothing is sent: the listener the
    host already runs is not replaced by a weaker one, and the status says what is missing.
    """
    info = outcome.info or {}
    caps = info.get("capabilities") or []
    if "admin-access.v1" not in caps or "admin_access" not in set(info.get("desired_hashes") or {}):
        return
    from . import management
    spec = plan.admin_access
    held = bool(desired.get("admin_access"))
    if spec is None and not held:
        return
    if spec is None:
        spec = management.DISABLED
    v2 = "admin-access.v2" in caps
    try:
        if management.spec_needs_v2(spec) and not v2:
            outcome.admin_status = {"state": "blocked", "listeners": [], "enabled": False,
                                    "message": "this agent does not support managed HTTPS and the authenticated internal transport (admin-access.v2); update it. Nothing was sent."}
            return
        identities: dict[str, dict] = {}
        if v2:
            current = await client.get_role("admin-access")
            identities = {i.get("purpose"): i for i in (current.get("identities") or [])}
            failed = await _provision_management_identities(client, plan, identities) if plan.mgmt_names else {}
            if failed and management.spec_needs_v2(spec):
                outcome.admin_status = {"state": "blocked", "listeners": (current.get("listeners") or []), "enabled": bool(current.get("enabled")),
                                        "identities": current.get("identities") or [], "message": "; ".join(failed.values())}
                return
        if desired.get("admin_access") != spec_hash(spec):
            await client.put_role("admin-access", spec)
        outcome.admin_status = await client.get_role("admin-access")
        if v2:
            await _retire_management_identities(client, plan, identities, spec)
    except AgentError as exc:
        outcome.admin_status = {"state": "error", "message": str(exc), "listeners": []}


async def _run_agent_plan(plan: AgentPlan) -> AgentOutcome:
    outcome = AgentOutcome(agent_id=plan.agent_id, name=plan.name, status=SyncStatus.unknown)
    try:
        client = AgentClient(plan.url)
    except Exception as exc:  # noqa: BLE001 - PKI material unusable
        logger.exception("could not build an agent client for %s", plan.name)
        outcome.status = SyncStatus.error
        outcome.error = f"PKI error: {exc}"
        return outcome
    try:
        outcome.info = await client.info()
        if await _self_update_if_due(client, plan, outcome):
            # The agent is replacing itself and will restart; the roles are
            # converged by the next pass against the new binary.
            outcome.status = SyncStatus.online
            return outcome
        outcome.health = await client.health()
        desired = (outcome.info or {}).get("desired_hashes") or {}
        for server_id, spec in plan.adguard:
            want = spec_hash(spec)
            if desired.get("adguard") != want:
                await client.put_role("adguard", spec)
            try:
                outcome.adguard_status[server_id] = await client.get_role("adguard")
            except AgentError as exc:
                outcome.adguard_status[server_id] = {"state": "error", "message": str(exc)}
            status = outcome.adguard_status[server_id]
            if (
                server_id in plan.pending_password
                and status.get("state") == "ready"
                and status.get("applied_hash") == want
            ):
                outcome.password_applied.add(server_id)
        # Direct-routing backend prep: VIP on loopback plus ARP sysctls. Stood
        # down when the zone is no longer in ipvs mode.
        if plan.ipvs_backend is not None:
            if desired.get("ipvs_backend") != spec_hash(plan.ipvs_backend):
                await client.put_role("ipvs-backend", plan.ipvs_backend)
            try:
                outcome.ipvs_backend_status = await client.get_role("ipvs-backend")
            except AgentError as exc:
                outcome.ipvs_backend_status = {"state": "error", "message": str(exc)}
        elif desired.get("ipvs_backend"):
            await client.put_role("ipvs-backend", DISABLED_IPVS_BACKEND)
        await _provision_encrypted(client, plan, outcome, desired)
        await _provision_admin_access(client, plan, outcome, desired)
        try:
            await _renew_if_due(client, plan, outcome)
        except AgentError as exc:
            logger.warning("certificate renewal for %s failed: %s", plan.name, exc)
        await _confirm_upgrade_if_verified(client, plan, outcome)
        outcome.status = SyncStatus.online
    except AgentError as exc:
        outcome.status = SyncStatus.error if exc.status_code else SyncStatus.offline
        outcome.error = str(exc)
    except Exception as exc:  # noqa: BLE001 - one host must never kill the pass
        logger.exception("agent reconcile of %s failed", plan.name)
        outcome.status = SyncStatus.error
        outcome.error = str(exc)
    finally:
        await client.aclose()
    return outcome


def _record_agent(outcome: AgentOutcome) -> None:
    with Session(engine) as session:
        agent = session.get(Agent, outcome.agent_id)
        if agent is None:
            return
        agent.status = outcome.status
        agent.last_error = outcome.error
        if outcome.info is not None:
            agent.info = outcome.info
            agent.version = str(outcome.info.get("agent_version") or agent.version or "")[:50] or None
            agent.hostname = str(outcome.info.get("hostname") or agent.hostname or "")[:100] or None
            agent.os = str(outcome.info.get("os") or agent.os or "")[:50] or None
            agent.arch = str(outcome.info.get("arch") or agent.arch or "")[:50] or None
        if outcome.health is not None:
            agent.health = outcome.health
        if outcome.encrypted_status or agent.encrypted_state:
            agent.encrypted_state = outcome.encrypted_status or None
        if outcome.admin_status is not None:
            agent.admin_state = {"status": outcome.admin_status, "collected_at": _now().isoformat()}
        if outcome.status == SyncStatus.online:
            agent.last_seen = _now()
        if outcome.renewed_cert:
            agent.cert_pem = outcome.renewed_cert
            agent.cert_not_after = cert_not_after(outcome.renewed_cert)
        if outcome.update_requested:
            agent.update_attempted_at = _now()
            agent.update_error = outcome.update_error
        # An update error means nothing once the host runs the shipped build
        # (it may be a leftover such as "already on the shipped version").
        shipped = agent_bin.shipped_version()
        if agent.update_error and shipped and (agent.version or "").strip() == shipped:
            agent.update_error = None
        session.add(agent)
        for server_id, status in outcome.adguard_status.items():
            server = session.get(Server, server_id)
            if server is None:
                continue
            if outcome.ipvs_backend_status is not None:
                status = dict(status)
                status["ipvs_backend"] = outcome.ipvs_backend_status
            server.agent_state = status
            if server_id in outcome.password_applied and server.password_next_enc:
                # The host confirmed the new login: from now on the app uses it.
                server.password_enc = server.password_next_enc
                server.password_hash = server.password_next_hash
                server.password_next_enc = None
                server.password_next_hash = None
                server.cooldown_until = None
                logger.info("password change applied on server %r (id=%s)", server.name, server.id)
            if status.get("state") != "ready":
                server.status = SyncStatus.provisioning
                server.in_sync = False
                msg = status.get("message") or status.get("state") or "not ready"
                server.last_error = f"AdGuard role: {msg}"
            session.add(server)
        if outcome.status != SyncStatus.online:
            # The host is unreachable: say so on its servers too, instead of
            # leaving a stale "online" from the last good pass.
            for server in session.exec(select(Server).where(Server.agent_id == outcome.agent_id)).all():
                server.status = SyncStatus.offline if outcome.status == SyncStatus.offline else SyncStatus.error
                server.in_sync = False
                server.last_error = f"Agent unreachable: {outcome.error}"
                session.add(server)
        session.commit()


async def apply_password_change(server_id: int, *, attempts: int = 30, delay: float = 4.0) -> None:
    """Push a pending password change to the host and wait for it to land.

    The periodic reconcile would pick it up too; this just makes the switch
    prompt, so the app is not left calling AdGuard with the old login for long
    after the host has changed it.
    """
    for _ in range(attempts):
        with Session(engine) as session:
            server = session.get(Server, server_id)
            if server is None or server.agent_id is None or not server.password_next_enc:
                return
            agent_id = server.agent_id
        try:
            await reconcile_agent(agent_id)
        except Exception:  # noqa: BLE001 - the periodic pass retries
            logger.exception("password change reconcile for server %s failed", server_id)
        await asyncio.sleep(delay)


async def update_agent_now(agent_id: int) -> AgentOutcome | None:
    """Push the shipped agent build to one host regardless of the retry window."""
    plan = await asyncio.to_thread(lambda: _plan_in_session(_agent_plan, agent_id))
    if plan is None:
        return None
    outcome = AgentOutcome(agent_id=plan.agent_id, name=plan.name, status=SyncStatus.unknown)
    try:
        client = AgentClient(plan.url)
    except Exception as exc:  # noqa: BLE001
        outcome.status = SyncStatus.error
        outcome.error = f"PKI error: {exc}"
        await asyncio.to_thread(_record_agent, outcome)
        return outcome
    try:
        outcome.info = await client.info()
        started = await _self_update_if_due(client, plan, outcome, force=True)
        if not started and not outcome.update_error and not outcome.update_requested:
            # Already current: that is a result, not a failure, so it must not
            # raise an attention item. Recording the attempt clears an old error.
            outcome.update_requested = True
            outcome.update_error = None
        outcome.status = SyncStatus.online
    except AgentError as exc:
        outcome.status = SyncStatus.error if exc.status_code else SyncStatus.offline
        outcome.error = str(exc)
    finally:
        await client.aclose()
    await asyncio.to_thread(_record_agent, outcome)
    return outcome


async def reconcile_agent(agent_id: int) -> AgentOutcome | None:
    plan = await asyncio.to_thread(lambda: _plan_in_session(_agent_plan, agent_id))
    if plan is None:
        return None
    outcome = await _run_agent_plan(plan)
    await asyncio.to_thread(_record_agent, outcome)
    await _drive_unbound(agent_id)
    return outcome


async def _drive_unbound(agent_id: int) -> None:
    """R6.3 C2: one step of an Unbound installation the operator asked for and approved. A no-op for every other host."""
    from . import unbound_adopt, unbound_config, unbound_dot, unbound_install, unbound_life, unbound_upstream

    try:
        with Session(engine) as session:
            await unbound_install.drive_agent(session, agent_id)
            await unbound_adopt.poll_agent(session, agent_id)  # C3: read-only status of an adopted host; reports drift, never repairs
            await unbound_config.poll_agent(session, agent_id)  # C4: settles open configuration operations by reading, refreshes the document
            await unbound_life.poll_agent(session, agent_id)  # C7: settles an open lifecycle action by reading; never starts one
            await unbound_dot.push_agent(session, agent_id)  # C6: sends the operator's DoT wish (off unless asked and authorized), remembers the status
            await unbound_upstream.reconcile_agent(session, agent_id)  # C5-R1: settles an open AdGuard upstream operation by READING AdGuard Home
    except Exception:  # noqa: BLE001 - never lets this break a reconcile
        logger.exception("unbound install step for agent %s failed", agent_id)


def _plan_in_session(fn, *args):
    with Session(engine) as session:
        return fn(session, *args)


def agent_ids(*, zone_id: int | None = None) -> list[int]:
    with Session(engine) as session:
        stmt = select(Agent.id)
        if zone_id is not None:
            stmt = stmt.where(Agent.zone_id == zone_id)
        return list(session.exec(stmt).all())


def server_ready_via_agent(session: Session, server: Server) -> bool:
    """False when the host's AdGuard role is not `ready` yet (skip AdGuard sync)."""
    if server.agent_id is None:
        return True
    state = (server.agent_state or {}).get("state")
    return state == "ready"


# --------------------------------------------------------------------------- #
# Reconcile: load balancers
# --------------------------------------------------------------------------- #
@dataclass
class LbPlan:
    lb_id: int
    name: str
    agent_url: str
    agent_name: str
    enabled: bool
    mode: LbMode
    dnsdist: dict | None
    keepalived: dict | None
    backends: list[BackendTarget]
    # The other enabled directors of the zone, for the capability gate.
    peer_agents: list[PeerAgent] = field(default_factory=list)
    # R6.2.3: set when the DESIRED director spec could not be built (a validation error). The plan then carries no
    # spec at all: nothing is sent (the director keeps its last known good configuration) and only the director's
    # actual state is collected, so one invalid desired service cannot blind the manager to a healthy director.
    spec_error: str | None = None


@dataclass
class LbOutcome:
    lb_id: int
    name: str
    status: SyncStatus
    error: str | None = None
    desired_hash: str | None = None
    applied_hash: str | None = None
    in_sync: bool = False
    state: dict | None = None
    keepalived_state: dict | None = None
    backends: list[BackendTarget] = field(default_factory=list)


def _lb_plan(session: Session, lb_id: int) -> LbPlan | None:
    lb = session.get(LoadBalancer, lb_id)
    if lb is None:
        return None
    agent = session.get(Agent, lb.agent_id)
    if agent is None:
        return None
    backends = desired_backends(session, lb)
    ka = None
    peer_agents: list[PeerAgent] = []
    zone = session.get(Zone, lb.zone_id) if lb.zone_id is not None else None
    if zone is not None:
        if zone.vip or zone.vip6:
            ensure_zone_vrrp(session, zone)
            peers = []
            peer_agents = []
            for other in session.exec(
                select(LoadBalancer).where(
                    LoadBalancer.zone_id == zone.id, LoadBalancer.enabled == True,  # noqa: E712
                    LoadBalancer.id != lb.id,
                )
            ).all():
                other_agent = session.get(Agent, other.agent_id)
                if other_agent is not None:
                    peers.append(other_agent.address)
                    peer_agents.append(PeerAgent(
                        other_agent.name, other_agent.status == SyncStatus.online, other_agent.info,
                        url=other_agent.url))
            # Encrypted services reach a director only after the staged gate of app.encrypted
            # passed for them (None for every zone nobody configured: the legacy spec and hash).
            try:
                services = encrypted.director_services(session, zone) if lb.mode == LbMode.ipvs else None
                allow = frozenset(sv["kind"] for sv in services or [] if sv["kind"] != "dns")
                ka = keepalived_spec(lb, zone, agent, peers, backends, services, allow)
            except ValueError as exc:
                logger.error("desired director configuration of %s is invalid and was not sent: %s", lb.name, exc)
                return LbPlan(
                    lb_id=lb.id, name=lb.name, agent_url=agent.url, agent_name=agent.name,
                    enabled=lb.enabled, mode=lb.mode, dnsdist=None, keepalived=None, backends=backends,
                    peer_agents=peer_agents, spec_error=str(exc))
    ipvs = lb.mode == LbMode.ipvs
    return LbPlan(
        lb_id=lb.id, name=lb.name, agent_url=agent.url, agent_name=agent.name,
        enabled=lb.enabled, mode=lb.mode,
        dnsdist=None if ipvs else dnsdist_spec(lb, backends, zone),
        keepalived=ka, backends=backends, peer_agents=peer_agents,
    )


async def _fresh_peers(peers: list[PeerAgent]) -> list[PeerAgent]:
    """Read every other director's capabilities from the agent itself, now.

    The recorded info of a poll can be minutes old and can describe a binary that
    has since been replaced. A peer that does not answer is unknown, and an
    unknown director blocks an encrypted spec (fail closed).
    """
    async def one(peer: PeerAgent) -> PeerAgent:
        if not peer.url:
            return PeerAgent(peer.name, False, None, url=peer.url, fresh=False)
        try:
            client = AgentClient(peer.url)
        except Exception:  # noqa: BLE001
            return PeerAgent(peer.name, False, None, url=peer.url, fresh=False)
        try:
            return PeerAgent(peer.name, True, await client.info(), url=peer.url, fresh=True)
        except Exception:  # noqa: BLE001 - unreachable, refused, malformed: all "unknown"
            return PeerAgent(peer.name, False, None, url=peer.url, fresh=False)
        finally:
            await client.aclose()
    return list(await asyncio.gather(*(one(p) for p in peers)))


DESIRED_INVALID = encrypted.DESIRED_INVALID


async def _observe_only(plan: LbPlan) -> LbOutcome:
    """The desired spec is invalid: send nothing, collect what the director actually runs.

    The director keeps its last known good configuration. Its fresh runtime evidence is stored as it
    arrived (nothing is stamped by the manager), the desired side is recorded as failed with the exact
    validation error, and in_sync is False because nothing valid is desired. A collection failure
    leaves the previously stored observation untouched, so no freshness is invented.
    """
    outcome = LbOutcome(lb_id=plan.lb_id, name=plan.name, status=SyncStatus.error, backends=plan.backends,
                        error=DESIRED_INVALID + (plan.spec_error or "invalid"), desired_hash=None, in_sync=False)
    try:
        client = AgentClient(plan.agent_url)
    except Exception as exc:  # noqa: BLE001
        outcome.error += f" (and the director could not be read: PKI error: {exc})"
        return outcome
    try:
        try:
            outcome.keepalived_state = await client.get_role("keepalived")
        except AgentError as exc:
            # not stored: a failed read must not overwrite or refresh the last observation
            outcome.error += f" (the director's state could not be read: {exc})"
        except Exception as exc:  # noqa: BLE001
            outcome.error += f" (the director's state could not be read: {exc})"
    finally:
        await client.aclose()
    return outcome


async def _run_lb_plan(plan: LbPlan) -> LbOutcome:
    if plan.spec_error is not None:
        return await _observe_only(plan)
    outcome = LbOutcome(lb_id=plan.lb_id, name=plan.name, status=SyncStatus.unknown, backends=plan.backends)
    ipvs = plan.mode == LbMode.ipvs
    # What "in sync" is measured against: the dnsdist spec, or in ipvs mode the
    # keepalived spec (which carries the virtual servers).
    outcome.desired_hash = spec_hash(plan.keepalived) if ipvs else spec_hash(plan.dnsdist)
    try:
        client = AgentClient(plan.agent_url)
    except Exception as exc:  # noqa: BLE001
        outcome.status = SyncStatus.error
        outcome.error = f"PKI error: {exc}"
        return outcome
    try:
        info = await client.info()
        desired = (info or {}).get("desired_hashes") or {}
        if plan.dnsdist is not None:
            if desired.get("dnsdist") != outcome.desired_hash:
                await client.put_role("dnsdist", plan.dnsdist)
        elif desired.get("dnsdist"):
            # The zone switched to ipvs: dnsdist must give :53 back.
            await client.put_role("dnsdist", DISABLED_DNSDIST)
        blockers: list[str] = []
        if plan.keepalived is not None:
            # Capability negotiation: a spec feature goes only to agents that list
            # it, and only when every other director could apply it too. Legacy
            # specs need nothing, so this is a no-op for them.
            blockers = [
                f"{plan.agent_name}: does not support {', '.join(missing_capabilities(plan.keepalived, info))}"
            ] if missing_capabilities(plan.keepalived, info) else []
            fresh = needs_fresh_verification(plan.keepalived)
            peers = await _fresh_peers(plan.peer_agents) if fresh else plan.peer_agents
            blockers += zone_blockers(plan.keepalived, peers, require_fresh=fresh)
            ka_hash = spec_hash(plan.keepalived)
            if blockers:
                logger.warning("keepalived spec for %s withheld: %s", plan.name, "; ".join(blockers))
            elif desired.get("keepalived") != ka_hash:
                await client.put_role("keepalived", plan.keepalived)
            try:
                outcome.keepalived_state = await client.get_role("keepalived")
            except AgentError as exc:
                outcome.keepalived_state = {"state": "error", "message": str(exc)}
            lost = capability_loss(plan.keepalived, info, outcome.keepalived_state)
            if lost:
                # Reported, never "fixed" by removing the services: see capability_loss.
                logger.error("%s: %s", plan.name, lost)
                blockers.append(lost)
        elif desired.get("keepalived"):
            # The zone lost its VIP: tell the host to stand down.
            await client.put_role("keepalived", DISABLED_KEEPALIVED)

        if ipvs:
            ks = outcome.keepalived_state or {}
            if plan.keepalived is None:
                outcome.status = SyncStatus.error
                outcome.error = "ipvs mode needs a VIP on the zone"
            else:
                outcome.applied_hash = ks.get("applied_hash")
                state = ks.get("state")
                applied, why_not = services_applied(plan.keepalived, ks)
                outcome.in_sync = (
                    not blockers and applied
                    and outcome.applied_hash == outcome.desired_hash and state in ("ready", "stopped")
                )
                if blockers:
                    outcome.status = SyncStatus.error
                    outcome.error = "not sent, the zone cannot apply it yet: " + "; ".join(blockers)
                elif state == "error":
                    outcome.status = SyncStatus.error
                    outcome.error = f"keepalived role: {ks.get('message') or 'error'}"
                else:
                    outcome.status = SyncStatus.online
                    if not applied and outcome.applied_hash == outcome.desired_hash:
                        outcome.error = f"accepted but not applied: {why_not}"
        else:
            outcome.state = await client.get_role("dnsdist")
            outcome.applied_hash = (outcome.state or {}).get("applied_hash")
            state = (outcome.state or {}).get("state")
            outcome.in_sync = outcome.applied_hash == outcome.desired_hash and state in ("ready", "stopped")
            if state == "error":
                outcome.status = SyncStatus.error
                outcome.error = f"dnsdist role: {(outcome.state or {}).get('message') or 'error'}"
            else:
                outcome.status = SyncStatus.online
    except AgentError as exc:
        outcome.status = SyncStatus.error if exc.status_code else SyncStatus.offline
        outcome.error = str(exc)
    except Exception as exc:  # noqa: BLE001
        logger.exception("load balancer reconcile of %s failed", plan.name)
        outcome.status = SyncStatus.error
        outcome.error = str(exc)
    finally:
        await client.aclose()
    return outcome


def live_backends(dnsdist_state: dict | None, keepalived_state: dict | None, mode: LbMode | None = None) -> list[dict]:
    """The per-backend live rows, normalised to one shape for both modes.

    dnsdist rows are passed through. IPVS rows map packets-in/s to `qps` and
    packets-in to `queries` so the Servers page and the share bar work the
    same way; the connection counters ride along.

    `mode` says which snapshot is current. A balancer switched between modes
    keeps the other mode's last snapshot, which must not be read as live.
    """
    if mode != LbMode.ipvs and dnsdist_state and dnsdist_state.get("backends"):
        return list(dnsdist_state.get("backends") or [])
    ipvs = ((keepalived_state or {}).get("ipvs") or {})
    rows = []
    for b in ipvs.get("backends") or []:
        if not isinstance(b, dict):
            continue
        rows.append({
            "name": b.get("name"), "address": b.get("address"), "state": b.get("state"),
            "drained": bool(b.get("drained")), "qps": b.get("in_pps"), "queries": b.get("in_pkts"),
            "conns": b.get("conns"), "active_conns": b.get("active_conns"),
            "inactive_conns": b.get("inactive_conns"), "weight": b.get("weight"),
        })
    return rows


def _record_lb(outcome: LbOutcome) -> None:
    with Session(engine) as session:
        lb = session.get(LoadBalancer, outcome.lb_id)
        if lb is None:
            return
        lb.status = outcome.status
        lb.last_error = outcome.error
        lb.desired_hash = outcome.desired_hash
        lb.in_sync = outcome.in_sync
        if outcome.applied_hash is not None:
            lb.applied_hash = outcome.applied_hash
        if outcome.state is not None:
            lb.state = outcome.state
        if outcome.keepalived_state is not None:
            lb.keepalived_state = outcome.keepalived_state
        if outcome.status == SyncStatus.online:
            lb.last_synced = _now()
        session.add(lb)

        live = {b.get("name"): b for b in live_backends(outcome.state, outcome.keepalived_state, lb.mode) if isinstance(b, dict)}
        for target in outcome.backends:
            server = session.get(Server, target.server_id)
            if server is None:
                continue
            entry = live.get(target.name)
            view = {
                "id": lb.id, "name": lb.name, "mode": lb.mode.value,
                "state": (entry or {}).get("state") if entry else None,
                "drained": bool((entry or {}).get("drained")) if entry else False,
                "qps": (entry or {}).get("qps") if entry else None,
                "enabled": target.enabled,
            }
            balancers = [b for b in ((server.lb_state or {}).get("balancers") or []) if b.get("id") != lb.id]
            balancers.append(view)
            server.lb_state = {
                "up": sum(1 for b in balancers if b.get("state") == "up" and not b.get("drained")),
                "down": sum(1 for b in balancers if b.get("state") == "down"),
                "drained": sum(1 for b in balancers if b.get("drained")),
                "qps": sum(float(b.get("qps") or 0) for b in balancers),
                "balancers": balancers,
            }
            session.add(server)
        session.commit()


async def reconcile_load_balancer(lb_id: int) -> LbOutcome | None:
    plan = await asyncio.to_thread(lambda: _plan_in_session(_lb_plan, lb_id))
    if plan is None:
        return None
    outcome = await _run_lb_plan(plan)
    await asyncio.to_thread(_record_lb, outcome)
    return outcome


def load_balancer_ids(*, zone_id: int | None = None) -> list[int]:
    with Session(engine) as session:
        stmt = select(LoadBalancer.id)
        if zone_id is not None:
            stmt = stmt.where(LoadBalancer.zone_id == zone_id)
        return list(session.exec(stmt).all())


async def reconcile_hosts(*, limit: int) -> tuple[list[AgentOutcome], list[LbOutcome]]:
    """Agents first (so a freshly ready AdGuard can be synced in the same cycle),
    balancers after the servers (so a new server is already in the pool)."""
    semaphore = asyncio.Semaphore(max(1, limit))

    async def _guard(coro):
        async with semaphore:
            return await coro

    ids = await asyncio.to_thread(agent_ids)
    agent_results = await asyncio.gather(*(_guard(reconcile_agent(i)) for i in ids), return_exceptions=True)
    agents = [r for r in agent_results if isinstance(r, AgentOutcome)]
    for r in agent_results:
        if isinstance(r, BaseException):
            logger.exception("agent reconcile task raised", exc_info=r)
    return agents, []


async def reconcile_balancers(*, limit: int) -> list[LbOutcome]:
    semaphore = asyncio.Semaphore(max(1, limit))

    async def _guard(coro):
        async with semaphore:
            return await coro

    ids = await asyncio.to_thread(load_balancer_ids)
    results = await asyncio.gather(*(_guard(reconcile_load_balancer(i)) for i in ids), return_exceptions=True)
    out = [r for r in results if isinstance(r, LbOutcome)]
    for r in results:
        if isinstance(r, BaseException):
            logger.exception("load balancer reconcile task raised", exc_info=r)
    return out
