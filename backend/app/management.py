"""Managed AdGuard Home administration access (R6.2.4).

Two independent switches, both OFF by default and never inferred from anything else:

* per backend  "Expose AdGuard Home on LAN":  the agent's access-controlled forwarder listens on the backend's own
  LAN addresses (IPv4 and IPv6) on a chosen port and forwards to AdGuard Home on loopback;
* per zone     "Expose AdGuard Home through VIP": the zone's directors listen on the VIP addresses on a chosen port
  and forward to ONE explicitly selected backend, over a separate internal listener that trusts only the
  directors' own addresses.

The VIP path never enters IPVS, the DoH gateway or any client-facing DNS listener, so a management change or
failure cannot remove a DNS virtual service. The existing ``expose_web_ui`` setting is untouched and still means
what it meant; it cannot be combined with DoH on a backend (the agent refuses a non-loopback web bind there), which
is the reason this managed path exists.

Everything here is pure data plumbing: it builds the desired ``admin_access`` spec of each agent, validates
operator input, and renders what is actually reported. It never touches a host.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone

from sqlmodel import Session, select

from .hosts import backend_address6, zone_vip6_address, zone_vip_address
from .models import Agent, EncryptedZoneConfig, LoadBalancer, Server, SyncStatus, Zone

CAPABILITY = "admin-access.v1"
CAPABILITY_V2 = "admin-access.v2"  # https identities, the mutual-TLS hop and the redirect listener (R6.2.6)
MIN_PORT = 1024
# Ports that can never carry administration (kept in step with the agent's own list).
RESERVED = {22: "SSH", 53: "DNS", 80: "HTTP", 443: "DoH/HTTPS", 784: "DoQ", 853: "DoT/DoQ",
            3000: "AdGuard Home's own interface (loopback only)", 5443: "DoH/DoQ (AdGuard Home)",
            8053: "DNS (alternative)", 8443: "the agent API", 8853: "DoQ (alternative)"}
MAX_AGE_SECONDS = 180  # the same freshness rule as the runtime evidence: older is "unknown"


class ManagementError(ValueError):
    pass


# --------------------------------------------------------------------------- helpers

def parse_trusted(values) -> list[str]:
    """Normalize operator input to canonical CIDRs. Refuses anything that would allow every address."""
    out: list[str] = []
    for raw in values or []:
        text = str(raw).strip()
        if not text:
            continue
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise ManagementError(f"'{text}' is not an IP network (use a CIDR such as 10.0.1.0/24)") from exc
        if net.prefixlen == 0:
            raise ManagementError(f"'{text}' would allow every address; list the actual management networks")
        c = str(net)
        if c not in out:
            out.append(c)
    return out


def _fam(cidrs: list[str], version: int) -> list[str]:
    return [c for c in cidrs if ipaddress.ip_network(c).version == version]


def _strip(addr: str | None) -> str:
    return (addr or "").split("/", 1)[0].strip()


def _ip(addr: str) -> ipaddress._BaseAddress | None:
    try:
        return ipaddress.ip_address(addr)
    except ValueError:
        return None


def agent_v4(agent: Agent | None) -> str:
    a = _ip(_strip(agent.address)) if agent else None
    return str(a) if a is not None and a.version == 4 else ""


def _agent_has_capability(agent: Agent | None) -> bool:
    caps = ((agent.info or {}).get("capabilities") or []) if agent else []
    return CAPABILITY in caps


def agent_has_v2(agent: Agent | None) -> bool:
    return CAPABILITY_V2 in (((agent.info or {}).get("capabilities") or []) if agent else [])


def spec_needs_v2(spec: dict | None) -> bool:
    """A specification needs the v2 agent when it asks for anything the v1 agent cannot do safely."""
    for lis in (spec or {}).get("listeners") or []:
        if (lis.get("cert") or lis.get("redirect_to") or lis.get("upstream_mtls") or lis.get("hop_clients")
                or lis.get("kind") == "redirect" or lis.get("scheme") == "https"):
            return True
    return False


def _url(scheme: str, host: str, port: int) -> str:
    return f"{scheme}://[{host}]:{port}" if ":" in host else f"{scheme}://{host}:{port}"


# --------------------------------------------------------------------------- selection

def zone_backends(session: Session, zone: Zone) -> list[Server]:
    return list(session.exec(select(Server).where(Server.zone_id == zone.id, Server.agent_id != None).order_by(Server.id)).all())  # noqa: E711


def _backend_usable(session: Session, s: Server) -> bool:
    agent = session.get(Agent, s.agent_id) if s.agent_id else None
    return bool(s.enabled and agent is not None and agent.status == SyncStatus.online)


def effective_backend(session: Session, zone: Zone) -> tuple[Server | None, str]:
    """The backend the VIP management targets now, and why.

    The operator's selection is explicit. Failover is controlled: it only happens when the operator enabled it
    for the zone, only to the next enabled online backend (by id), and it is always reported. Without it the VIP
    stays pointed at the selected backend even while that is down (the page says so), never at a surprise.
    """
    backends = zone_backends(session, zone)
    sel = next((s for s in backends if s.id == zone.mgmt_vip_server_id), None)
    if sel is None:
        return None, "no backend selected"
    if _backend_usable(session, sel) or not zone.mgmt_vip_failover:
        return sel, "selected"
    for s in backends:
        if s.id != sel.id and _backend_usable(session, s):
            return s, f"failed over from {sel.name}"
    return sel, "selected (no other backend is available)"


def director_sources(session: Session, zone: Zone) -> list[tuple[str, str]]:
    """(name, IPv4 address) of the zone's enabled directors: the addresses the selected backend trusts."""
    out = []
    for lb in session.exec(select(LoadBalancer).where(LoadBalancer.zone_id == zone.id, LoadBalancer.enabled == True)).all():  # noqa: E712
        agent = session.get(Agent, lb.agent_id)
        v4 = agent_v4(agent)
        if v4:
            out.append((lb.name, v4))
    return out


# --------------------------------------------------------------------------- validation

def _used_ports(session: Session, agent: Agent, *, skip_server: int | None = None) -> dict[int, str]:
    """Ports already used on one host: other servers' web/DNS/exposure ports, balancers, encrypted DNS, the agent."""
    used: dict[int, str] = {int(agent.port or 8443): "the agent API"}
    for s in session.exec(select(Server).where(Server.agent_id == agent.id)).all():
        if s.id == skip_server:
            continue
        used[int(s.web_port or 3000)] = f"AdGuard Home web port of {s.name}"
        used[int(s.dns_port or 53)] = f"DNS port of {s.name}"
        if s.mgmt_lan_enabled and s.mgmt_lan_port:
            used[int(s.mgmt_lan_port)] = f"management port of {s.name}"
    for lb in session.exec(select(LoadBalancer).where(LoadBalancer.agent_id == agent.id)).all():
        for la in lb.listen_addresses or []:
            try:
                used[int(str(la).rsplit(":", 1)[1])] = f"balancer {lb.name} listener"
            except (IndexError, ValueError):
                pass
    return used


def validate_port(port, *, what: str) -> int:
    if isinstance(port, int) and not isinstance(port, bool) and port in RESERVED:
        raise ManagementError(f"{what}: port {port} is reserved for {RESERVED[port]}")
    if not isinstance(port, int) or isinstance(port, bool) or port < MIN_PORT or port > 65535:
        raise ManagementError(f"{what}: choose a port between {MIN_PORT} and 65535")
    return port


def _encrypted_ports(session: Session, zone_id: int | None) -> dict[int, str]:
    out: dict[int, str] = {}
    if zone_id is None:
        return out
    defaults = {"dot": 853, "doh": 443, "doq": 853}
    for c in session.exec(select(EncryptedZoneConfig).where(EncryptedZoneConfig.zone_id == zone_id)).all():
        out[int(c.port or defaults.get(c.protocol, 0))] = f"{c.protocol.upper()} of this zone"
    return out


def validate_server(session: Session, s: Server, *, enabled: bool, port, scheme: str, trusted) -> tuple[int | None, str, list[str]]:
    scheme = (scheme or "http").lower()
    if scheme not in ("http", "https"):
        raise ManagementError("scheme must be http or https")
    nets = parse_trusted(trusted)
    if not enabled:
        return (port if isinstance(port, int) else s.mgmt_lan_port), scheme, nets
    if s.agent_id is None:
        raise ManagementError("this server is not managed by an agent; it has no LAN listener to configure")
    agent = session.get(Agent, s.agent_id)
    p = validate_port(port, what="Management port")
    if not nets:
        raise ManagementError("Add at least one trusted network: administration is never open to everyone")
    clash = {**_used_ports(session, agent, skip_server=s.id), **_encrypted_ports(session, s.zone_id)}
    if p in clash:
        raise ManagementError(f"Management port {p} is already used by {clash[p]} on this host")
    if s.expose_web_ui and p == int(s.web_port or 3000):
        raise ManagementError(f"Port {p} is where the existing 'publish the web UI' setting listens on this host")
    zone = session.get(Zone, s.zone_id) if s.zone_id else None
    if zone is not None and zone.mgmt_vip_enabled and zone.mgmt_hop_port == p and (effective_backend(session, zone)[0] or Server()).id == s.id:
        raise ManagementError(f"Port {p} is the internal VIP-management port of this zone; use a different one")
    return p, scheme, nets


def validate_zone(session: Session, zone: Zone, *, enabled: bool, port, hop_port, server_id, trusted) -> tuple[int | None, int | None, int | None, list[str]]:
    nets = parse_trusted(trusted)
    if not enabled:
        return (port if isinstance(port, int) else zone.mgmt_vip_port), (hop_port if isinstance(hop_port, int) else zone.mgmt_hop_port), server_id, nets
    if not (zone.vip or zone.vip6):
        raise ManagementError("This zone has no VIP")
    p = validate_port(port, what="VIP management port")
    h = validate_port(hop_port, what="Internal backend port")
    if p == h:
        raise ManagementError("The VIP port and the internal backend port must differ")
    if not nets:
        raise ManagementError("Add at least one trusted network: administration is never open to everyone")
    backends = zone_backends(session, zone)
    sel = next((s for s in backends if s.id == server_id), None)
    if sel is None:
        raise ManagementError("Select the backend that VIP management targets")
    clash = _encrypted_ports(session, zone.id)
    if p in clash:
        raise ManagementError(f"VIP port {p} is used by {clash[p]}")
    for s in backends:
        agent = session.get(Agent, s.agent_id)
        used = _used_ports(session, agent)
        if h in used:  # any backend may become the target (failover), so each must have the port free
            raise ManagementError(f"Internal backend port {h} is already used by {used[h]} on {s.name}")
    for lb in session.exec(select(LoadBalancer).where(LoadBalancer.zone_id == zone.id)).all():
        agent = session.get(Agent, lb.agent_id)
        used = _used_ports(session, agent)
        if p in used:
            raise ManagementError(f"VIP port {p} is already used by {used[p]} on director {lb.name}")
    if not director_sources(session, zone):
        raise ManagementError("The zone has no enabled director with an IPv4 address to forward from")
    if not agent_v4(session.get(Agent, sel.agent_id)):
        raise ManagementError(f"{sel.name} has no IPv4 address for the internal hop")
    return p, h, sel.id, nets


def _redirect_checks(session: Session, agents: list[Agent], main_port: int | None, redirect_port, *, what: str,
                     skip_server: int | None = None, extra_used: dict[int, str] | None = None) -> int | None:
    if redirect_port in (None, ""):
        return None
    p = validate_port(redirect_port, what=what)
    if main_port is not None and p == main_port:
        raise ManagementError(f"{what} must differ from the HTTPS port")
    for agent in agents:
        used = {**_used_ports(session, agent, skip_server=skip_server), **(extra_used or {})}
        if p in used:
            raise ManagementError(f"{what} {p} is already used by {used[p]} on this host")
    return p


def validate_server_extras(session: Session, s: Server, *, enabled: bool, scheme: str, redirect_port, port) -> int | None:
    """The R6.2.6 settings of a backend's LAN listeners. Never downgrades https, and never redirects to nothing."""
    scheme = (scheme or "http").lower()
    if (s.mgmt_lan_scheme or "http") == "https" and scheme != "https" and s.mgmt_lan_enabled:
        raise ManagementError("HTTPS cannot be turned back into plain HTTP while LAN management is on: turn management off first")
    if redirect_port in (None, ""):
        return None
    if scheme != "https":
        raise ManagementError("The HTTP-to-HTTPS redirect needs the HTTPS scheme")
    if not enabled:
        return int(redirect_port) if isinstance(redirect_port, int) else None
    agent = session.get(Agent, s.agent_id)
    p = _redirect_checks(session, [agent], port, redirect_port, what="Redirect port", skip_server=s.id)
    if p is not None and p == int(s.web_port or 3000):
        raise ManagementError(f"Redirect port {p} is AdGuard Home's own port on this host")
    return p


def validate_zone_extras(session: Session, zone: Zone, *, enabled: bool, scheme: str, hop_secure: bool, redirect_port, port, hop_port) -> tuple[str, bool, int | None]:
    scheme = (scheme or "http").lower()
    if scheme not in ("http", "https"):
        raise ManagementError("scheme must be http or https")
    if zone.mgmt_vip_enabled and zone.mgmt_hop_secure and not hop_secure:
        raise ManagementError("The authenticated internal transport cannot be turned off while VIP management is on: turn VIP management off first")
    if zone.mgmt_vip_enabled and (zone.mgmt_vip_scheme or "http") == "https" and scheme != "https":
        raise ManagementError("HTTPS cannot be turned back into plain HTTP while VIP management is on: turn VIP management off first")
    if scheme == "https" and not hop_secure:
        raise ManagementError("HTTPS on the VIP needs the authenticated internal transport: the director-to-backend hop is never left in plaintext behind HTTPS")
    if redirect_port in (None, ""):
        return scheme, bool(hop_secure), None
    if scheme != "https":
        raise ManagementError("The HTTP-to-HTTPS redirect needs the HTTPS scheme")
    if not enabled:
        return scheme, bool(hop_secure), int(redirect_port) if isinstance(redirect_port, int) else None
    agents = []
    for lb in session.exec(select(LoadBalancer).where(LoadBalancer.zone_id == zone.id)).all():
        a = session.get(Agent, lb.agent_id)
        if a is not None:
            agents.append(a)
    p = _redirect_checks(session, agents, port, redirect_port, what="Redirect port",
                         extra_used=_encrypted_ports(session, zone.id))
    if p is not None and hop_port is not None and p == hop_port:
        raise ManagementError("The redirect port must differ from the internal backend port")
    return scheme, bool(hop_secure), p


# --------------------------------------------------------------------------- authorized identities

def _zone_secure_backends(session: Session, zone: Zone) -> list[Server]:
    """The backends that may be the VIP target of a zone with the secure hop: the selected one, or all when failover is on."""
    if not (zone.mgmt_vip_enabled and zone.mgmt_hop_secure):
        return []
    backends = [s for s in zone_backends(session, zone) if s.enabled]
    if zone.mgmt_vip_failover:
        return backends
    eff, _ = effective_backend(session, zone)
    return [eff] if eff is not None else []


def wanted_identities(session: Session, agent: Agent):
    """What THIS agent may be named in each management certificate purpose: derived from the records, never from a request."""
    from .mgmt_pki import HOP_CLIENT, HOP_SERVER, SERVER, Names, backend_uri, director_uri
    ips: set[str] = set()
    for s in session.exec(select(Server).where(Server.agent_id == agent.id)).all():
        zone = session.get(Zone, s.zone_id) if s.zone_id else None
        if s.enabled and s.mgmt_lan_enabled and s.mgmt_lan_port and (s.mgmt_lan_scheme or "http") == "https":
            nets = list(s.mgmt_lan_trusted or [])
            for ver, bind in ((4, agent_v4(agent)), (6, backend_address6(s, agent, zone))):
                if bind and _fam(nets, ver):
                    ips.add(bind)
    hop_ips: set[str] = set()
    hop_uris: set[str] = set()
    client_uris: set[str] = set()
    for zone in session.exec(select(Zone).where(Zone.mgmt_vip_enabled == True)).all():  # noqa: E712
        if (zone.mgmt_vip_scheme or "http") == "https":
            for lb in session.exec(select(LoadBalancer).where(LoadBalancer.zone_id == zone.id, LoadBalancer.agent_id == agent.id, LoadBalancer.enabled == True)).all():  # noqa: E712
                for ver, vip in ((4, zone_vip_address(zone)), (6, zone_vip6_address(zone))):
                    if vip and _fam(list(zone.mgmt_vip_trusted or []), ver):
                        ips.add(vip)
        if zone.mgmt_hop_secure:
            for lb in session.exec(select(LoadBalancer).where(LoadBalancer.zone_id == zone.id, LoadBalancer.agent_id == agent.id, LoadBalancer.enabled == True)).all():  # noqa: E712
                client_uris.add(director_uri(zone.id, agent.id))
            if any(b.agent_id == agent.id for b in _zone_secure_backends(session, zone)) and agent_v4(agent):
                hop_ips.add(agent_v4(agent))
                hop_uris.add(backend_uri(agent.id))
    out = {}
    if ips:
        out[SERVER] = Names(tuple(sorted(ips)))
    if hop_ips:
        out[HOP_SERVER] = Names(tuple(sorted(hop_ips)), tuple(sorted(hop_uris)))
    if client_uris:
        out[HOP_CLIENT] = Names((), tuple(sorted(client_uris)))
    return out


# --------------------------------------------------------------------------- desired state

def agent_spec(session: Session, agent: Agent) -> dict | None:
    """The admin_access spec of one host: the union of its backend listeners and its director VIP listeners.

    None means this manager asks for no management listener on the host (the caller stands down a role the
    agent still holds). A host that is both backend and director gets one spec with both sets.
    """
    listeners: list[dict] = []
    for s in session.exec(select(Server).where(Server.agent_id == agent.id)).all():
        zone = session.get(Zone, s.zone_id) if s.zone_id else None
        v4 = agent_v4(agent)
        v6 = backend_address6(s, agent, zone)
        if s.enabled and s.mgmt_lan_enabled and s.mgmt_lan_port:
            nets = list(s.mgmt_lan_trusted or [])
            for ver, bind, name in ((4, v4, "lan-v4"), (6, v6, "lan-v6")):
                n = _fam(nets, ver)
                if bind and n:
                    lan = {"name": name, "kind": "direct", "bind": bind, "port": int(s.mgmt_lan_port),
                           "scheme": s.mgmt_lan_scheme or "http", "trusted": n, "upstream": f"127.0.0.1:{int(s.web_port or 3000)}"}
                    if lan["scheme"] == "https":
                        lan["cert"] = "management"
                    listeners.append(lan)
                    if lan["scheme"] == "https" and s.mgmt_lan_redirect_port:
                        listeners.append({"name": f"{name}-redirect", "kind": "redirect", "bind": bind, "port": int(s.mgmt_lan_redirect_port),
                                          "scheme": "http", "trusted": n, "redirect_to": name})
        if zone is not None and zone.mgmt_vip_enabled and zone.mgmt_hop_port and v4:
            eff, _why = effective_backend(session, zone)
            if eff is not None and eff.id == s.id:
                srcs = [f"{a}/32" for _n, a in director_sources(session, zone)]
                if srcs and zone.mgmt_hop_secure:
                    from .mgmt_pki import director_uri
                    clients = sorted({director_uri(zone.id, lb.agent_id) for lb in session.exec(select(LoadBalancer).where(
                        LoadBalancer.zone_id == zone.id, LoadBalancer.enabled == True)).all()})  # noqa: E712
                    listeners.append({"name": "hop-v4", "kind": "direct", "bind": v4, "port": int(zone.mgmt_hop_port), "scheme": "https",
                                      "cert": "hop", "hop_clients": clients, "trusted": srcs, "upstream": f"127.0.0.1:{int(s.web_port or 3000)}"})
                elif srcs:
                    listeners.append({"name": "hop-v4", "kind": "direct", "bind": v4, "port": int(zone.mgmt_hop_port), "scheme": "http",
                                      "trusted": srcs, "upstream": f"127.0.0.1:{int(s.web_port or 3000)}"})
    for lb in session.exec(select(LoadBalancer).where(LoadBalancer.agent_id == agent.id, LoadBalancer.enabled == True)).all():  # noqa: E712
        zone = session.get(Zone, lb.zone_id) if lb.zone_id else None
        if zone is None or not zone.mgmt_vip_enabled or not zone.mgmt_vip_port or not zone.mgmt_hop_port:
            continue
        eff, _why = effective_backend(session, zone)
        src = agent_v4(agent)
        backend_ip = agent_v4(session.get(Agent, eff.agent_id)) if eff is not None else ""
        if not (src and backend_ip):
            continue
        nets = list(zone.mgmt_vip_trusted or [])
        for ver, vip, name in ((4, zone_vip_address(zone), "vip-v4"), (6, zone_vip6_address(zone), "vip-v6")):
            n = _fam(nets, ver)
            if vip and n:
                scheme = zone.mgmt_vip_scheme or "http"
                v = {"name": name, "kind": "vip", "bind": vip, "port": int(zone.mgmt_vip_port), "scheme": scheme, "trusted": n,
                     "upstream": f"{backend_ip}:{int(zone.mgmt_hop_port)}", "upstream_source": src}
                if scheme == "https":
                    v["cert"] = "management"
                if zone.mgmt_hop_secure and eff is not None:
                    from .mgmt_pki import backend_uri
                    v.update({"upstream_scheme": "https", "upstream_tls_name": backend_ip, "upstream_mtls": True,
                              "upstream_identity": backend_uri(eff.agent_id)})
                listeners.append(v)
                if scheme == "https" and zone.mgmt_vip_redirect_port:
                    listeners.append({"name": f"{name}-redirect", "kind": "redirect", "bind": vip, "port": int(zone.mgmt_vip_redirect_port),
                                      "scheme": "http", "trusted": n, "redirect_to": name})
    if not listeners:
        return None
    seen: set[str] = set()
    uniq = []
    for lis in listeners:  # one name once (a host that directs two zones keeps the first; names are per role)
        if lis["name"] in seen:
            lis["name"] = f"{lis['name']}-{len(seen)}"
        seen.add(lis["name"])
        uniq.append(lis)
    return {"enabled": True, "listeners": uniq}


DISABLED = {"enabled": False, "listeners": []}


# --------------------------------------------------------------------------- reported state

def observed(agent: Agent | None, now: datetime | None = None) -> dict:
    """What the agent reported, with its age. Missing or stale evidence is unknown, never ready."""
    st = (agent.admin_state or {}) if agent else {}
    body = st.get("status") if isinstance(st, dict) else None
    at = st.get("collected_at") if isinstance(st, dict) else None
    age = None
    if at:
        try:
            t = datetime.fromisoformat(at)
            age = max(0, int(((now or datetime.now(timezone.utc)) - t).total_seconds()))
        except ValueError:
            age = None
    return {"status": body, "collected_at": at, "age_seconds": age, "stale": age is None or age > MAX_AGE_SECONDS}


def _listener(obs: dict, name: str) -> dict | None:
    for lis in ((obs.get("status") or {}).get("listeners") or []):
        if lis.get("name") == name:
            return lis
    return None


def _state_of(obs: dict, want: dict | None, agent: Agent | None, names: list[str]) -> tuple[str, str | None]:
    """ready | pending | blocked | failed | unknown, with the exact reason."""
    if agent is None:
        return "unknown", "no agent"
    if not _agent_has_capability(agent):
        return "blocked", "The agent on this host is too old for management access: update it first."
    if want and spec_needs_v2({"listeners": [want[n] for n in names if n in want]}) and not agent_has_v2(agent):
        return "blocked", ("This agent does not support managed HTTPS and the authenticated internal transport (admin-access.v2): "
                           "update it first. Nothing is downgraded to plaintext meanwhile.")
    if obs["status"] is None or obs["stale"]:
        return "unknown", "no fresh report from the agent" if obs["status"] is not None else "the agent has not reported management access yet"
    if want is None:
        return "off", None
    bad = [lis for lis in ((obs["status"] or {}).get("listeners") or []) if lis.get("state") == "failed" and lis.get("name") in names]
    if bad:
        return "failed", bad[0].get("error") or "listener failed"
    msg = (obs["status"] or {}).get("message")
    st = (obs["status"] or {}).get("state")
    for n in names:
        lis = _listener(obs, n)
        if lis is None:
            return ("failed", msg) if st == "error" and msg else ("pending", "waiting for the agent to apply it")
        if lis.get("upstream_reachable") is False:
            return "failed", "AdGuard Home does not answer on its internal address"
        w = (want or {}).get(n) or {}
        # R6.2.6: HTTPS and the authenticated hop are never Ready on the strength of the specification: the host must report
        # the identity it actually serves, that it names the listener's own address, and a real handshake with the backend.
        if w.get("scheme") == "https":
            tls = lis.get("tls") or {}
            if not tls:
                return "pending", "waiting for the agent to report the certificate it serves"
            if tls.get("state") not in ("ok", "expiring"):
                return "failed", tls.get("error") or f"the certificate is {tls.get('state') or 'missing'}"
            if not tls.get("covers_bind"):
                return "failed", "the served certificate does not name this listener's address"
        if w.get("upstream_mtls"):
            ut = lis.get("upstream_tls") or {}
            if not ut:
                return "pending", "waiting for evidence of the authenticated handshake with the backend"
            if ut.get("state") != "verified":
                return "failed", "the authenticated connection to the backend failed: " + (ut.get("error") or "unverified")
        if w.get("cert") == "hop":
            mt = lis.get("mtls") or {}
            if not mt.get("client_required"):
                return "failed", "the internal listener does not require a client certificate"
    return "ready", None


def _redirect_view(want: dict, obs: dict, names: list[str]) -> dict:
    out = []
    for n in names:
        r = want.get(f"{n}-redirect")
        if r is None:
            continue
        actual = _listener(obs, r["name"])
        out.append({"name": r["name"], "port": r["port"], "target": r["redirect_to"],
                    "listening": bool(actual and actual.get("state") == "listening" and not obs["stale"])})
    return {"enabled": bool(out), "listeners": out}


def identity_view(agent: Agent | None, purpose: str, binds: list[str], obs: dict) -> dict | None:
    """The certificate this host actually reports for a purpose, and which wanted addresses it names (IPv4/IPv6 coverage)."""
    held = {i.get("purpose"): i for i in (((obs.get("status") or {}).get("identities")) or [])}.get(purpose)
    if held is None:
        return {"state": "none", "names": [], "coverage": [{"address": b, "covered": False} for b in binds]} if binds else None
    names = [str(n) for n in held.get("names") or []]
    return {"state": held.get("state"), "names": names, "not_after": held.get("not_after"), "days_left": held.get("days_left"),
            "fingerprint": held.get("fingerprint"), "ca_fingerprint": held.get("ca_fingerprint"),
            "last_known_good": bool(held.get("last_known_good")),
            "coverage": [{"address": b, "family": 6 if ":" in b else 4, "covered": _covers(names, b)} for b in binds]}


def _covers(names: list[str], addr: str) -> bool:
    a = _ip(addr)
    return any(n == addr or (a is not None and _ip(n) == a) for n in names)


def server_view(session: Session, s: Server, now: datetime | None = None) -> dict:
    agent = session.get(Agent, s.agent_id) if s.agent_id else None
    obs = observed(agent, now)
    names = ["lan-v4", "lan-v6"]
    want_listeners = {lis["name"]: lis for lis in ((agent_spec(session, agent) or {}).get("listeners") or [])} if agent else {}
    wanted = [n for n in names if n in want_listeners]
    state, reason = ("off", None) if not s.mgmt_lan_enabled else _state_of(obs, want_listeners or None, agent, wanted or ["lan-v4"])
    scheme = s.mgmt_lan_scheme or "http"
    endpoints = []
    if s.mgmt_lan_enabled and s.mgmt_lan_port:
        for n in wanted:
            lis = want_listeners[n]
            actual = _listener(obs, n)
            endpoints.append({"family": 6 if ":" in lis["bind"] else 4, "url": _url(scheme, lis["bind"], int(s.mgmt_lan_port)),
                              "listening": bool(actual and actual.get("state") == "listening" and not obs["stale"])})
    return {"server_id": s.id, "name": s.name, "enabled": bool(s.mgmt_lan_enabled), "port": s.mgmt_lan_port, "scheme": scheme,
            "redirect_port": s.mgmt_lan_redirect_port, "redirect": _redirect_view(want_listeners, obs, wanted),
            "identity": identity_view(agent, "server", [want_listeners[n]["bind"] for n in wanted], obs),
            "agent_supports_https": agent_has_v2(agent),
            "trusted": list(s.mgmt_lan_trusted or []), "state": state, "reason": reason, "endpoints": endpoints,
            "agent_capable": _agent_has_capability(agent), "legacy_web_ui_published": bool(s.expose_web_ui),
            "observed": {"collected_at": obs["collected_at"], "age_seconds": obs["age_seconds"], "stale": obs["stale"]}}


def zone_view(session: Session, zone: Zone, now: datetime | None = None) -> dict:
    eff, why = effective_backend(session, zone)
    directors = []
    state, reason = "off", None
    if zone.mgmt_vip_enabled:
        state, reason = "pending", None
        names_seen = []
        for lb in session.exec(select(LoadBalancer).where(LoadBalancer.zone_id == zone.id, LoadBalancer.enabled == True)).all():  # noqa: E712
            agent = session.get(Agent, lb.agent_id)
            obs = observed(agent, now)
            want = {lis["name"]: lis for lis in ((agent_spec(session, agent) or {}).get("listeners") or [])} if agent else {}
            wanted = [n for n in ("vip-v4", "vip-v6") if n in want]
            st, rs = _state_of(obs, want or None, agent, wanted or ["vip-v4"])
            if not wanted and st not in ("blocked", "unknown"):
                st, rs = "blocked", "no VIP listener can be built (check the VIPs, trusted networks and the selected backend)"
            vips = [want[n]["bind"] for n in wanted]
            directors.append({"name": lb.name, "state": st, "reason": rs, "stale": obs["stale"],
                              "identity": identity_view(agent, "server", vips, obs) if (zone.mgmt_vip_scheme or "http") == "https" else None,
                              "redirect": _redirect_view(want, obs, wanted) if zone.mgmt_vip_redirect_port else {"enabled": False, "listeners": []},
                              "agent_supports_https": agent_has_v2(agent)})
            names_seen.append(st)
        be_view = server_hop_state(session, zone, eff, now) if eff is not None else ("blocked", "no backend selected")
        sts = names_seen + [be_view[0]]
        for bad in ("failed", "blocked", "unknown", "pending"):
            if bad in sts:
                state = bad
                reason = next((d["reason"] for d in directors if d["state"] == bad and d["reason"]), None) or (be_view[1] if be_view[0] == bad else None)
                break
        else:
            state = "ready"
    endpoints = []
    if zone.mgmt_vip_enabled and zone.mgmt_vip_port:
        for ver, vip in ((4, zone_vip_address(zone)), (6, zone_vip6_address(zone))):
            if vip and _fam(list(zone.mgmt_vip_trusted or []), ver):
                endpoints.append({"family": ver, "url": _url(zone.mgmt_vip_scheme or "http", vip, int(zone.mgmt_vip_port))})
    scheme = zone.mgmt_vip_scheme or "http"
    transport = _transport_view(session, zone, eff, now)
    return {"zone_id": zone.id, "enabled": bool(zone.mgmt_vip_enabled), "port": zone.mgmt_vip_port, "hop_port": zone.mgmt_hop_port,
            "selected_server_id": zone.mgmt_vip_server_id, "failover": bool(zone.mgmt_vip_failover),
            "redirect_port": zone.mgmt_vip_redirect_port, "hop_secure": bool(zone.mgmt_hop_secure), "transport": transport,
            "trusted": list(zone.mgmt_vip_trusted or []), "scheme": scheme,
            "target": {"server_id": eff.id, "name": eff.name, "why": why} if eff is not None else None,
            "state": state, "reason": reason, "endpoints": endpoints, "directors": directors,
            "notes": ["Sessions do not move between backends: if the target changes you sign in again.",
                      "A change made through the VIP applies to the target backend only, unless this zone's settings sync copies it."]}


def _transport_view(session: Session, zone: Zone, eff: Server | None, now) -> dict:
    """The internal director-to-backend transport: what is wanted and what each end actually reports."""
    if not zone.mgmt_hop_secure:
        return {"mode": "plaintext", "state": "off", "authenticated": False, "encrypted": False,
                "reason": "The internal hop is plain HTTP, restricted to the directors' addresses." if zone.mgmt_vip_enabled else None, "directors": []}
    out = {"mode": "mutual-tls", "state": "pending", "authenticated": False, "encrypted": False, "reason": None, "directors": [],
           "backend": None}
    if not zone.mgmt_vip_enabled:
        out["state"] = "off"
        return out
    verified = []
    for lb in session.exec(select(LoadBalancer).where(LoadBalancer.zone_id == zone.id, LoadBalancer.enabled == True)).all():  # noqa: E712
        agent = session.get(Agent, lb.agent_id)
        obs = observed(agent, now)
        ut = None
        for lis in ((obs.get("status") or {}).get("listeners") or []):
            if lis.get("kind") == "vip" and lis.get("upstream_tls"):
                ut = lis["upstream_tls"]
                break
        hold = identity_view(agent, "hop-client", [], obs)
        st = "unknown" if obs["stale"] else ("verified" if ut and ut.get("state") == "verified" else ("failed" if ut else "pending"))
        out["directors"].append({"name": lb.name, "state": st, "error": (ut or {}).get("error"), "backend_identity": (ut or {}).get("identity"),
                                 "identity": hold, "stale": obs["stale"]})
        verified.append(st)
    if eff is not None:
        be_agent = session.get(Agent, eff.agent_id)
        be_obs = observed(be_agent, now)
        hop = next((x for x in ((be_obs.get("status") or {}).get("listeners") or []) if x.get("name") == "hop-v4"), None)
        out["backend"] = {"name": eff.name, "identity": identity_view(be_agent, "hop-server", [agent_v4(be_agent)], be_obs),
                          "requires_client_certificate": bool(((hop or {}).get("mtls") or {}).get("client_required")),
                          "allowed_directors": ((hop or {}).get("mtls") or {}).get("allowed_identities"), "stale": be_obs["stale"],
                          "agent_supports_hop": agent_has_v2(be_agent)}
    if verified and all(v == "verified" for v in verified) and out.get("backend") and out["backend"]["requires_client_certificate"] and not out["backend"]["stale"]:
        out.update(state="ready", authenticated=True, encrypted=True)
    elif "failed" in verified:
        out.update(state="failed", reason=next((d["error"] for d in out["directors"] if d["state"] == "failed" and d["error"]), "the authenticated connection failed"))
    elif "unknown" in verified:
        out.update(state="unknown", reason="no fresh report from a director")
    return out


def server_hop_state(session: Session, zone: Zone, eff: Server, now: datetime | None) -> tuple[str, str | None]:
    agent = session.get(Agent, eff.agent_id)
    obs = observed(agent, now)
    want = {lis["name"]: lis for lis in ((agent_spec(session, agent) or {}).get("listeners") or [])} if agent else {}
    return _state_of(obs, want if "hop-v4" in want else None, agent, ["hop-v4"]) if "hop-v4" in want else ("blocked", "the internal backend listener cannot be built")
