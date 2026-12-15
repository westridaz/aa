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
                    listeners.append({"name": name, "kind": "direct", "bind": bind, "port": int(s.mgmt_lan_port),
                                      "scheme": s.mgmt_lan_scheme or "http", "trusted": n, "upstream": f"127.0.0.1:{int(s.web_port or 3000)}"})
        if zone is not None and zone.mgmt_vip_enabled and zone.mgmt_hop_port and v4:
            eff, _why = effective_backend(session, zone)
            if eff is not None and eff.id == s.id:
                srcs = [f"{a}/32" for _n, a in director_sources(session, zone)]
                if srcs:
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
                listeners.append({"name": name, "kind": "vip", "bind": vip, "port": int(zone.mgmt_vip_port), "scheme": "http", "trusted": n,
                                  "upstream": f"{backend_ip}:{int(zone.mgmt_hop_port)}", "upstream_source": src})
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
    return "ready", None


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
            directors.append({"name": lb.name, "state": st, "reason": rs, "stale": obs["stale"]})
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
                endpoints.append({"family": ver, "url": _url("http", vip, int(zone.mgmt_vip_port))})
    return {"zone_id": zone.id, "enabled": bool(zone.mgmt_vip_enabled), "port": zone.mgmt_vip_port, "hop_port": zone.mgmt_hop_port,
            "selected_server_id": zone.mgmt_vip_server_id, "failover": bool(zone.mgmt_vip_failover),
            "trusted": list(zone.mgmt_vip_trusted or []), "scheme": "http",
            "target": {"server_id": eff.id, "name": eff.name, "why": why} if eff is not None else None,
            "state": state, "reason": reason, "endpoints": endpoints, "directors": directors,
            "notes": ["Sessions do not move between backends: if the target changes you sign in again.",
                      "A change made through the VIP applies to the target backend only, unless this zone's settings sync copies it."]}


def server_hop_state(session: Session, zone: Zone, eff: Server, now: datetime | None) -> tuple[str, str | None]:
    agent = session.get(Agent, eff.agent_id)
    obs = observed(agent, now)
    want = {lis["name"]: lis for lis in ((agent_spec(session, agent) or {}).get("listeners") or [])} if agent else {}
    return _state_of(obs, want if "hop-v4" in want else None, agent, ["hop-v4"]) if "hop-v4" in want else ("blocked", "the internal backend listener cannot be built")
