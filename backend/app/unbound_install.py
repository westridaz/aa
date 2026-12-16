"""Automated native Unbound installation on a FRESH agent-managed DNS server (R6.3 C2).

What this module does: keeps the operator's intent to install Unbound (default OFF), turns it into a plan with concrete values
for the host, binds the operator's approval to a hash of that plan, and sends the agent a spec only when the agent lists the
install capability, the host is not a load balancer, and the approval still matches the plan. It then records what the agent
reports, and says "ready" only when the agent itself proved it.

What it never does: install on a load balancer, send anything to an older agent, adopt or edit an existing Unbound (the agent
refuses an existing installation), change AdGuard Home upstreams, or report "ready" because a package installed.
"""
from __future__ import annotations

import hashlib
import logging
from typing import Any

from sqlmodel import Session

from .agent_client import AgentClient, AgentError
from .capabilities import agent_capabilities
from .models import Agent, LoadBalancer, Server, UnboundConfig, utcnow
from sqlmodel import select

logger = logging.getLogger("adguard_admin.unbound_install")

CAP_INSTALL = "resolver.unbound.install.v1"

DEFAULT_THREADS = 2
DEFAULT_PORT = 5335
MAX_THREADS = 16
MIN_CACHE_MIB, MAX_CACHE_MIB = 8, 4096
RESERVED_PORTS = {53, 80, 443, 784, 853, 3000, 8053, 8443, 8535, 8953}
DEFAULT_VERIFY = {"signed": "cloudflare.com", "bogus": "dnssec-failed.org"}

# Phases the manager shows. "ready" is only ever copied from the agent's own proof.
PHASES = ("off", "awaiting_capability", "refused", "awaiting_approval", "approval_stale", "installing", "not_verified", "retrying",
          "failed", "ready")


class Invalid(ValueError):
    pass


# --------------------------------------------------------------------------- #
# The plan: values, validation and the hash the approval is bound to (identical to the agent's PlanHash)
# --------------------------------------------------------------------------- #
def plan_hash(settings: dict, verify: dict | None = None) -> str:
    v = verify or DEFAULT_VERIFY
    line = (f"unbound-install-v1|threads={settings['threads']}|msg={settings['msg_cache_mib']}|rrset={settings['rrset_cache_mib']}"
            f"|ipv6={settings['ipv6']}|port={settings['port']}|signed={v['signed']}|bogus={v['bogus']}")
    return hashlib.sha256(line.encode()).hexdigest()


def default_caches(mem_mib: int) -> tuple[int, int]:
    """1/32 of the RAM rounded down to a power of two between 16 and 128 MiB; the RRset cache is twice that."""
    msg = 16
    while msg * 2 <= mem_mib // 32 and msg < 128:
        msg *= 2
    return msg, msg * 2


def normalize(raw: dict | None, mem_mib: int) -> dict:
    raw = raw or {}
    out = {"threads": int(raw.get("threads") or DEFAULT_THREADS), "port": int(raw.get("port") or DEFAULT_PORT),
           "ipv6": raw.get("ipv6") or "auto", "msg_cache_mib": int(raw.get("msg_cache_mib") or 0),
           "rrset_cache_mib": int(raw.get("rrset_cache_mib") or 0)}
    if not out["msg_cache_mib"] and not out["rrset_cache_mib"]:
        out["msg_cache_mib"], out["rrset_cache_mib"] = default_caches(mem_mib)
    return out


def validate(s: dict, mem_mib: int = 0, cpus: int = 0) -> None:
    """The same rules as the agent. The agent checks again against the real host; this keeps an invalid plan from being offered."""
    if not 1 <= s["threads"] <= MAX_THREADS:
        raise Invalid(f"threads must be 1 to {MAX_THREADS}")
    if cpus and s["threads"] > 2 * cpus:
        raise Invalid(f"threads {s['threads']} is more than twice the {cpus} CPUs of this host")
    if not 1024 <= s["port"] <= 65535 or s["port"] in RESERVED_PORTS:
        raise Invalid(f"port {s['port']} is not allowed (use 1024 to 65535 and not a port another service uses)")
    for k in ("msg_cache_mib", "rrset_cache_mib"):
        if not MIN_CACHE_MIB <= s[k] <= MAX_CACHE_MIB:
            raise Invalid(f"cache sizes must be {MIN_CACHE_MIB} to {MAX_CACHE_MIB} MiB")
    if s["ipv6"] not in ("auto", "on", "off"):
        raise Invalid('ipv6 must be "auto", "on" or "off"')
    if mem_mib:
        need = 2 * (s["msg_cache_mib"] + s["rrset_cache_mib"])
        if need > mem_mib // 2:
            raise Invalid(f"caches of {s['msg_cache_mib']} + {s['rrset_cache_mib']} MiB can use about {need} MiB, more than half of this host's {mem_mib} MiB of memory")


def validate_intent(raw: dict | None) -> dict:
    """Check the values the operator typed, before the host's memory is known. Unset fields stay unset (the plan fills them)."""
    raw = raw or {}
    allowed = {"threads", "msg_cache_mib", "rrset_cache_mib", "ipv6", "port"}
    extra = set(raw) - allowed
    if extra:
        raise Invalid("unknown Unbound setting: " + ", ".join(sorted(extra)))
    out = {k: raw[k] for k in allowed if raw.get(k) not in (None, "", 0)}
    if bool(out.get("msg_cache_mib")) != bool(out.get("rrset_cache_mib")):
        raise Invalid("set both cache sizes or neither")
    for k in ("threads", "port", "msg_cache_mib", "rrset_cache_mib"):
        if k in out and not isinstance(out[k], int):
            raise Invalid(f"{k} must be a whole number")
    probe = normalize(out, 4096)
    validate(probe)
    return out


def host_facts(cfg: UnboundConfig | None) -> dict:
    st = ((cfg.install or {}).get("agent") or {}) if cfg else {}
    h = st.get("host") or {}
    return {"mem_mib": int(h.get("mem_total_mib") or 0), "cpus": int(h.get("cpus") or 0)}


def build_plan(cfg: UnboundConfig | None) -> dict | None:
    """The concrete plan for this host, or None while the host's memory is not known (the agent has not reported yet)."""
    intent = (cfg.install or {}).get("intent") if cfg else None
    if not intent:
        return None
    facts = host_facts(cfg)
    if not facts["mem_mib"]:
        return None
    s = normalize(intent.get("settings"), facts["mem_mib"])
    validate(s, facts["mem_mib"], facts["cpus"])
    return {"settings": s, "verify": dict(DEFAULT_VERIFY), "plan_hash": plan_hash(s), "host": facts}


def _plan_or_error(cfg: UnboundConfig | None) -> tuple[dict | None, str | None]:
    try:
        return build_plan(cfg), None
    except Invalid as exc:
        return None, str(exc)


# --------------------------------------------------------------------------- #
# Intent, approval
# --------------------------------------------------------------------------- #
def _ensure(session: Session, server_id: int) -> UnboundConfig:
    cfg = session.exec(select(UnboundConfig).where(UnboundConfig.server_id == server_id)).first()
    if cfg is None:
        cfg = UnboundConfig(server_id=server_id)
        session.add(cfg)
        session.flush()
    return cfg


def is_load_balancer(session: Session, agent: Agent) -> bool:
    """A host that runs, or is configured to run, a load balancer is never an Unbound target."""
    return session.exec(select(LoadBalancer).where(LoadBalancer.agent_id == agent.id)).first() is not None


def refusal(session: Session, server: Server) -> str | None:
    if server.agent_id is None:
        return "agent_required"
    agent = session.get(Agent, server.agent_id)
    if agent is None:
        return "agent_required"
    if is_load_balancer(session, agent):
        return "load_balancer"
    return None


REFUSAL_TEXT = {"agent_required": "Unbound can only be installed on a server managed by an agent.",
                "load_balancer": "This host is a load balancer. Unbound is never installed on a dedicated load balancer."}


def request_install(session: Session, server: Server, settings: dict | None, actor: str) -> UnboundConfig:
    """Record the operator's intent. Nothing is sent to any host by this call, and no approval is implied."""
    why = refusal(session, server)
    if why:
        raise Invalid(REFUSAL_TEXT[why])
    cfg = _ensure(session, server.id)
    if cfg.managed:
        raise Invalid("Unbound is already installed and managed on this server; changing its settings is a later release.")
    inst = dict(cfg.install or {})
    inst["intent"] = {"enabled": True, "settings": dict(settings or {}), "requested_by": actor, "requested_at": utcnow().isoformat()}
    inst.pop("approval", None)
    inst["phase"] = "awaiting_approval"
    cfg.install = inst
    cfg.updated_at = utcnow()
    session.add(cfg)
    session.commit()
    return cfg


def cancel_intent(session: Session, server: Server) -> UnboundConfig:
    cfg = _ensure(session, server.id)
    if cfg.managed or ((cfg.install or {}).get("agent") or {}).get("install"):
        raise Invalid("The installation has started on the host and cannot be cancelled here; wait for it to finish or fail.")
    cfg.install = None
    cfg.updated_at = utcnow()
    session.add(cfg)
    session.commit()
    return cfg


def approve(session: Session, server: Server, given_hash: str, actor: str) -> UnboundConfig:
    """Bind the operator's approval to the plan as it is NOW. A hash that does not match the recomputed plan is refused."""
    cfg = _ensure(session, server.id)
    if not (cfg.install or {}).get("intent"):
        raise Invalid("No installation was requested for this server.")
    plan, err = _plan_or_error(cfg)
    if err:
        raise Invalid(err)
    if plan is None:
        raise Invalid("The host has not reported its memory yet, so the plan cannot be computed. Try again in a moment.")
    plat = (((cfg.install or {}).get("agent") or {}).get("platform")) or {}
    if plat.get("managed_install_supported") is False:
        raise Invalid(f"Managed installation is not qualified on {plat.get('pretty') or plat.get('id', '') + ' ' + plat.get('version', '')} "
                      f"({plat.get('arch', '')}); nothing was approved.")
    if given_hash != plan["plan_hash"]:
        raise Invalid("The plan changed since it was shown. Review the current plan and approve again.")
    inst = dict(cfg.install)
    inst["approval"] = {"plan_hash": plan["plan_hash"], "approved_by": actor, "approved_at": utcnow().isoformat()}
    inst["phase"] = "installing"
    cfg.install = inst
    cfg.desired = {"install": {"settings": plan["settings"], "verify": plan["verify"]}}
    cfg.desired_hash = plan["plan_hash"]
    cfg.updated_at = utcnow()
    session.add(cfg)
    session.commit()
    return cfg


def spec_for(cfg: UnboundConfig) -> dict | None:
    """The agent spec, only for an approval that still matches the plan; otherwise None (nothing is sent)."""
    inst = cfg.install or {}
    ap = inst.get("approval")
    plan, _ = _plan_or_error(cfg)
    if not ap or not plan or ap.get("plan_hash") != plan["plan_hash"]:
        return None
    return {"enabled": True, "requires": [CAP_INSTALL], "settings": plan["settings"], "verify": plan["verify"],
            "approval": {"plan_hash": ap["plan_hash"], "approved_by": ap["approved_by"], "approved_at": ap["approved_at"]}}


# --------------------------------------------------------------------------- #
# What the agent said, in the manager's words
# --------------------------------------------------------------------------- #
def phase_of(agent_status: dict | None) -> tuple[str, str | None]:
    if not agent_status:
        return "installing", None
    state = agent_status.get("state")
    msg = agent_status.get("message") or None
    inst = agent_status.get("install") or {}
    if state == "ready" and inst.get("phase") == "ready":
        return "ready", None
    if state == "installing":
        return "installing", msg
    if state == "error":
        if msg and "not verified" in msg:
            return "not_verified", msg
        if (agent_status.get("retry") or {}).get("blocked"):
            return "failed", msg
        return "retrying", msg
    return "installing", msg


def _trim(status: dict) -> dict:
    keep = ("state", "message", "desired_hash", "applied_hash", "last_change", "platform", "install", "report", "host", "retry", "record_error")
    return {k: status[k] for k in keep if k in status}


def view(session: Session, server: Server) -> dict:
    cfg = session.exec(select(UnboundConfig).where(UnboundConfig.server_id == server.id)).first()
    inst = (cfg.install if cfg else None) or {}
    plan, plan_error = _plan_or_error(cfg)
    why = refusal(session, server)
    agent = session.get(Agent, server.agent_id) if server.agent_id else None
    caps = agent_capabilities(agent.info) if agent and agent.info else set()
    phase = inst.get("phase") or "off"
    if why:
        phase = "refused"
    return {
        "enabled": bool(inst.get("intent")),
        "phase": phase,
        "reason": inst.get("reason"),
        "refusal": {"code": why, "text": REFUSAL_TEXT[why]} if why else None,
        "capability": {"name": CAP_INSTALL, "listed": CAP_INSTALL in caps},
        "intent": inst.get("intent"),
        "plan": plan, "plan_error": plan_error,
        "platform": ((inst.get("agent") or {}).get("platform")),
        "approval": inst.get("approval"),
        "agent": inst.get("agent"),
        "checked_at": inst.get("checked_at"),
        "managed": bool(cfg.managed) if cfg else False,
    }


# --------------------------------------------------------------------------- #
# Driving the agent
# --------------------------------------------------------------------------- #
def _save(session: Session, cfg: UnboundConfig, **changes: Any) -> None:
    inst = dict(cfg.install or {})
    inst.update(changes)
    inst["checked_at"] = utcnow().isoformat()
    cfg.install = inst
    cfg.updated_at = utcnow()
    session.add(cfg)
    session.commit()


async def drive_server(session: Session, server: Server) -> str:
    """One step for one server. Returns the phase. Never raises: failures are recorded."""
    cfg = session.exec(select(UnboundConfig).where(UnboundConfig.server_id == server.id)).first()
    if cfg is None or not (cfg.install or {}).get("intent"):
        return "off"
    if cfg.managed and ((cfg.install or {}).get("phase") == "ready"):
        return "ready"  # steady state: the agent's own convergence keeps checking; the manager does not re-send
    agent = session.get(Agent, server.agent_id) if server.agent_id else None
    if agent is None:
        _save(session, cfg, phase="refused", reason="agent_required")
        return "refused"
    if is_load_balancer(session, agent):
        _save(session, cfg, phase="refused", reason="load_balancer")
        return "refused"
    if CAP_INSTALL not in agent_capabilities(agent.info or {}):
        # An older agent never receives the spec or a route it does not have.
        _save(session, cfg, phase="awaiting_capability", reason="The agent does not list " + CAP_INSTALL + "; update the agent first.")
        return "awaiting_capability"
    url = agent.url
    session.commit()
    try:
        async with AgentClient(url) as client:
            status = await client.get_role("unbound")
            _save(session, cfg, agent=_trim(status))
            spec = spec_for(cfg)
            if spec is None:
                ap = (cfg.install or {}).get("approval")
                phase = "approval_stale" if ap else "awaiting_approval"
                _save(session, cfg, phase=phase, reason=("The host changed since the plan was approved; review and approve again." if ap else None))
                return phase
            status = await client.put_role("unbound", spec)
    except AgentError as exc:
        _save(session, cfg, reason=f"agent: {exc}")
        return (cfg.install or {}).get("phase") or "installing"
    except Exception as exc:  # noqa: BLE001 - recorded, the next pass retries
        logger.warning("unbound install step for server %s failed: %s", server.id, exc)
        _save(session, cfg, reason=f"manager: {exc}")
        return (cfg.install or {}).get("phase") or "installing"
    phase, reason = phase_of(status)
    _save(session, cfg, agent=_trim(status), phase=phase, reason=reason)
    if phase == "ready":
        cfg.managed = True
        cfg.state = "managed"
        session.add(cfg)
        session.commit()
    return phase


async def drive_agent(session: Session, agent_id: int) -> None:
    for server in session.exec(select(Server).where(Server.agent_id == agent_id)).all():
        try:
            await drive_server(session, server)
        except Exception:  # noqa: BLE001
            logger.exception("unbound install pass for server %s failed", server.id)


async def retry(session: Session, server: Server) -> dict:
    agent = session.get(Agent, server.agent_id) if server.agent_id else None
    if agent is None or CAP_INSTALL not in agent_capabilities(agent.info or {}):
        raise Invalid("The agent does not support retrying an Unbound installation.")
    async with AgentClient(agent.url) as client:
        try:
            await client.retry("unbound")
        except AgentError as exc:
            raise Invalid(str(exc))
    await drive_server(session, server)
    return view(session, server)
