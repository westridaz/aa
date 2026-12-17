"""Active operations (R6.2.2): what the Overview card and the detail view show.

Nothing here is stored or invented. An operation exists while a protocol of a zone is being provisioned or
withdrawn, or an agent upgrade is in flight, and every field is read from state the agents reported or
the manager recorded. Progress is the number of finished stages out of the total: no estimate of
time, no smoothing, no timestamp that was not observed.
"""
from __future__ import annotations

import urllib.parse
from datetime import datetime, timezone

from sqlmodel import Session, select

from . import agent_bin, encrypted, upgrade_check
from .models import Agent, EncryptedZoneConfig, LoadBalancer, Server, SyncStatus, UnboundConfig, Zone

STATES = ("waiting", "applying", "verifying", "provisioning", "blocked", "retrying", "degraded", "failed",
          "rolling_back", "withdrawing", "complete", "unknown")
# Of the five stages, a state per stage while it is the current one and nothing else says otherwise.
_CURRENT = {"activation": "waiting", "certificates": "waiting", "backends": "waiting", "readiness": "waiting", "directors": "provisioning"}
_APPLYING = {"installing", "configuring", "starting", "updating", "restarting"}


def _iso(dt) -> str | None:
    return dt.isoformat() + ("Z" if dt.tzinfo is None else "") if dt else None


def host_observations(session: Session, zone: Zone, now: datetime | None = None) -> list[dict]:
    """The three clocks per host. ``collected_at`` is when the manager last heard from the agent;
    ``observed_at`` is when the agent says it last observed its own runtime (directors only: the
    agent reports it); a host that reports none has ``observed_at`` null, never a copy of another clock."""
    now = now or encrypted._now()
    out = []
    for lb in session.exec(select(LoadBalancer).where(LoadBalancer.zone_id == zone.id)).all():
        ag = session.get(Agent, lb.agent_id)
        runtime = (lb.keepalived_state or {}).get("runtime")
        age = encrypted._runtime_age(runtime if isinstance(runtime, dict) else None, now)
        out.append({"name": lb.name, "role": "director", "online": bool(ag and ag.status == SyncStatus.online),
                    "collected_at": _iso(ag.last_seen) if ag else None,
                    "observed_at": (runtime or {}).get("checked_at") if isinstance(runtime, dict) else None,
                    "observation_age_seconds": None if age is None else round(age),
                    "stale": age is None or age > encrypted.RUNTIME_STALE_SECONDS})
    for s in session.exec(select(Server).where(Server.zone_id == zone.id)).all():
        ag = session.get(Agent, s.agent_id) if s.agent_id else None
        out.append({"name": s.name, "role": "backend", "online": bool(ag and ag.status == SyncStatus.online),
                    "collected_at": _iso(ag.last_seen) if ag else None, "observed_at": None,
                    "observation_age_seconds": None, "stale": None})
    return out


def last_observation(hosts: list[dict]) -> dict:
    """The newest collection by the manager and the OLDEST runtime observation of any director (the least fresh
    one governs what may be claimed). Missing stays missing."""
    collected = [h["collected_at"] for h in hosts if h.get("collected_at")]
    directors = [h for h in hosts if h["role"] == "director"]
    observed = [h.get("observed_at") for h in directors]
    return {"collected_at": max(collected) if collected else None,
            "observed_at": min(observed) if observed and all(observed) else None}


def _stale_evidence(obs: encrypted.Observed, now: datetime) -> str | None:
    offline = [h["name"] for h in obs.directors + obs.backends if not h.get("online")]
    if offline:
        return "not reporting: " + ", ".join(offline)
    old = [d["name"] for d in obs.directors
           if (encrypted._runtime_age(d.get("runtime"), now) is None
               or encrypted._runtime_age(d.get("runtime"), now) > encrypted.RUNTIME_STALE_SECONDS)]
    if old:
        return "no fresh runtime observation from: " + ", ".join(old)
    return None


def provisioning_state(config: EncryptedZoneConfig, result: dict, obs: encrypted.Observed, now: datetime) -> tuple[str, str | None]:
    """(state, reason) of a protocol being provisioned. Only what the evidence supports."""
    if result.get("verified"):
        return "complete", None
    stages = {s["name"]: s["state"] for s in result["stages"]}
    failures = result.get("failures") or []
    held = [f for f in failures if f["held"]]
    if stages["activation"] != "done":
        refusal = (result["stages"][0]["detail"] or [None])[0]
        return "waiting", refusal or "waiting for operator authorization"
    if held:
        f = held[0]
        if f["component"] == "director_spec":
            return "blocked", f"{f['server']}: {f['reason']}"
        return "blocked", f"{f['server']}: {f['title']}"
    stale = _stale_evidence(obs, now)
    if stale and result.get("directors_serving"):
        return "unknown", stale
    if result["state"] in ("outage", "degraded") and result.get("directors_serving"):
        return "degraded", (result.get("blockers") or [None])[0]
    transient = [f for f in failures if not f["held"]]
    if transient:
        f = transient[0]
        return "retrying", f"{f['server']}: {f['reason'] or f['title']}"
    if stale:
        return "unknown", stale
    current = result["progress"]["current"]
    if current == "backends" and any((b.get("adguard") or {}).get("state") in _APPLYING for b in obs.backends):
        return "applying", None
    if current == "readiness":
        return "verifying", (result["stages"][3]["detail"] or [None])[0]
    if current == "directors":
        return "provisioning", (result["stages"][4]["detail"] or ["director activation waiting for backend readiness"])[0]
    return _CURRENT.get(current, "waiting"), ((result["stages"][STAGE_INDEX.get(current, 0)]["detail"]) or [None])[0]


STAGE_INDEX = {n: i for i, n in enumerate(encrypted.STAGES)}


def zone_operations(session: Session, zone: Zone, now: datetime | None = None, grants=None) -> list[dict]:
    now = now or encrypted._now()
    grants = grants if grants is not None else encrypted.active_grants(session)
    obs = encrypted.observe(session, zone)
    last = last_observation(host_observations(session, zone, now))
    ops = []
    for c in session.exec(select(EncryptedZoneConfig).where(EncryptedZoneConfig.zone_id == zone.id)).all():
        result = encrypted.evaluate(c, grants, obs, now)
        base = {"zone": zone.name, "zone_id": zone.id, "protocol": c.protocol, "hostname": c.service_hostname,
                "last_observation": last,
                "port": c.port or encrypted.DEFAULT_PORT[c.protocol],
                "link": f"/encrypted-dns?zone={zone.id}&protocol={c.protocol}"}
        wd = result.get("withdrawal") or {}
        if wd.get("state") in ("in_progress", "blocked") and result.get("directors_serving"):
            # Something is serving and the operator (or an expiry) withdrew it: directors first.
            ops.append(dict(base, type="withdrawal", state="withdrawing" if wd["state"] == "in_progress" else "blocked",
                            reason=wd.get("detail") or wd.get("reason"), active=True,
                            progress={"done": 0, "total": 0, "percent": None, "completed": [], "current": None, "stages": []},
                            failures=[], affected=list(result.get("directors_serving") and [d["name"] for d in obs.directors if c.protocol in d.get("serving", [])] or []),
                            retry=_retry_summary([]), withdrawal=wd))
            continue
        if c.enabled:
            state, reason = provisioning_state(c, result, obs, now)
            ops.append(dict(base, type="provisioning", state=state, reason=reason, active=state != "complete",
                            progress=result["progress"], failures=result["failures"],
                            affected=sorted({f["server"] for f in result["failures"]} or
                                            {n.split(":")[0] for s in result["stages"] for n in s["detail"] if ":" in n and not n.startswith("authorization")}),
                            retry=_retry_summary(result["failures"])))
    return ops


def _retry_summary(failures: list[dict]) -> dict:
    held = [f for f in failures if f["held"]]
    if not held:
        return {"held": False, "attempts": 0, "manual_retries": 0, "next_auto_retry": None}
    return {"held": True, "attempts": max(f["attempts"] for f in held), "manual_retries": max(f["manual_retries"] for f in held),
            "next_auto_retry": min((f["next_auto_retry"] for f in held if f["next_auto_retry"]), default=None)}


def _upgrade_view(ag: Agent, up: dict, now: datetime) -> dict | None:
    """One agent upgrade in flight, or None when the record shows nothing in flight.

    Only what was observed is shown: the upgrade record the agent reported, the manager's own last verification of the
    runtime (``info["upgrade_check"]``, written by the reconcile pass) and the time the manager last heard from the
    agent. A record is never completed here: it leaves the list only when the agent itself reports ``confirmed`` or
    ``rolled_back`` (or a newer record replaces it), so the dashboard cannot invent success.
    """
    phase = up.get("phase")
    shipped = agent_bin.shipped_version()
    if phase in ("installed", "rolled_back") and upgrade_check.is_superseded(up, shipped):
        return _superseded_view(ag, up, shipped)
    if phase == "rolled_back":
        # The agent itself restored the previous binary: a failed upgrade, shown with the agent's own reason until a
        # newer upgrade record replaces it. Nothing here retries or reinstalls.
        return {"type": "agent_upgrade", "zone": None, "zone_id": None, "protocol": None, "hostname": None, "port": None,
                "agent": ag.name, "agent_id": ag.id, "state": "failed",
                "reason": f"The agent rolled back to {up.get('from') or 'the previous version'}: {up.get('reason') or 'no reason was recorded'}",
                "active": True, "last_observation": {"collected_at": _iso(ag.last_seen), "observed_at": up.get("at"), "verified_at": None},
                "from_version": up.get("from"), "to_version": up.get("to"), "observed_at": up.get("at"),
                "progress": {"done": 2, "total": 3, "percent": 67, "completed": ["prepared", "installed"], "current": "confirmed",
                             "stages": ["prepared", "installed", "confirmed"]},
                "failures": [], "affected": [ag.name], "retry": _retry_summary([]),
                "link": "/hosts?host=" + urllib.parse.quote(ag.name, safe="")}
    if phase not in ("prepared", "installed"):
        return None
    info = ag.info if isinstance(ag.info, dict) else {}
    check = info.get("upgrade_check") if isinstance(info.get("upgrade_check"), dict) else None
    if check and check.get("to") not in (None, up.get("to")):
        check = None  # a verification of an earlier upgrade says nothing about this one
    last_seen = ag.last_seen if ag.last_seen is None or ag.last_seen.tzinfo else ag.last_seen.replace(tzinfo=timezone.utc)
    state, reason = upgrade_check.upgrade_state(phase=phase, started=upgrade_check.parse_time(up.get("at")), check=check,
                                                last_seen=last_seen, now=now)
    done = 1 if phase == "prepared" else 2
    return {"type": "agent_upgrade", "zone": None, "zone_id": None, "protocol": None, "hostname": None, "port": None,
            "agent": ag.name, "agent_id": ag.id, "state": state, "reason": reason, "active": True,
            "last_observation": {"collected_at": _iso(ag.last_seen), "observed_at": up.get("at"),
                                 "verified_at": (check or {}).get("checked_at")},
            "from_version": up.get("from"), "to_version": up.get("to"), "observed_at": up.get("at"),
            "progress": {"done": done, "total": 3, "percent": round(100 * done / 3),
                         "completed": ["prepared", "installed"][:done], "current": "installed" if done == 1 else "confirmed",
                         "stages": ["prepared", "installed", "confirmed"]},
            "failures": [], "affected": [ag.name], "retry": _retry_summary([]),
            # The Hosts page, with the affected host selected. There is no /agents page.
            "link": "/hosts?host=" + urllib.parse.quote(ag.name, safe="")}


def _superseded_view(ag: Agent, up: dict, shipped: str | None) -> dict:
    """An older upgrade that this manager no longer ships: history, not an operation in flight (R6.2.7).

    Nothing is confirmed or completed here. The record keeps what really happened (installed but never confirmed, or
    rolled back), and says that a newer artifact is what this manager would install next. It is not active, so it does
    not occupy the Overview, and it is not a failure of the current artifact.
    """
    what = ("was installed but never confirmed" if up.get("phase") == "installed"
            else f"was rolled back by the agent ({up.get('reason') or 'no reason was recorded'})")
    return {"type": "agent_upgrade", "zone": None, "zone_id": None, "protocol": None, "hostname": None, "port": None,
            "agent": ag.name, "agent_id": ag.id, "state": "superseded", "active": False,
            "reason": (f"{up.get('to') or 'An earlier release'} {what}. This manager now ships {shipped}, which cannot be "
                       "compared with it, so the earlier record is kept as history. Updating the agent to the shipped "
                       "release starts a new, separately verified upgrade."),
            "last_observation": {"collected_at": _iso(ag.last_seen), "observed_at": up.get("at"), "verified_at": None},
            "from_version": up.get("from"), "to_version": up.get("to"), "shipped_version": shipped, "observed_at": up.get("at"),
            "failures": [], "affected": [ag.name], "retry": _retry_summary([]),
            "link": "/hosts?host=" + urllib.parse.quote(ag.name, safe="")}


def upgrade_operations(session: Session, now: datetime | None = None) -> list[dict]:
    """Agent upgrades in flight, from the agent's own upgrade record: prepared and installed are not
    finished until the manager confirms the runtime (confirmed) or the agent rolled back."""
    now = now or encrypted._now()
    ops = []
    for ag in session.exec(select(Agent)).all():
        up = (ag.info or {}).get("upgrade") if isinstance(ag.info, dict) else None
        view = _upgrade_view(ag, up, now) if isinstance(up, dict) else None
        if view:
            ops.append(view)
    return ops


_UNBOUND_STAGES = ["requested", "approved", "downloaded", "unpacked", "configured", "started", "verified"]
_UNBOUND_AGENT_STAGE = {"planned": 2, "downloaded": 3, "unpacked": 4, "deps_configured": 5, "started": 6, "ready": 7}
_UNBOUND_STATE = {"awaiting_capability": "blocked", "refused": "blocked", "awaiting_approval": "waiting", "approval_stale": "waiting",
                  "installing": "provisioning", "not_verified": "verifying", "retrying": "retrying", "failed": "failed", "ready": "complete",
                  "blocked": "blocked", "unavailable": "unavailable"}
_UNBOUND_TEXT = {"awaiting_approval": "waiting for the operator to approve the installation plan",
                 "approval_stale": "the host changed since the plan was approved; approve the new plan",
                 "awaiting_capability": "the agent is too old to install Unbound; update the agent first",
                 "not_verified": "Unbound is installed and running safely, but resolution or DNSSEC is not proven yet",
                 "unavailable": "the agent cannot be reached; the last verified facts are shown with their time",
                 "blocked": "the agent refuses the specification by policy; nothing was changed on the host"}


def unbound_operations(session: Session) -> list[dict]:
    """Unbound installations the operator asked for (R6.3 C2), from the manager's record of what the agent itself reported."""
    ops = []
    for cfg in session.exec(select(UnboundConfig)).all():
        inst = cfg.install or {}
        if not inst.get("intent"):
            continue
        server = session.get(Server, cfg.server_id)
        if server is None:
            continue
        phase = inst.get("phase") or "awaiting_approval"
        state = _UNBOUND_STATE.get(phase, "provisioning")
        done = 1
        if inst.get("approval"):
            done = 2
        rec = (inst.get("agent") or {}).get("install") or {}
        done = max(done, _UNBOUND_AGENT_STAGE.get(rec.get("phase"), 0))
        if phase == "ready":
            done = len(_UNBOUND_STAGES)
        reason = inst.get("reason") or _UNBOUND_TEXT.get(phase)
        active = phase != "ready"
        ops.append({"type": "unbound_install", "zone": None, "zone_id": server.zone_id, "protocol": None, "hostname": None, "port": None,
                    "server": server.name, "server_id": server.id, "state": state, "phase": phase, "reason": reason, "active": active,
                    "last_observation": {"collected_at": inst.get("checked_at"), "observed_at": inst.get("checked_at"), "verified_at": rec.get("ready_at")},
                    "progress": {"done": done, "total": len(_UNBOUND_STAGES), "percent": round(100 * done / len(_UNBOUND_STAGES)),
                                 "completed": _UNBOUND_STAGES[:done], "current": _UNBOUND_STAGES[min(done, len(_UNBOUND_STAGES) - 1)],
                                 "stages": _UNBOUND_STAGES},
                    "failures": [], "affected": [server.name], "retry": _retry_summary([]),
                    "link": f"/servers/{server.id}?tab=resolver"})
    return ops


def active_operations(session: Session, now: datetime | None = None) -> dict:
    now = now or encrypted._now()
    grants = encrypted.active_grants(session)
    ops = []
    for z in session.exec(select(Zone).order_by(Zone.name)).all():
        ops.extend(o for o in zone_operations(session, z, now, grants) if o["active"])
    ops.extend(o for o in unbound_operations(session) if o["active"])
    all_upgrades = upgrade_operations(session, now)
    ops.extend(o for o in all_upgrades if o.get("active", True))
    history = [o for o in all_upgrades if not o.get("active", True)]
    return {"operations": ops, "idle": not ops, "superseded": history, "server_time": _iso(now)}
