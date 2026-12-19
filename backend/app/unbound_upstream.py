"""AdGuard Home upstream integration with the local Unbound (R6.3 C5).

What this module does: shows, separately, the facts an operator needs before pointing AdGuard Home at the Unbound on the same host
(is Unbound verified ready, which loopback address and port it answers on, what AdGuard Home's upstream list is now); builds an exact
before/after preview; binds the operator's approval to that preview; writes ONLY the ``upstream_dns`` list of that one AdGuard Home;
reads it back; and can take the integration out again (restore) without discarding edits the operator made in the meantime.

What it never does (design rules from r63-managed-unbound-proposal.md section 9 and the section 19 safeguards):
  * change anything on its own: the default is ``off``; every change is an explicit, previewed, hash-bound operator action;
  * edit an existing operator upstream silently: ``add`` appends the tagged loopback entry; ``replace`` needs an explicit confirmation
    that is part of the hashed preview and shows the whole list that is removed; the previous list is kept for restore;
  * proceed while Unbound is not verified ready, or when the server's whole upstream list is already owned by the manager
    (``manage_upstreams``), or when the target is the AdGuard Home listener itself (a loop);
  * change AdGuard Home's upstreams when Unbound later stops being ready: it reports that, and nothing else (no silent failover);
  * touch Unbound, a certificate, a listener, the system resolver or any other AdGuard Home setting.

Loop detection, stated honestly: the manager can see that the target is not AdGuard Home's own listener and that the AdGuard Home
reachability test passes, but the agent's discovery does not report Unbound's forward-zones, so the manager cannot prove that Unbound
does not forward back to AdGuard Home. For that reason an add or replace needs the operator's explicit acknowledgement, recorded in the
approved preview, unless the effective configuration shows a forward option (then it is refused).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlmodel import Session, select

from . import unbound, unbound_install
from .adguard_client import AdGuardClient, AdGuardError
from .certs import verify_for
from .config import settings
from .models import Agent, Server, UnboundConfig, utcnow
from .security import decrypt_secret

logger = logging.getLogger("adguard_admin.unbound_upstream")

ACTIONS = ("add", "replace", "restore")
MODES = ("off", "add", "replace")
PREVIEW_TTL = timedelta(minutes=30)
MAX_HISTORY = 30
MAX_LIST = 200
REPORT_MAX_AGE_SECONDS = unbound_install.REPORT_MAX_AGE_SECONDS
READY_CHECKS = ("config_valid", "process_running", "sockets_listening", "dns_resolution", "dnssec_validation")
USABLE_STATES = ("managed", "adopted_fragment", "observed_only", "discovered_unmanaged")


class Invalid(ValueError):
    """A refusal with a reason that is safe to show."""


class Stale(Invalid):
    """The preview no longer matches what is there."""


REFUSAL_TEXT = {
    "load_balancer": "This host is a load balancer; it has no AdGuard Home upstream to point at a local Unbound.",
    "disabled": "This server is disabled.",
    "manages_upstreams": "AdGuard Admin already manages this server's whole upstream list (Settings > DNS). Add the local resolver there, or switch that off first; changing it here would be overwritten at the next sync.",
    "no_unbound": "There is no Unbound known on this server yet. Discover or install one first.",
    "unbound_unsupported": "The Unbound on this server is not in a state AdGuard Admin can rely on (unsupported, unreachable or not detected).",
}
NEVER = ["change anything on its own", "edit an operator upstream silently", "switch AdGuard Home away from Unbound when Unbound fails",
         "change Unbound, a listener, a certificate or the system resolver", "change any AdGuard Home setting other than the upstream list"]


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #
def _cfg(session: Session, server_id: int) -> UnboundConfig:
    cfg = session.exec(select(UnboundConfig).where(UnboundConfig.server_id == server_id)).first()
    if cfg is None:
        cfg = UnboundConfig(server_id=server_id)
        session.add(cfg)
        session.flush()
    return cfg


def _state(cfg: UnboundConfig | None) -> dict:
    return dict((cfg.upstream or {}) if cfg else {})


def _save(session: Session, cfg: UnboundConfig, state: dict) -> None:
    cfg.upstream = state
    cfg.updated_at = utcnow()
    session.add(cfg)
    session.commit()


def _note(state: dict, action: str, result: str, actor: str, detail: str = "") -> None:
    h = list(state.get("history") or [])
    h.append({"at": utcnow().isoformat(), "action": action, "result": result, "by": actor, "detail": detail[:300]})
    state["history"] = h[-MAX_HISTORY:]


def _age(ts: Any, now: datetime | None = None) -> float | None:
    if ts is None:
        return None
    if isinstance(ts, str):
        try:
            ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except ValueError:
            return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ((now or datetime.now(timezone.utc)) - ts).total_seconds()


def _canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _hash(obj: Any) -> str:
    return hashlib.sha256(_canon(obj).encode()).hexdigest()


_ENTRY = re.compile(r"^(127\.0\.0\.1|\[::1\]):[0-9]{4,5}$")


def entries_for(port: int, ipv6: bool) -> list[str]:
    out = [f"127.0.0.1:{port}"]
    if ipv6:
        out.append(f"[::1]:{port}")
    return out


def _clean_list(raw: Any) -> list[str]:
    """AdGuard Home's list as plain strings, order kept, blanks dropped. Anything that is not a list of strings is refused."""
    if raw is None:
        return []
    if not isinstance(raw, list) or any(not isinstance(x, str) for x in raw) or len(raw) > MAX_LIST:
        raise Invalid("AdGuard Home returned an upstream list in a form this release does not understand; nothing was changed.")
    return [x.strip() for x in raw if x.strip()]


# --------------------------------------------------------------------------- #
# readiness and the target: separate facts, never merged into one boolean
# --------------------------------------------------------------------------- #
def _targets(session: Session, server: Server, cfg: UnboundConfig | None) -> dict:
    """Which loopback address and port Unbound answers plain DNS on, from what was observed or planned, with where each fact came from."""
    ok = unbound.latest(session, server.id, ok_only=True)
    payload = ok.payload if ok else None
    seen: dict[int, set[str]] = {}
    for lis in (payload or {}).get("listeners") or []:
        if lis.get("role") == "plain" and lis.get("loopback") and lis.get("proto") in ("udp", "tcp") and lis.get("address") in ("127.0.0.1", "::1"):
            seen.setdefault(int(lis.get("port") or 0), set()).add(f"{lis['address']}/{lis['proto']}")
    candidates = sorted(p for p, v in seen.items() if {"127.0.0.1/udp", "127.0.0.1/tcp"} <= v and p != server.dns_port)
    ipv6_ports = sorted(p for p in candidates if {"::1/udp", "::1/tcp"} <= seen[p])
    planned = None
    if cfg and cfg.managed:
        # An installation AdGuard Admin made listens on loopback at the port of its own approved spec; the agent verified that, and a
        # discovery is not required. IPv6 is offered only where a discovery actually saw [::1].
        planned = int(((cfg.install or {}).get("intent") or {}).get("port") or unbound_install.DEFAULT_PORT)
        if planned != server.dns_port and planned not in candidates:
            candidates = sorted([*candidates, planned])
    return {"candidates": candidates, "ipv6_ports": ipv6_ports, "planned_port": planned,
            "default_port": planned if planned in candidates else (candidates[0] if len(candidates) == 1 else None),
            "observed_at": ok.observed_at.isoformat() if ok and ok.observed_at else None}


def readiness(session: Session, server: Server, cfg: UnboundConfig | None, now: datetime | None = None) -> dict:
    """Whether Unbound is verified ready, with every check reported on its own and the age of the proof. Never inferred from a package."""
    out: dict[str, Any] = {"ready": False, "source": None, "checked_at": None, "age_seconds": None, "fresh": False, "checks": {}, "reasons": []}
    if cfg is None:
        out["reasons"].append("no_unbound")
        return out
    if cfg.managed:
        v = unbound_install.view(session, server)
        ver = v.get("verification") or {}
        out.update(source="install_verification", checked_at=ver.get("checked_at"), age_seconds=ver.get("age_seconds"),
                   fresh=not ver.get("stale", True))
        out["checks"] = {"install_phase": v.get("phase"), "verification_ready": bool(ver.get("ready")), "dns_checked": bool(ver.get("dns_checked")),
                         "unsafe": ver.get("unsafe")}
        if v.get("phase") != "ready":
            out["reasons"].append("install_not_ready")
        if not out["fresh"]:
            out["reasons"].append("verification_stale")
        if not ver.get("ready") or not ver.get("dns_checked") or ver.get("unsafe"):
            out["reasons"].append("verification_failed")
        out["ready"] = not out["reasons"]
        return out
    ok = unbound.latest(session, server.id, ok_only=True)
    if ok is None or not ok.payload:
        out["reasons"].append("never_discovered")
        return out
    age = _age(ok.observed_at, now)
    out.update(source="discovery", checked_at=ok.observed_at.isoformat() if ok.observed_at else None,
               age_seconds=None if age is None else round(age), fresh=age is not None and age <= REPORT_MAX_AGE_SECONDS)
    checks = (ok.payload.get("checks") or {})
    for name in READY_CHECKS:
        out["checks"][name] = (checks.get(name) or {}).get("status", "not_checked")
    if not out["fresh"]:
        out["reasons"].append("verification_stale")
    for name, status in out["checks"].items():
        if status != "pass":
            out["reasons"].append(f"{name}_{status}")
    out["ready"] = not out["reasons"]
    return out


def _forward_visible(session: Session, server: Server) -> list[str]:
    """Forward options the observation shows in Unbound's effective configuration (normally none: discovery does not report them)."""
    ok = unbound.latest(session, server.id, ok_only=True)
    eff = ((ok.payload or {}).get("config") or {}).get("effective") or {} if ok else {}
    return sorted(k for k in eff if "forward" in k.lower())


def refusal(session: Session, server: Server) -> str | None:
    if server.agent_id is not None:
        agent = session.get(Agent, server.agent_id)
        if agent is not None and unbound_install.is_load_balancer(session, agent):
            return "load_balancer"
    if not server.enabled:
        return "disabled"
    if server.manage_upstreams:
        return "manages_upstreams"
    cfg = unbound.get_config(session, server.id)
    if cfg is None or cfg.state in ("not_installed", "unknown"):
        return "no_unbound"
    if cfg.state not in USABLE_STATES:
        return "unbound_unsupported"
    return None


# --------------------------------------------------------------------------- #
# AdGuard Home
# --------------------------------------------------------------------------- #
def _client(server: Server) -> AdGuardClient:
    return AdGuardClient(server.url, server.username, decrypt_secret(server.password_enc),
                         timeout=settings.adguard_timeout_seconds, verify=verify_for(server.tls_cert))


async def _read_list(client: AdGuardClient) -> list[str]:
    info = await client.dns_info()
    return _clean_list(info.get("upstream_dns"))


def _own_listener(status: dict, server: Server, port: int) -> bool:
    """True when the target address is one AdGuard Home itself listens on (an immediate loop)."""
    own_port = int(status.get("dns_port") or server.dns_port or 53)
    if port != own_port:
        return False
    addrs = [str(a) for a in (status.get("dns_addresses") or [])]
    return (not addrs) or any(a in ("127.0.0.1", "::1", "0.0.0.0", "::") for a in addrs)


# --------------------------------------------------------------------------- #
# reading
# --------------------------------------------------------------------------- #
async def view(session: Session, server: Server) -> dict:
    cfg = unbound.get_config(session, server.id)
    state = _state(cfg)
    why = refusal(session, server)
    ready = readiness(session, server, cfg)
    targets = _targets(session, server, cfg)
    out: dict[str, Any] = {
        "server_id": server.id, "available": why is None,
        "refusal": {"code": why, "text": REFUSAL_TEXT[why]} if why else None,
        "mode": state.get("mode") or "off",
        "entries": state.get("entries") or [],
        "previous": state.get("previous"),
        "applied_at": state.get("applied_at"), "applied_by": state.get("applied_by"),
        "readiness": ready, "targets": targets,
        "forward_options_visible": _forward_visible(session, server),
        "preview": ({k: v for k, v in state["preview"].items() if k != "_body"} if state.get("preview") else None), "history": list(reversed(state.get("history") or [])),
        "never": NEVER,
        "adguard": {"reachable": None, "upstreams": None, "error": None},
        "observations": [],
    }
    if why:
        return out
    try:
        client = _client(server)
        try:
            cur = await _read_list(client)
        finally:
            await client.aclose()
        out["adguard"].update(reachable=True, upstreams=cur)
    except Exception as exc:  # reading is best-effort; the view must still render
        out["adguard"].update(reachable=False, error=str(exc)[:200])
        return out
    # Reported only; this module never repairs, switches or removes anything on its own.
    obs = out["observations"]
    if out["mode"] != "off":
        ours = out["entries"]
        if not all(e in cur for e in ours):
            obs.append({"code": "entries_missing", "text": "AdGuard Home's upstream list no longer contains the entry AdGuard Admin added. Nothing was changed; restore or add it again on purpose."})
        elif cur != state.get("applied_list"):
            obs.append({"code": "edited_since", "text": "The upstream list was edited after AdGuard Admin changed it. Those edits are kept; a restore will not discard them."})
        if not ready["ready"]:
            obs.append({"code": "unbound_not_ready", "text": "Unbound is not verified ready right now. AdGuard Home's upstreams were NOT changed; AdGuard Admin never switches them by itself."})
    return out


# --------------------------------------------------------------------------- #
# preview
# --------------------------------------------------------------------------- #
def validate_request(action: str, port: int | None, ipv6: bool, confirm_replace: bool, acknowledge_loop_check: bool) -> dict:
    if action not in ACTIONS:
        raise Invalid(f"action must be one of {', '.join(ACTIONS)}")
    if action != "restore":
        if port is None or not 1024 <= int(port) <= 65535:
            raise Invalid("Choose the loopback port Unbound answers on (1024 to 65535).")
    return {"action": action, "port": int(port) if port is not None else None, "ipv6": bool(ipv6),
            "confirm_replace": bool(confirm_replace), "acknowledge_loop_check": bool(acknowledge_loop_check)}


def _build_restore(state: dict, current: list[str]) -> tuple[list[str], list[str]]:
    ours = list(state.get("entries") or [])
    prev = list(state.get("previous") or [])
    warnings: list[str] = []
    if current == (state.get("applied_list") or []) and state.get("mode") in ("add", "replace"):
        return list(prev), warnings          # nothing was edited since: the exact previous list
    base = [x for x in current if x not in ours]
    if state.get("mode") == "replace":
        merged = base + [p for p in prev if p not in base]
        if any(x not in prev for x in base):
            warnings.append("Entries added after the replacement are kept, and the previous list is added back around them.")
        return merged, warnings
    if base != prev:
        warnings.append("The upstream list was edited after the entry was added; those edits are kept.")
    return base, warnings


async def preview(session: Session, server: Server, req: dict, actor: str) -> dict:
    why = refusal(session, server)
    if why:
        raise Invalid(REFUSAL_TEXT[why])
    cfg = _cfg(session, server.id)
    state = _state(cfg)
    mode = state.get("mode") or "off"
    action = req["action"]
    warnings: list[str] = []
    ready = readiness(session, server, cfg)

    client = _client(server)
    try:
        current = await _read_list(client)
        status = await client.status()
    except AdGuardError as exc:
        raise Invalid(f"AdGuard Home could not be read: {exc}") from exc
    finally:
        await client.aclose()

    entries: list[str] = []
    if action == "restore":
        if mode == "off":
            raise Invalid("AdGuard Admin has not integrated this Unbound with AdGuard Home; there is nothing to restore.")
        after, warnings = _build_restore(state, current)
        entries = list(state.get("entries") or [])
        if not after:
            raise Invalid("Restoring would leave AdGuard Home with no upstream at all. Nothing is changed; add an upstream first.")
    else:
        if not ready["ready"]:
            raise Invalid("Unbound is not verified ready (" + ", ".join(ready["reasons"] or ["unknown"]) + "). Nothing is changed.")
        port = req["port"]
        targets = _targets(session, server, cfg)
        if port not in targets["candidates"]:
            raise Invalid("Unbound was not seen answering plain DNS on 127.0.0.1 over both UDP and TCP at that port. Run discovery again or choose another port.")
        if req["ipv6"] and port not in targets["ipv6_ports"]:
            raise Invalid("Unbound was not seen answering on [::1] at that port over UDP and TCP, so the IPv6 entry is not offered.")
        if _own_listener(status, server, port):
            raise Invalid("That address is AdGuard Home's own DNS listener: pointing AdGuard Home at itself would be a loop.")
        fwd = _forward_visible(session, server)
        if fwd:
            raise Invalid("Unbound's configuration shows forwarding (" + ", ".join(fwd) + "). Forwarding back to AdGuard Home would be a loop; nothing is changed.")
        if not req["acknowledge_loop_check"]:
            raise Invalid("Confirm that this Unbound does not forward queries back to AdGuard Home. The manager cannot see Unbound's forward-zones, so this needs your confirmation.")
        entries = entries_for(port, req["ipv6"])
        if mode != "off" and action == "add":
            raise Invalid("Unbound is already integrated with AdGuard Home on this server. Restore first, or choose replace.")
        if mode == "replace":
            raise Invalid("The replacement is already in place. Restore first to change it.")
        clash = [e for e in entries if e in current and e not in (state.get("entries") or [])]
        if clash:
            raise Invalid("AdGuard Home already lists " + ", ".join(clash) + " as an operator entry. AdGuard Admin does not take ownership of an existing entry; remove it there first.")
        if action == "add":
            after = current + [e for e in entries if e not in current]
        else:  # replace
            if not req["confirm_replace"]:
                raise Invalid("Replacing removes every current upstream. Confirm the replacement explicitly to see the preview.")
            after = list(entries)
            dropped = [x for x in current if x not in entries]
            warnings.append(f"{len(dropped)} current upstream entries (including any per-domain rules) will be removed; they are kept for restore.")
    if after == current:
        raise Invalid("The list would not change.")
    removed = [x for x in current if x not in after]
    added = [x for x in after if x not in current]
    body = {"server_id": server.id, "action": action, "before": current, "after": after, "entries": entries,
            "confirm_replace": req["confirm_replace"], "acknowledge_loop_check": req["acknowledge_loop_check"],
            "mode_before": mode, "previous": state.get("previous") if mode != "off" else current}
    pv = {"hash": _hash(body), "action": action, "before": current, "after": after, "added": added, "removed": removed, "entries": entries,
          "port": req.get("port"), "ipv6": req["ipv6"], "confirm_replace": req["confirm_replace"],
          "acknowledge_loop_check": req["acknowledge_loop_check"], "mode_before": mode,
          "mode_after": "off" if action == "restore" else action, "warnings": warnings,
          "readiness": {"ready": ready["ready"], "source": ready["source"], "checked_at": ready["checked_at"]},
          "created_at": utcnow().isoformat(), "by": actor, "_body": body}
    state["preview"] = pv
    _note(state, "preview", "created", actor, f"{action}: +{len(added)} -{len(removed)}")
    _save(session, cfg, state)
    return {k: v for k, v in pv.items() if k != "_body"}


def cancel_preview(session: Session, server: Server, preview_hash: str, actor: str) -> dict:
    cfg = _cfg(session, server.id)
    state = _state(cfg)
    pv = state.get("preview")
    if not pv or pv.get("hash") != preview_hash:
        raise Invalid("That preview is not the current one; nothing was cancelled.")
    state.pop("preview", None)
    _note(state, "preview", "cancelled", actor)
    _save(session, cfg, state)
    return {"cancelled": True}


# --------------------------------------------------------------------------- #
# apply
# --------------------------------------------------------------------------- #
_locks: dict[int, asyncio.Lock] = {}


async def apply(session: Session, server: Server, preview_hash: str, actor: str) -> dict:
    lock = _locks.setdefault(server.id, asyncio.Lock())
    if lock.locked():
        raise Invalid("Another upstream change is in progress on this server.")
    async with lock:
        return await _apply(session, server, preview_hash, actor)


async def _apply(session: Session, server: Server, preview_hash: str, actor: str) -> dict:
    why = refusal(session, server)
    if why:
        raise Invalid(REFUSAL_TEXT[why])
    cfg = _cfg(session, server.id)
    state = _state(cfg)
    pv = state.get("preview")
    if not pv or pv.get("hash") != preview_hash:
        raise Stale("That preview is not the current one. Preview again; nothing was changed.")
    created = _age(pv.get("created_at"))
    if created is None or created > PREVIEW_TTL.total_seconds():
        state.pop("preview", None)
        _save(session, cfg, state)
        raise Stale("The preview is older than 30 minutes. Preview again; nothing was changed.")
    body = pv["_body"]
    if _hash(body) != preview_hash:
        raise Stale("The stored preview does not match its hash; nothing was changed.")
    if (state.get("mode") or "off") != pv["mode_before"]:
        raise Stale("The integration changed after this preview was made. Preview again; nothing was changed.")
    action, before, after, entries = pv["action"], pv["before"], pv["after"], pv["entries"]

    if action != "restore":
        ready = readiness(session, server, cfg)           # re-proved NOW, not at preview time
        if not ready["ready"]:
            raise Invalid("Unbound is no longer verified ready (" + ", ".join(ready["reasons"] or ["unknown"]) + "). Nothing was changed.")

    client = _client(server)
    try:
        try:
            current = await _read_list(client)
        except AdGuardError as exc:
            raise Invalid(f"AdGuard Home could not be read: {exc}. Nothing was changed.") from exc
        if current != before:
            state.pop("preview", None)
            _note(state, action, "stale", actor, "AdGuard Home's list changed after the preview")
            _save(session, cfg, state)
            raise Stale("AdGuard Home's upstream list changed after the preview. Preview again; nothing was changed.")
        if action != "restore":
            try:
                res = await client.test_upstream_dns(entries)
            except AdGuardError as exc:
                raise Invalid(f"AdGuard Home could not test the new upstream: {exc}. Nothing was changed.") from exc
            bad = {k: v for k, v in res.items() if str(v).strip().upper() != "OK"}
            if bad or not res:
                _note(state, action, "refused", actor, "upstream test failed")
                _save(session, cfg, state)
                raise Invalid("AdGuard Home could not resolve through the new upstream (" + "; ".join(f"{k}: {str(v)[:80]}" for k, v in bad.items()) + "). Nothing was changed.")
        try:
            await client.set_dns_config({"upstream_dns": after})
            back = await _read_list(client)
        except (AdGuardError, Invalid) as exc:
            _note(state, action, "failed", actor, str(exc))
            _save(session, cfg, state)
            raise Invalid(f"AdGuard Home refused or could not confirm the change: {exc}") from exc
        if back != after:
            try:   # the write did not read back as written: put the list that was there back, and say so
                await client.set_dns_config({"upstream_dns": before})
                put_back = (await _read_list(client)) == before
            except Exception:
                put_back = False
            _note(state, action, "failed", actor, "read-back differed; " + ("previous list put back" if put_back else "previous list NOT confirmed"))
            state.pop("preview", None)
            _save(session, cfg, state)
            raise Invalid("AdGuard Home did not keep the list as written. " + ("The previous list was put back." if put_back else "The previous list could not be confirmed; check AdGuard Home now."))
    finally:
        await client.aclose()

    if action == "restore":
        state.update(mode="off", entries=[], previous=None, applied_list=None, applied_at=utcnow().isoformat(), applied_by=actor)
    else:
        state.update(mode=action, entries=entries, applied_list=after, applied_at=utcnow().isoformat(), applied_by=actor)
        if body["mode_before"] == "off":
            state["previous"] = before
    state.pop("preview", None)
    _note(state, action, "applied", actor, f"+{len(pv['added'])} -{len(pv['removed'])}")
    _save(session, cfg, state)
    logger.warning("AdGuard upstream %s on %s by %s: +%d -%d", action, server.name, actor, len(pv["added"]), len(pv["removed"]))
    return {"applied": True, "action": action, "mode": state["mode"], "before": before, "after": after, "verified": True}
