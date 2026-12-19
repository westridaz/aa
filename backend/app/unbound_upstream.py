"""AdGuard Home upstream integration with the local Unbound (R6.3 C5, corrected in C5-R1).

What this module does: proves, fresh and from the host, that the managed Unbound is ready and cannot forward back to AdGuard Home; builds an
exact before/after preview; binds the operator's approval to that preview; records an operation BEFORE it contacts AdGuard Home; writes ONLY
the ``upstream_dns`` list of that one AdGuard Home; reads it back; and can take the integration out again (restore) without discarding edits
the operator made in the meantime, even when Unbound has failed or been removed.

Rules (r63-managed-unbound-proposal.md sections 9 and 19, and the C5-R1 review):
  * nothing happens on its own: the default is ``off`` and every change is an explicit, previewed, hash-bound operator action;
  * readiness is never read from a cached report. A change asks the agent NOW (GET /v1/unbound/upstream-proof): configuration validity, the
    sockets actually bound, a real recursive answer, DNSSEC validation. The preview and the apply each ask; the apply also requires the
    configuration it proved to be the one the preview was made from;
  * loop prevention rests on evidence: every forward-zone and stub-zone of the configuration files the agent read. No evidence, incomplete
    evidence, a forward target that is AdGuard Home (this server's or any server of the fleet), a host name it cannot resolve, or a view:
    all refuse. There is no operator acknowledgement that replaces the proof;
  * an operation record is committed before AdGuard Home is contacted and before the write is sent. A lost response, a timeout or a
    manager restart is settled by READING AdGuard Home's list and comparing it with the record. A write is never retried blind, and a
    failed read-back is never "fixed" by writing the previous list back over whatever is there now;
  * the list is read again immediately before the write. AdGuard Home has no compare-and-set: a change made in the few milliseconds between
    that read and the write cannot be detected (see the C5 document);
  * file-based upstreams (``upstream_dns_file``) are refused: the list this module would write is not the one AdGuard Home would use;
  * AdGuard Home must answer OK for EVERY endpoint that is added, by name, before anything is written;
  * a withdrawal (restore) needs neither a ready Unbound nor an Unbound at all. It keeps operator edits. It is refused only when the manager
    now owns the whole upstream list (``manage_upstreams``), because the next sync would overwrite it;
  * it touches nothing but AdGuard Home's upstream list: not Unbound, a listener, a certificate, the system resolver or another setting.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

from sqlalchemy import update
from sqlmodel import Session, select

from . import unbound, unbound_dot, unbound_install
from .adguard_client import AdGuardClient, AdGuardError
from .agent_client import AgentClient, AgentError
from .capabilities import agent_capabilities
from .certs import verify_for
from .config import settings
from .models import Agent, Server, UnboundConfig, utcnow
from .security import decrypt_secret

logger = logging.getLogger("adguard_admin.unbound_upstream")

CAP_PROOF = "resolver.unbound.upstream_proof.v1"
ACTIONS = ("add", "replace", "restore")
TRANSPORTS = ("plain", "dot")
PREVIEW_TTL = timedelta(minutes=30)
OP_LEASE_SECONDS = 120          # an operation younger than this may still be running; older ones are settled by reading
PROOF_TIMEOUT = 100.0           # the agent runs a real resolution and a DNSSEC check
PROOF_MAX_SKEW = 300            # the agent's clock and ours may differ by this much
QUIET_SECONDS = 300             # a write whose answer was lost may still arrive; "unchanged" is not "failed" until this long after the attempt ...
QUIET_MIN_READS = 2             # ... and only if the list was read unchanged at least this many times ...
QUIET_SPREAD = 60               # ... the first and the last of them at least this many seconds apart
MAX_RECOVERY = 10
MAX_HISTORY = 30
MAX_LIST = 200
OPEN_OPS = ("started", "writing", "ambiguous")
REQUIRED_CHECKS = ("config_valid", "process_running", "sockets_expected", "no_port53", "no_external_listener", "trust_anchor",
                   "resolution", "dnssec_valid", "dnssec_bogus")


class Invalid(ValueError):
    """A refusal with a reason that is safe to show."""


class Stale(Invalid):
    """The preview no longer matches what is there."""


REFUSAL_TEXT = {
    "load_balancer": "This host is a load balancer; it has no AdGuard Home upstream to point at a local Unbound.",
    "disabled": "This server is disabled.",
    "manages_upstreams": "AdGuard Admin already manages this server's whole upstream list (Settings > DNS). Add the local resolver there, or switch that off first; changing it here would be overwritten at the next sync.",
    "no_unbound": "There is no Unbound known on this server yet. Discover or install one first.",
    "not_managed": "This Unbound is not installed by AdGuard Admin. Only a managed Unbound can be proved ready and loop-free from the host right now, so it is not connected from here.",
    "no_proof_capability": "The agent on this host does not list " + CAP_PROOF + "; update the agent first. Without a fresh proof from the host nothing is changed.",
    "nothing_to_restore": "AdGuard Admin has not integrated this Unbound with AdGuard Home; there is nothing to restore.",
    "ownership_conflict": "AdGuard Admin now manages this server's whole upstream list (Settings > DNS), so the next sync replaces whatever is there. There is nothing to restore here; switch that off first if you want this record cleared.",
}
NEVER = ["change anything on its own", "edit an operator upstream silently", "switch AdGuard Home away from Unbound when Unbound fails",
         "write the previous list back over edits it has not seen", "change Unbound, a listener, a certificate or the system resolver",
         "change any AdGuard Home setting other than the upstream list"]


# --------------------------------------------------------------------------- #
# state: one JSON document on the Unbound record, changed only by compare-and-set
# --------------------------------------------------------------------------- #
def _cfg(session: Session, server_id: int) -> UnboundConfig:
    cfg = session.exec(select(UnboundConfig).where(UnboundConfig.server_id == server_id).execution_options(populate_existing=True)).first()
    if cfg is None:
        cfg = UnboundConfig(server_id=server_id)
        session.add(cfg)
        session.commit()
        session.refresh(cfg)
    return cfg


def _state(cfg: UnboundConfig | None) -> dict:
    return json.loads(json.dumps((cfg.upstream or {}) if cfg else {}))


class Doc:
    """The upstream document exactly as one request read it, with the revision it was read at. Every save is a compare-and-set against that
    revision, which is taken BEFORE the request's first await (AdGuard Home, the agent). Whatever happened to the document while the request
    waited (a cancel, another preview, an apply, a settlement) makes the save lose: nothing is changed and the request is refused. After a
    successful save the revision moves on, so a request that saves several times (an apply) is only ever racing others, never itself."""

    def __init__(self, session: Session, server_id: int):
        self.session = session
        cfg = _cfg(session, server_id)
        self.id = cfg.id
        self.rev = int(cfg.upstream_rev or 0)
        self.state = _state(cfg)

    def save(self) -> None:
        res = self.session.execute(update(UnboundConfig).where(UnboundConfig.id == self.id, UnboundConfig.upstream_rev == self.rev)
                                   .values(upstream=self.state, upstream_rev=self.rev + 1))
        if res.rowcount != 1:
            self.session.rollback()
            raise Stale("Another upstream change was made at the same moment. Nothing was changed; look at the current state and try again.")
        self.session.commit()
        self.rev += 1

    def step(self, **changes: Any) -> None:
        op = dict(self.state["operation"])
        op.update(changes, updated_at=utcnow().isoformat())
        self.state["operation"] = op
        self.save()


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


def _open_op(state: dict) -> dict | None:
    op = state.get("operation")
    return op if op and op.get("state") in OPEN_OPS else None


# --------------------------------------------------------------------------- #
# refusals
# --------------------------------------------------------------------------- #
def refusal(session: Session, server: Server, action: str = "add") -> str | None:
    """Why this action cannot be offered at all, from facts held here (the host is asked later)."""
    cfg = unbound.get_config(session, server.id)
    state = _state(cfg)
    if action == "restore":
        if (state.get("mode") or "off") == "off":
            return "nothing_to_restore"
        if server.manage_upstreams:
            return "ownership_conflict"
        return None          # no ready Unbound, no Unbound at all and no enabled server are needed to take the integration out
    if server.agent_id is not None:
        agent = session.get(Agent, server.agent_id)
        if agent is not None and unbound_install.is_load_balancer(session, agent):
            return "load_balancer"
    if not server.enabled:
        return "disabled"
    if server.manage_upstreams:
        return "manages_upstreams"
    if cfg is None or cfg.state in ("not_installed", "unknown"):
        return "no_unbound"
    if not cfg.managed:
        return "not_managed"
    agent = session.get(Agent, server.agent_id) if server.agent_id else None
    if agent is None or CAP_PROOF not in agent_capabilities(agent.info or {}):
        return "no_proof_capability"
    return None


def _available(session: Session, server: Server) -> tuple[str | None, str | None]:
    """(refusal for adding, refusal for withdrawing)."""
    return refusal(session, server, "add"), refusal(session, server, "restore")


# --------------------------------------------------------------------------- #
# AdGuard Home
# --------------------------------------------------------------------------- #
def _client(server: Server) -> AdGuardClient:
    return AdGuardClient(server.url, server.username, decrypt_secret(server.password_enc),
                         timeout=settings.adguard_timeout_seconds, verify=verify_for(server.tls_cert))


async def _read(client: AdGuardClient) -> tuple[list[str], str]:
    """(the upstream list, the upstream file if one is configured). A file means AdGuard Home does not use the list."""
    info = await client.dns_info()
    return _clean_list(info.get("upstream_dns")), str(info.get("upstream_dns_file") or "").strip()


async def _prove_dot(session: Session, server: Server, bootstrap: list[str]) -> dict:
    try:
        return await unbound_dot.prove(session, server, bootstrap)
    except unbound_dot.Invalid as exc:
        raise Invalid(str(exc)) from exc


async def _bootstrap(client: AdGuardClient) -> list[str]:
    """AdGuard Home's own bootstrap servers: what it uses to find the address of a hostname upstream (read from AdGuard Home, never assumed)."""
    info = await client.dns_info()
    return _clean_list(info.get("bootstrap_dns"))


FILE_BASED = ("AdGuard Home takes its upstreams from a file ({file}), so the list this change would write is not the one it uses. "
              "Nothing was changed; move the upstreams into AdGuard Home's own list first.")


def _no_file(file: str) -> None:
    if file:
        raise Invalid(FILE_BASED.format(file=file[:120]))


def _own_listener(own_addrs: set[str], own_port: int, port: int) -> bool:
    """True when 127.0.0.1:port or [::1]:port is a socket AdGuard Home itself listens on (an immediate loop)."""
    return port == own_port and (not own_addrs or bool(own_addrs & {"127.0.0.1", "::1", "0.0.0.0", "::"}))


def _own_addresses(status: dict, server: Server) -> tuple[set[str], int]:
    port = int(status.get("dns_port") or server.dns_port or 53)
    return {str(a) for a in (status.get("dns_addresses") or [])}, port


# --------------------------------------------------------------------------- #
# the fresh proof from the host
# --------------------------------------------------------------------------- #
async def fetch_proof(session: Session, server: Server) -> dict:
    """Ask the agent NOW. Whatever it answers is judged below; a missing or failing answer is a refusal, never a fallback to a cached report."""
    agent = session.get(Agent, server.agent_id) if server.agent_id else None
    if agent is None or CAP_PROOF not in agent_capabilities(agent.info or {}):
        raise Invalid(REFUSAL_TEXT["no_proof_capability"])
    url = agent.url
    session.commit()
    try:
        async with AgentClient(url, timeout=PROOF_TIMEOUT) as client:
            proof = await client.unbound_upstream_proof()
    except AgentError as exc:
        raise Invalid(f"The host could not prove Unbound ready right now ({exc}). Nothing was changed.") from exc
    if not isinstance(proof, dict):
        raise Invalid("The host's proof was not understood. Nothing was changed.")
    return proof


def _fleet_endpoints(session: Session) -> dict[tuple[str, int], str]:
    """Every (host, DNS port) the fleet's AdGuard Homes answer on, as far as the manager knows: the host of each server's URL and the
    address of its agent. A forward target equal to one of these sends Unbound's queries back to an AdGuard Home."""
    out: dict[tuple[str, int], str] = {}
    for s in session.exec(select(Server)).all():
        port = int(s.dns_port or 53)
        host = (urlparse(s.url).hostname or "").strip("[]").lower()
        if host:
            out[(host, port)] = s.name
        if s.agent_id is not None:
            a = session.get(Agent, s.agent_id)
            if a is not None and a.address:
                out[(str(a.address).strip("[]").lower(), port)] = s.name
    return out


def _target(addr: str, tls: bool) -> tuple[str, int] | None:
    """ip[@port][#auth-name] as Unbound writes it. None when it cannot be understood (and so cannot be proved harmless)."""
    a = addr.split("#", 1)[0].strip()
    port = 853 if tls else 53
    if "@" in a:
        a, p = a.rsplit("@", 1)
        if not p.isdigit() or not 0 < int(p) < 65536:
            return None
        port = int(p)
    try:
        ip = ipaddress.ip_address(a.strip("[]"))
    except ValueError:
        return None
    return str(ip).lower(), port


def judge_forwarding(session: Session, server: Server, zones: Any, own_addrs: set[str], own_port: int) -> tuple[list[str], list[dict]]:
    """Reasons that forbid the integration, and one row per zone for the page. Only evidence counts: an incomplete or unreadable answer is a reason."""
    reasons: list[str] = []
    rows: list[dict] = []
    if not isinstance(zones, dict) or zones.get("complete") is not True or zones.get("config_valid") is not True:
        why = "; ".join(str(i) for i in (zones or {}).get("issues", [])[:3]) if isinstance(zones, dict) else ""
        return ["The host could not read the whole Unbound configuration, so forwarding back to AdGuard Home cannot be ruled out" + (f" ({why})" if why else "") + "."], rows
    if int(zones.get("views") or 0) > 0:
        reasons.append("Unbound's configuration uses views, which can route a client to other data. That cannot be proved loop-free here.")
    fleet = _fleet_endpoints(session)
    own = {(a.lower(), own_port) for a in own_addrs}
    for z in zones.get("zones") or []:
        targets = []
        verdict = "ok"
        if z.get("hosts"):
            verdict = "host_name"
            reasons.append(f"The {z.get('kind')}-zone \"{z.get('name')}\" forwards to a host name ({z['hosts'][0]}); where it leads cannot be proved here.")
        for addr in z.get("addrs") or []:
            t = _target(addr, bool(z.get("tls")))
            if t is None:
                verdict = "unreadable"
                reasons.append(f"The {z.get('kind')}-zone \"{z.get('name')}\" has a target that cannot be read ({str(addr)[:60]}).")
                continue
            ip, port = t
            loopback = ipaddress.ip_address(ip).is_loopback or ipaddress.ip_address(ip).is_unspecified
            hit = None
            if loopback and port == own_port:
                hit = server.name
            elif (ip, port) in fleet:
                hit = fleet[(ip, port)]
            elif (ip, port) in own:
                hit = server.name
            if hit:
                verdict = "loop"
                reasons.append(f"The {z.get('kind')}-zone \"{z.get('name')}\" forwards to {ip}:{port}, the DNS listener of {hit}. That is a loop.")
            targets.append(f"{ip}:{port}")
        rows.append({"kind": z.get("kind"), "name": z.get("name"), "targets": targets, "verdict": verdict})
    return reasons, rows


def evaluate_proof(session: Session, server: Server, proof: dict, *, port: int | None, ipv6: bool, own_addrs: set[str], own_port: int,
                   now: datetime | None = None) -> dict:
    """Judge the host's answer. Returns {ready, reasons, checks, forwarding, config_sha256, checked_at}; every reason is a sentence."""
    reasons: list[str] = []
    ver = proof.get("verification")
    checks: dict[str, str] = {}
    if not isinstance(ver, dict) or not isinstance(ver.get("checks"), list):
        return {"ready": False, "reasons": ["The host's proof did not carry its verification."], "checks": {}, "forwarding": [], "config_sha256": None, "checked_at": None}
    age = _age(ver.get("checked_at") or proof.get("checked_at"), now)
    if age is None or abs(age) > PROOF_MAX_SKEW:
        reasons.append("The proof carries no usable time, or its clock is more than five minutes from this manager's.")
    for c in ver["checks"]:
        if isinstance(c, dict) and c.get("id"):
            checks[str(c["id"])] = str(c.get("status") or "")
    for cid in REQUIRED_CHECKS:
        st = checks.get(cid)
        if st != "passed":
            reasons.append(f"{cid.replace('_', ' ')}: {st or 'not reported'}.")
    for c in ver["checks"]:
        if isinstance(c, dict) and c.get("status") == "failed" and not c.get("advisory") and str(c.get("id")) not in REQUIRED_CHECKS:
            reasons.append(f"{str(c.get('id')).replace('_', ' ')}: failed.")
    if ver.get("ready") is not True:
        reasons.append("The host does not report Unbound ready.")
    if ver.get("dns_checked") is not True:
        reasons.append("The host did not run the DNS checks.")
    if ver.get("unsafe"):
        reasons.append("The host reports an unsafe listener: " + str(ver.get("unsafe"))[:120])
    if port is not None:
        have = {(str(li.get("proto")), str(li.get("addr")), int(li.get("port") or 0)) for li in proof.get("listeners") or [] if isinstance(li, dict)}
        for addr in (["127.0.0.1"] + (["::1"] if ipv6 else [])):
            for proto in ("tcp", "udp"):
                if (proto, addr, port) not in have:
                    reasons.append(f"Unbound is not listening on {proto} {addr}:{port} (read from the host's sockets just now).")
    zone_reasons, rows = judge_forwarding(session, server, proof.get("zones"), own_addrs, own_port)
    reasons += zone_reasons
    zones = proof.get("zones") if isinstance(proof.get("zones"), dict) else {}
    return {"ready": not reasons, "reasons": reasons, "checks": checks, "forwarding": rows,
            "config_sha256": zones.get("config_sha256"), "checked_at": ver.get("checked_at"), "auth_zones": int(zones.get("auth_zones") or 0)}


def cached_readiness(session: Session, server: Server, cfg: UnboundConfig | None) -> dict:
    """What the host last REPORTED (the background check). Shown for orientation only; no change is ever made from it."""
    out: dict[str, Any] = {"ready": False, "source": "last_report", "checked_at": None, "age_seconds": None, "fresh": False, "checks": {}, "reasons": []}
    if cfg is None or not cfg.managed:
        out["reasons"].append("not_managed" if cfg is not None else "no_unbound")
        return out
    v = unbound_install.view(session, server)
    ver = v.get("verification") or {}
    out.update(checked_at=ver.get("checked_at"), age_seconds=ver.get("age_seconds"), fresh=not ver.get("stale", True))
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


def _targets(session: Session, server: Server, cfg: UnboundConfig | None) -> dict:
    """The loopback port Unbound is installed on and any other loopback plain port a discovery saw; the host's sockets decide at proof time."""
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
        planned = int(((cfg.install or {}).get("intent") or {}).get("port") or unbound_install.DEFAULT_PORT)
        if planned != server.dns_port and planned not in candidates:
            candidates = sorted([*candidates, planned])
        if (((cfg.install or {}).get("intent") or {}).get("ipv6") or "auto") != "no" and planned not in ipv6_ports and planned in candidates:
            ipv6_ports = sorted([*ipv6_ports, planned])      # offered; the host's sockets decide at proof time
    return {"candidates": candidates, "ipv6_ports": ipv6_ports, "planned_port": planned,
            "default_port": planned if planned in candidates else (candidates[0] if len(candidates) == 1 else None),
            "observed_at": ok.observed_at.isoformat() if ok and ok.observed_at else None}


# --------------------------------------------------------------------------- #
# reconciliation: an operation whose outcome is not known is settled by READING, never by sending again
# --------------------------------------------------------------------------- #
def _classify(op: dict, back: list[str]) -> str:
    if back == op["after"]:
        return "applied"
    ours = op.get("entries") or []
    if op["action"] == "restore":
        gone = not any(e in back for e in ours)
        if gone and all(x in back for x in op["after"]) and back != op["before"]:
            return "applied_unverified"      # our entries are gone and everything that was to come back is there; the operator added more
        if back == op["before"]:
            return "not_applied"
        return "diverged"                    # some of our entries remain, or some of the previous list did not come back: an incomplete restore
    if ours and all(e in back for e in ours):
        return "applied_unverified"          # AdGuard Home keeps our entries but not the list exactly as written (normalised or edited)
    if back == op["before"]:
        return "not_applied"
    return "diverged"


def _recovery(state: dict, op: dict, kind: str, observed: list[str] | None, note: str) -> None:
    """Keep what is needed to put things right by hand when an operation ended in a state nobody can finish automatically: what was
    there before, what was meant, what was seen, and the list a withdrawal would bring back. Later operations never drop it; only a
    completed withdrawal marks it resolved, and only the oldest resolved ones are dropped when there are too many."""
    rec = {"id": op["id"], "at": utcnow().isoformat(), "kind": kind, "action": op["action"], "before": op.get("before"), "after": op.get("after"),
           "observed": observed, "entries": op.get("entries") or [], "previous": state.get("previous"), "previous_after": op.get("previous_after"),
           "note": note[:300], "resolved_at": None}
    recs = [r for r in (state.get("recovery") or []) if r.get("id") != rec["id"]] + [rec]
    while len(recs) > MAX_RECOVERY:
        drop = next((i for i, r in enumerate(recs) if r.get("resolved_at")), 0)
        recs.pop(drop)
    state["recovery"] = recs


def _close(state: dict, op: dict, outcome: str, observed: list[str] | None, actor: str, note: str) -> None:
    """Record the end of an operation and, for an applied one, the new integration state."""
    op = dict(op)
    op.update(state=outcome, finished_at=utcnow().isoformat(), observed=observed, note=note[:300])
    state["operation"] = op
    if outcome in ("applied", "applied_unverified"):
        if op["action"] == "restore":
            state.update(mode="off", entries=[], previous=None, applied_list=None, applied_at=utcnow().isoformat(), applied_by=op["by"])
            state.pop("transport", None)
            for r in state.get("recovery") or []:
                if not r.get("resolved_at"):
                    r["resolved_at"] = utcnow().isoformat()
        else:
            state.update(mode=op["action"], entries=op["entries"], applied_list=observed if outcome == "applied_unverified" else op["after"],
                         applied_at=utcnow().isoformat(), applied_by=op["by"], previous=op["previous_after"], transport=op.get("transport") or "plain")
    elif outcome == "diverged":
        _recovery(state, op, "incomplete_restore" if op["action"] == "restore" else "diverged", observed, note)
    elif outcome == "failed" and op.get("late_write_possible"):
        _recovery(state, op, "late_write_possible", observed, note)
    _note(state, op["action"], outcome, actor, note)


async def reconcile(session: Session, server: Server, actor: str = "reconcile") -> dict | None:
    """Settle an open operation by reading AdGuard Home. Returns the operation when it is still open (younger than its lease, AdGuard Home
    cannot be read, its upstreams now come from a file, or an unanswered write has not been quiet for long enough), None when there was
    nothing to settle or it is closed now. Never writes to AdGuard Home.

    A list that is still the old one is NOT proof that a write whose answer was lost failed: the request may arrive late. Such an operation
    stays open (and blocks new changes) until the list has been read unchanged on several occasions, a while after the attempt; it is then
    closed as failed with the possibility of a late write recorded, never as a certain failure."""
    doc = Doc(session, server.id)            # the revision is taken before AdGuard Home is asked anything
    state = doc.state
    op = _open_op(state)
    if op is None:
        return None
    age = _age(op.get("updated_at") or op.get("started_at"))
    if op["state"] != "ambiguous" and age is not None and age < OP_LEASE_SECONDS:
        return op
    client = _client(server)
    try:
        back, file = await _read(client)
    except (AdGuardError, Invalid):
        return op
    finally:
        await client.aclose()
    if file:
        # the list that was read is not the one AdGuard Home uses, so it says nothing about the outcome: wait, and say why
        op = dict(op, state="ambiguous" if op["state"] != "started" else "started", updated_at=utcnow().isoformat(),
                  note=("AdGuard Home now takes its upstreams from a file (" + file[:120] + "), so its list cannot show whether this change took effect. "
                        "Remove that setting in AdGuard Home; the outcome is then settled by reading it. Nothing was sent again."))
        state["operation"] = op
        try:
            doc.save()
        except Invalid:
            pass
        return op
    verdict = _classify(op, back)
    if verdict == "not_applied" and op["state"] != "started":
        now = utcnow()
        q = dict(op.get("quiet") or {})
        q.setdefault("first", now.isoformat())
        q["last"] = now.isoformat()
        q["reads"] = int(q.get("reads") or 0) + 1
        since = _age(op.get("write_at") or op.get("started_at"), now) or 0
        spread = (_age(q["first"], now) or 0)
        if since >= QUIET_SECONDS and q["reads"] >= QUIET_MIN_READS and spread >= QUIET_SPREAD:
            op = dict(op, late_write_possible=True, quiet=q)
            _close(state, op, "failed", back, actor,
                   f"AdGuard Home's list was still the previous one on {q['reads']} reads over {int(spread)} s, the last {int(since)} s after the attempt. "
                   "The write is recorded as not applied; a very late arrival cannot be excluded, and it will be noticed if it happens. Nothing was sent again.")
        else:
            op = dict(op, state="ambiguous", quiet=q, updated_at=now.isoformat(),
                      note="AdGuard Home's list is still the previous one, but the write's answer was lost and it may still arrive. It is read again later; nothing was sent again.")
            state["operation"] = op
        try:
            doc.save()
        except Invalid:
            return op
        return None if state["operation"]["state"] not in OPEN_OPS else state["operation"]
    if op["state"] == "started" and verdict == "not_applied":
        _close(state, op, "failed", back, actor, "The change was started but never written; AdGuard Home still has the previous list.")
    elif verdict == "diverged":
        _close(state, op, "diverged", back, actor, "AdGuard Home's list is neither the one before nor the one after this change. It was left as it is; the details are kept as a recovery record.")
    else:
        _close(state, op, verdict, back, actor, "Settled by reading AdGuard Home's list; nothing was sent again.")
    try:
        doc.save()
    except Invalid:
        return op
    return None


# --------------------------------------------------------------------------- #
# reading
# --------------------------------------------------------------------------- #
async def view(session: Session, server: Server) -> dict:
    existing = unbound.get_config(session, server.id)
    if existing is not None and _open_op(_state(existing)):
        await reconcile(session, server)
    cfg = unbound.get_config(session, server.id)
    state = _state(cfg)
    why_add, why_restore = _available(session, server)
    mode = state.get("mode") or "off"
    why = why_add if mode == "off" else why_restore
    out: dict[str, Any] = {
        "server_id": server.id, "available": why is None,
        "refusal": {"code": why, "text": REFUSAL_TEXT[why]} if why else None,
        "can_add": why_add is None, "can_restore": mode != "off" and why_restore is None,
        "mode": mode, "transport": state.get("transport") or "plain" if mode != "off" else None, "entries": state.get("entries") or [], "previous": state.get("previous"),
        "applied_at": state.get("applied_at"), "applied_by": state.get("applied_by"),
        "readiness": cached_readiness(session, server, cfg), "targets": _targets(session, server, cfg),
        "preview": ({k: v for k, v in state["preview"].items() if k != "_body"} if state.get("preview") else None),
        "operation": state.get("operation"), "recovery": list(reversed(state.get("recovery") or [])),
        "history": list(reversed(state.get("history") or [])),
        "never": NEVER, "adguard": {"reachable": None, "upstreams": None, "file": None, "error": None}, "observations": [],
    }
    if why_add and why_restore:
        return out
    client = _client(server)
    try:
        cur, file = await _read(client)
        out["adguard"].update(reachable=True, upstreams=cur, file=file or None)
    except (AdGuardError, Invalid) as exc:
        out["adguard"].update(reachable=False, error=str(exc)[:200])
        return out
    finally:
        await client.aclose()
    obs = out["observations"]
    if not file and await _late_landing(session, server, state, cur):
        return await view(session, server)          # the record now matches what AdGuard Home has; show that
    if file:
        obs.append({"code": "file_based", "text": FILE_BASED.format(file=file[:120])})
    if mode != "off":
        ours = out["entries"]
        if not all(e in cur for e in ours):
            obs.append({"code": "entries_missing", "text": "AdGuard Home's upstream list no longer contains the entry AdGuard Admin added. Nothing was changed; withdraw the integration to clear the record, or add it again on purpose."})
        elif cur != state.get("applied_list"):
            obs.append({"code": "edited_since", "text": "The upstream list was edited after AdGuard Admin changed it. Those edits are kept; a restore will not discard them."})
        if state.get("transport") == "dot":
            dv = (cfg.dot or {}) if cfg else {}
            st = dv.get("status") or {}
            if not st.get("listening") or st.get("problems") or not (st.get("certificate") or {}).get("fingerprint"):
                obs.append({"code": "dot_unavailable", "text": "The DoT listener is not verified right now. AdGuard Home's upstreams were NOT changed; AdGuard Admin never switches them by itself. "
                            "Withdraw the integration (previewed and approved by you) to return AdGuard Home to its previous list."})
        if not out["readiness"]["ready"]:
            obs.append({"code": "unbound_not_ready", "text": "Unbound is not verified ready right now. AdGuard Home's upstreams were NOT changed; AdGuard Admin never switches them by itself. You can withdraw the integration at any time."})
    return out


async def _late_landing(session: Session, server: Server, state: dict, cur: list[str]) -> bool:
    """A write recorded as not applied (its answer was lost, and the list stayed unchanged long enough) arrived after all: AdGuard Home now has
    exactly the list that change intended. The record is brought in line with what is there. This reads and records; it writes nothing to
    AdGuard Home."""
    op = state.get("operation") or {}
    if op.get("state") != "failed" or not op.get("late_write_possible") or op.get("action") == "restore" or cur != op.get("after"):
        return False
    if (state.get("mode") or "off") != op.get("mode_before"):
        return False
    doc = Doc(session, server.id)
    op = dict(doc.state.get("operation") or {})
    if op.get("state") != "failed" or not op.get("late_write_possible"):
        return False
    _close(doc.state, dict(op, late_write_possible=False), "applied_unverified", cur, "reconcile",
           "The write recorded as not applied arrived late: AdGuard Home now has the list it was meant to. The record now says so.")
    for r in doc.state.get("recovery") or []:
        if r.get("id") == op.get("id") and not r.get("resolved_at"):
            r["resolved_at"] = utcnow().isoformat()
    try:
        doc.save()
    except Invalid:
        return False
    return True


# --------------------------------------------------------------------------- #
# preview
# --------------------------------------------------------------------------- #
def validate_request(action: str, port: int | None, ipv6: bool, confirm_replace: bool, transport: str = "plain") -> dict:
    if action not in ACTIONS:
        raise Invalid(f"action must be one of {', '.join(ACTIONS)}")
    if transport not in TRANSPORTS:
        raise Invalid(f"transport must be one of {', '.join(TRANSPORTS)}")
    if action == "restore":
        return {"action": action, "port": None, "ipv6": False, "confirm_replace": False}
    if transport == "dot":
        # DoT has one fixed loopback port and one name; neither is chosen per request.
        return {"action": action, "port": unbound_dot.DOT_PORT, "ipv6": False, "confirm_replace": bool(confirm_replace) and action == "replace", "transport": "dot"}
    if port is None or not 1024 <= int(port) <= 65535:
        raise Invalid("Choose the loopback port Unbound answers on (1024 to 65535).")
    return {"action": action, "port": int(port), "ipv6": bool(ipv6), "confirm_replace": bool(confirm_replace) and action == "replace"}   # transport appears only for DoT


def _build_restore(state: dict, current: list[str]) -> tuple[list[str], list[str]]:
    """The list after a withdrawal. Whatever the operator did to the list since we changed it stays; only our entries go and, after a
    replacement, the entries it removed come back (around anything added since)."""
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
    action = req["action"]
    why = refusal(session, server, action)
    if why:
        raise Invalid(REFUSAL_TEXT[why])
    if _open_op(Doc(session, server.id).state):
        await reconcile(session, server)
    doc = Doc(session, server.id)        # the revision this preview is bound to: taken before AdGuard Home or the agent is asked anything
    state = doc.state
    if _open_op(state):
        raise Invalid("An earlier change is still being settled (its outcome is not known yet). Wait for it, or look at AdGuard Home; nothing was changed.")
    mode = state.get("mode") or "off"
    warnings: list[str] = []

    client = _client(server)
    try:
        try:
            current, file = await _read(client)
            status = await client.status()
            bootstrap = await _bootstrap(client) if req.get("transport") == "dot" else []
        except AdGuardError as exc:
            raise Invalid(f"AdGuard Home could not be read: {exc}. Nothing was changed.") from exc
    finally:
        await client.aclose()
    _no_file(file)
    own_addrs, own_port = _own_addresses(status, server)
    transport = req.get("transport") or "plain"
    dot_ev: dict[str, Any] | None = None

    proof_info: dict[str, Any] = {}
    noop = False
    if action == "restore":
        entries = list(state.get("entries") or [])
        after, warns = _build_restore(state, current)
        warnings += warns
        if not after:
            raise Invalid("Restoring would leave AdGuard Home with no upstream at all. Nothing is changed; add an upstream first.")
        noop = after == current
        if noop:
            warnings.append("AdGuard Home's list already has none of the entries AdGuard Admin added. Withdrawing only clears AdGuard Admin's record; nothing is written to AdGuard Home.")
        previous_after = None
    else:
        port = req["port"]
        if transport == "dot":
            # DoT first: fresh listener, certificate, hostname and loopback-resolution evidence. Then the ordinary plain-DNS proof, on the plain
            # port the host itself reported, because the DoT upstream is only as good as the Unbound behind it.
            dot_ev = await _prove_dot(session, server, bootstrap)
            if own_port == unbound_dot.DOT_PORT and (not own_addrs or own_addrs & {"127.0.0.1", "::1", "0.0.0.0", "::"}):
                raise Invalid("AdGuard Home itself listens on the DoT port; pointing it there would be a loop.")
            plain_port = int(dot_ev["plain_port"] or 0)
            if not 1024 <= plain_port <= 65535 or _own_listener(own_addrs, own_port, plain_port):
                raise Invalid("The host did not report a usable plain DNS port for Unbound. Nothing is changed.")
        elif _own_listener(own_addrs, own_port, port):
            raise Invalid("That address is AdGuard Home's own DNS listener: pointing AdGuard Home at itself would be a loop.")
        proof = await fetch_proof(session, server)
        ev = evaluate_proof(session, server, proof, port=int(dot_ev["plain_port"]) if dot_ev else port, ipv6=req["ipv6"], own_addrs=own_addrs, own_port=own_port)
        if not ev["ready"]:
            raise Invalid("Unbound is not proved ready and loop-free right now: " + " ".join(ev["reasons"][:6]) + " Nothing is changed.")
        proof_info = {"checked_at": ev["checked_at"], "config_sha256": ev["config_sha256"], "forwarding": ev["forwarding"], "auth_zones": ev["auth_zones"],
                      "checks": ev["checks"]}
        if dot_ev:
            proof_info["dot"] = {k: dot_ev[k] for k in ("tls_name", "fingerprint", "not_after", "addresses", "bootstrap", "plain_port", "checked_at")}
            entries = [dot_ev["entry"]]
        else:
            entries = entries_for(port, req["ipv6"])
        if mode != "off" and action == "add":
            raise Invalid("Unbound is already integrated with AdGuard Home on this server. Restore first, or choose replace.")
        if mode == "replace":
            raise Invalid("The replacement is already in place. Restore first to change it.")
        clash = [e for e in entries if e in current and e not in (state.get("entries") or [])]
        if clash:
            raise Invalid("AdGuard Home already lists " + ", ".join(clash) + " as an operator entry. AdGuard Admin does not take ownership of an existing entry; remove it there first.")
        if action == "add":
            after = current + entries
        else:
            if not req["confirm_replace"]:
                raise Invalid("Replacing removes every current upstream. Confirm the replacement explicitly to see the preview.")
            after = list(entries)
            dropped = [x for x in current if x not in entries]
            warnings.append(f"{len(dropped)} current upstream entries (including any per-domain rules) will be removed; they are kept for restore.")
        # Edits the operator made after an earlier add are part of what a later restore must bring back, so they join the kept list now.
        previous_after = [x for x in current if x not in (state.get("entries") or [])] if mode != "off" else list(current)
        if after == current:
            raise Invalid("The list would not change.")
    removed = [x for x in current if x not in after]
    added = [x for x in after if x not in current]
    body = {"server_id": server.id, "action": action, "before": current, "after": after, "entries": entries, "noop": noop,
            "confirm_replace": req["confirm_replace"], "mode_before": mode, "previous_after": previous_after,
            "proof_config_sha256": proof_info.get("config_sha256"), "transport": "plain" if action == "restore" else transport,
            "dot": ({k: proof_info["dot"][k] for k in ("tls_name", "fingerprint", "addresses")} if proof_info.get("dot") else None)}
    pv = {"hash": _hash(body), "action": action, "before": current, "after": after, "added": added, "removed": removed, "entries": entries,
          "port": req.get("port"), "ipv6": req["ipv6"], "transport": "plain" if action == "restore" else transport, "confirm_replace": req["confirm_replace"], "mode_before": mode,
          "mode_after": "off" if action == "restore" else action, "warnings": warnings, "noop": noop, "proof": proof_info or None,
          "created_at": utcnow().isoformat(), "by": actor, "_body": body}
    state["preview"] = pv
    _note(state, "preview", "created", actor, f"{action}: +{len(added)} -{len(removed)}")
    doc.save()                           # loses if anything touched the document while this preview waited
    return {k: v for k, v in pv.items() if k != "_body"}


def cancel_preview(session: Session, server: Server, preview_hash: str, actor: str) -> dict:
    doc = Doc(session, server.id)
    state = doc.state
    pv = state.get("preview")
    if not pv or pv.get("hash") != preview_hash:
        raise Invalid("That preview is not the current one (it may already be in use); nothing was cancelled.")
    state.pop("preview", None)
    _note(state, "preview", "cancelled", actor)
    doc.save()
    return {"cancelled": True}


# --------------------------------------------------------------------------- #
# apply
# --------------------------------------------------------------------------- #
async def apply(session: Session, server: Server, preview_hash: str, actor: str) -> dict:
    doc = Doc(session, server.id)
    if _open_op(doc.state):
        if await reconcile(session, server) is not None:
            raise Invalid("An earlier change is still being settled. Nothing was changed.")
        doc = Doc(session, server.id)
    state = doc.state
    pv = state.get("preview")
    # Everything below is judged on this document at this revision. The claim that follows the proof (the first save) is a compare-and-set on
    # it, so a cancel, another preview or another apply that happened while the host was being asked makes the claim lose, and nothing is sent.
    if not pv or pv.get("hash") != preview_hash:
        raise Stale("That preview is not the current one (it may have been cancelled or already used). Preview again; nothing was changed.")
    why = refusal(session, server, pv["action"])
    if why:
        raise Invalid(REFUSAL_TEXT[why])
    created = _age(pv.get("created_at"))
    if created is None or created > PREVIEW_TTL.total_seconds():
        state.pop("preview", None)
        doc.save()
        raise Stale("The preview is older than 30 minutes. Preview again; nothing was changed.")
    body = pv["_body"]
    if _hash(body) != preview_hash:
        raise Stale("The stored preview does not match its hash; nothing was changed.")
    if (state.get("mode") or "off") != pv["mode_before"]:
        raise Stale("The integration changed after this preview was made. Preview again; nothing was changed.")
    action, before, after, entries = pv["action"], pv["before"], pv["after"], pv["entries"]

    # 1. fresh proof from the host, judged now. It must describe the configuration the preview was made from.
    dot_now: dict | None = None
    if action != "restore":
        read_client = _client(server)
        try:
            try:
                status = await read_client.status()
            except AdGuardError as exc:
                raise Invalid(f"AdGuard Home could not be read: {exc}. Nothing was changed.") from exc
        finally:
            await read_client.aclose()
        own_addrs, own_port = _own_addresses(status, server)
        if body.get("transport") == "dot":
            bclient = _client(server)
            try:
                try:
                    boot = await _bootstrap(bclient)
                except AdGuardError as exc:
                    raise Invalid(f"AdGuard Home could not be read: {exc}. Nothing was changed.") from exc
            finally:
                await bclient.aclose()
            dot_now = await _prove_dot(session, server, boot)         # fresh again: the preview's evidence is not reused
            was = body.get("dot") or {}
            if dot_now["fingerprint"] != was.get("fingerprint") or dot_now["tls_name"] != was.get("tls_name") or dot_now["addresses"] != was.get("addresses"):
                raise Stale("The DoT certificate, name or the addresses it resolves to changed after the preview was made. Preview again; nothing was changed.")
            pv_port = int(dot_now["plain_port"] or 0)
        else:
            pv_port = pv["port"]
        proof = await fetch_proof(session, server)
        ev = evaluate_proof(session, server, proof, port=pv_port, ipv6=pv["ipv6"], own_addrs=own_addrs, own_port=own_port)
        if not ev["ready"]:
            raise Invalid("Unbound is no longer proved ready and loop-free: " + " ".join(ev["reasons"][:6]) + " Nothing was changed.")
        if ev["config_sha256"] != body.get("proof_config_sha256"):
            raise Stale("Unbound's configuration changed after the preview was made. Preview again; nothing was changed.")

    # 2. the operation record is committed BEFORE AdGuard Home is touched. This claim also takes the preview out, so a cancel or a second
    #    apply that arrives now finds nothing to act on, and the compare-and-set (on the revision read above) makes any other claim lose.
    op = {"id": str(uuid.uuid4()), "action": action, "preview_hash": preview_hash, "state": "started", "before": before, "after": after,
          "entries": entries, "mode_before": pv["mode_before"], "previous_after": body.get("previous_after"), "noop": bool(pv.get("noop")),
          "transport": body.get("transport") or "plain", "bootstrap": list(dot_now["bootstrap"]) if dot_now else [],
          "by": actor, "started_at": utcnow().isoformat(), "updated_at": utcnow().isoformat(), "observed": None, "note": ""}
    state.pop("preview", None)
    state["operation"] = op
    _note(state, action, "started", actor, f"+{len(pv['added'])} -{len(pv['removed'])}")
    doc.save()

    def fail(note: str, outcome: str = "failed", observed: list[str] | None = None) -> None:
        _close(doc.state, doc.state["operation"], outcome, observed, actor, note)
        doc.save()

    client = _client(server)
    try:
        try:
            current, file = await _read(client)
        except (AdGuardError, Invalid) as exc:
            fail(f"AdGuard Home could not be read: {exc}")
            raise Invalid(f"AdGuard Home could not be read: {exc}. Nothing was changed.") from exc
        if file:
            fail("file-based upstreams")
            _no_file(file)
        if current != before:
            fail("AdGuard Home's list changed after the preview")
            raise Stale("AdGuard Home's upstream list changed after the preview. Preview again; nothing was changed.")

        if action != "restore":
            try:
                boot = doc.state["operation"].get("bootstrap") or []
                res = await client.test_upstream_dns(entries, boot) if boot else await client.test_upstream_dns(entries)   # a plain upstream is tested exactly as before
            except AdGuardError as exc:
                fail(f"upstream test not possible: {exc}")
                raise Invalid(f"AdGuard Home could not test the new upstream: {exc}. Nothing was changed.") from exc
            bad = {e: (res.get(e) if isinstance(res, dict) else None) for e in entries
                   if not isinstance(res, dict) or str(res.get(e, "")).strip().upper() != "OK"}
            if bad:
                detail = "; ".join(f"{k}: {str(v)[:80] if v is not None else 'no result'}" for k, v in bad.items())
                fail("upstream test failed: " + detail)
                raise Invalid("AdGuard Home did not answer OK for every new upstream (" + detail + "). Nothing was changed.")

        if not doc.state["operation"]["noop"]:
            # read once more immediately before the write; the gap that remains is AdGuard Home's missing compare-and-set
            try:
                last, file2 = await _read(client)
            except (AdGuardError, Invalid) as exc:
                fail(f"AdGuard Home could not be read before the write: {exc}")
                raise Invalid(f"AdGuard Home could not be read before the write: {exc}. Nothing was changed.") from exc
            if file2 or last != before:
                fail("AdGuard Home changed just before the write")
                raise Stale("AdGuard Home's upstream list changed just before the write. Preview again; nothing was changed.")
            doc.step(state="writing", write_at=utcnow().isoformat())
            try:
                await client.set_dns_config({"upstream_dns": after})
            except Exception as exc:  # noqa: BLE001 - a lost response, a timeout or a refusal: the outcome is unknown until AdGuard Home is read
                doc.step(state="ambiguous", note=f"the write's answer was not received: {str(exc)[:160]}")
                outcome = await reconcile(session, server, actor)
                final = Doc(session, server.id).state.get("operation") or {}
                if outcome is not None or final.get("state") not in ("applied", "applied_unverified"):
                    raise Invalid("The change's outcome was not confirmed (" + str(final.get("state") or "unknown") + "): " + str(final.get("note") or "AdGuard Home could not be read") +
                                  " Nothing was sent again.") from exc
                return {"applied": True, "action": action, "mode": Doc(session, server.id).state.get("mode"), "before": before, "after": after, "verified": final["state"] == "applied"}
            try:
                back, file3 = await _read(client)
            except (AdGuardError, Invalid) as exc:
                doc.step(state="ambiguous", note=f"the read-back failed: {str(exc)[:160]}")
                raise Invalid("The change was sent but could not be read back; it will be settled by reading AdGuard Home. Nothing was sent again.") from exc
            if file3:
                doc.step(state="ambiguous", note="AdGuard Home now takes its upstreams from a file, so its list cannot show the outcome; it is settled by reading once that setting is removed.")
                raise Invalid("The change was sent, but AdGuard Home now takes its upstreams from a file, so the outcome cannot be read from the list. Nothing was sent again.")
            verdict = _classify(doc.state["operation"], back)
            if verdict in ("applied", "applied_unverified"):
                note = "verified by reading AdGuard Home back" if verdict == "applied" else "AdGuard Home keeps the entries but not the list exactly as written"
                _close(doc.state, doc.state["operation"], verdict, back, actor, note)
                doc.save()
            elif verdict == "not_applied":
                # the write was answered and the list is still the old one: AdGuard Home refused or ignored it. The answer came back, so this is not the lost-answer case.
                msg = "AdGuard Home answered the write but its list is still the previous one; the write did not take effect."
                _close(doc.state, doc.state["operation"], "failed", back, actor, msg)
                doc.save()
                raise Invalid(msg)
            else:
                msg = ("AdGuard Home's list is now neither the previous one nor the intended one. It was left as it is (never written over); "
                       "the details are kept as a recovery record.")
                _close(doc.state, doc.state["operation"], "diverged", back, actor, msg)
                doc.save()
                raise Invalid(msg)
        else:
            _close(doc.state, doc.state["operation"], "applied", current, actor, "AdGuard Home had none of the entries; only the record was cleared")
            doc.save()
    finally:
        await client.aclose()

    logger.warning("AdGuard upstream %s on %s by %s: +%d -%d", action, server.name, actor, len(pv["added"]), len(pv["removed"]))
    final = doc.state["operation"]
    return {"applied": True, "action": action, "mode": doc.state.get("mode"), "before": before, "after": after, "verified": final["state"] == "applied"}


async def reconcile_agent(session: Session, agent_id: int) -> None:
    """Periodic hook (after each reconcile pass of the agent): settle an operation a restart or a lost answer left open. Reads only."""
    for server in session.exec(select(Server).where(Server.agent_id == agent_id)).all():
        cfg = unbound.get_config(session, server.id)
        if cfg is not None and _open_op(_state(cfg)):
            try:
                await reconcile(session, server)
            except Exception:  # noqa: BLE001
                logger.exception("could not settle the open upstream operation of server %s", server.id)
