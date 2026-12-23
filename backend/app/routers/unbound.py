"""Read-only Unbound discovery for agent-managed DNS servers (R6.3 C1). See app.unbound.

There is deliberately no route that changes configuration: no PUT, PATCH or DELETE, and no adopt, install or apply action. The
only POST is `discover`, which asks the agent to look and records what it saw.
"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel
from sqlmodel import select

from .. import audit, unbound, unbound_adopt, unbound_config, unbound_dot, unbound_install, unbound_life, unbound_upstream
from ..capabilities import agent_capabilities
from ..deps import CurrentUser, RequireAdmin, SessionDep, cap_dep
from ..models import Agent, Server, UnboundObservation

RequireCap = cap_dep("servers")
router = APIRouter(prefix="/api/servers/{server_id}/unbound", tags=["unbound"])


def _server(session, server_id: int) -> Server:
    s = session.get(Server, server_id)
    if not s:
        raise HTTPException(status_code=404, detail="Server not found")
    return s


def _meta(row: UnboundObservation | None) -> dict | None:
    if row is None:
        return None
    return {"id": row.id, "observed_at": row.observed_at, "ok": row.ok, "state": row.state, "reason": row.reason, "error": row.error,
            "discovery_hash": row.discovery_hash, "agent_version": row.agent_version, "actor": row.actor}


def _view(session, server: Server) -> dict:
    cfg = unbound.get_config(session, server.id)
    last = unbound.latest(session, server.id)
    ok = unbound.latest(session, server.id, ok_only=True)
    agent = session.get(Agent, server.agent_id) if server.agent_id else None
    caps = agent_capabilities(agent.info) if agent else set()
    payload = ok.payload if ok else None
    host = (payload or {}).get("host") or {}
    return {
        "server_id": server.id,
        "agent_managed": server.agent_id is not None,
        # C2: installation is a separate, approval-gated flow (GET .../install); this flag stays the C1 meaning (no adoption or apply).
        "install_flow": {"available": unbound_install.refusal(session, server) is None and not (cfg.managed if cfg else False),
                         "refusal": unbound_install.refusal(session, server)},
        "mode": "managed" if (cfg and cfg.managed) else "read_only",
        # What the interface may offer. Everything beyond discovery is a later checkpoint and is false here, not hidden.
        "actions": {"discover": server.agent_id is not None, "adopt": unbound_adopt.refusal(session, server) is None and not (cfg.managed if cfg else False), "install": False, "apply": False, "restart": False},
        "config": {"state": cfg.state if cfg else "unknown", "managed": cfg.managed if cfg else False, "desired": cfg.desired if cfg else None,
                   "desired_hash": cfg.desired_hash if cfg else None, "observed_hash": cfg.observed_hash if cfg else None,
                   "last_observed_at": cfg.last_observed_at if cfg else None},
        "capability": {"name": unbound.CAP_UNBOUND_DISCOVERY,
                       "status": "unknown" if not agent or agent.info is None else ("listed" if unbound.CAP_UNBOUND_DISCOVERY in caps else "not_listed"),
                       "agent_version": agent.version if agent else None, "agent_last_seen": agent.last_seen if agent else None},
        "latest": _meta(last),
        "observation": payload,
        "observation_meta": _meta(ok),
        "support": unbound.support_for(host.get("os_id", ""), host.get("version_id", ""), host.get("arch", "")) if payload else None,
    }


@router.get("")
def read(server_id: int, _: CurrentUser, session: SessionDep):
    return _view(session, _server(session, server_id))


@router.get("/preview")
def preview(server_id: int, _: CurrentUser, session: SessionDep):
    server = _server(session, server_id)
    return unbound.preview(unbound.get_config(session, server.id), unbound.latest(session, server.id, ok_only=True))


@router.get("/observations")
def history(server_id: int, _: CurrentUser, session: SessionDep):
    _server(session, server_id)
    rows = session.exec(select(UnboundObservation).where(UnboundObservation.server_id == server_id)
                        .order_by(UnboundObservation.id.desc()).limit(unbound.KEEP_OBSERVATIONS)).all()
    return [_meta(r) for r in rows]


@router.post("/discover")
async def discover(server_id: int, user: RequireCap, session: SessionDep, request: Request):
    server = _server(session, server_id)
    if server.agent_id is None:
        raise HTTPException(status_code=409, detail="This server is not managed by an agent, so Unbound cannot be observed")
    try:
        row = await unbound.discover(session, server, user.username)
    except unbound.TooSoon:
        raise HTTPException(status_code=429, detail="A discovery just ran for this server; wait a few seconds")
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    audit.record(user.username, "unbound.discover", server.name, f"state={row.state} ok={row.ok} reason={row.reason} hash={(row.discovery_hash or '')[:12]}", request)
    session.expire_all()
    return _view(session, _server(session, server_id))


# --------------------------------------------------------------------------- #
# R6.3 C2: installation on a fresh host (default off; every change needs an administrator and an approval bound to a plan hash)
# --------------------------------------------------------------------------- #
class InstallRequest(BaseModel):
    threads: Optional[int] = None
    msg_cache_mib: Optional[int] = None
    rrset_cache_mib: Optional[int] = None
    ipv6: Optional[str] = None
    port: Optional[int] = None


class ApproveRequest(BaseModel):
    plan_hash: str


def _fail(exc: unbound_install.Invalid) -> HTTPException:
    return HTTPException(status_code=409, detail=str(exc))


@router.get("/install")
def install_read(server_id: int, _: CurrentUser, session: SessionDep):
    return unbound_install.view(session, _server(session, server_id))


@router.put("/install")
async def install_request(server_id: int, body: InstallRequest, user: RequireAdmin, session: SessionDep, request: Request):
    server = _server(session, server_id)
    try:
        settings = unbound_install.validate_intent(body.model_dump())
        unbound_install.request_install(session, server, settings, user.username)
    except unbound_install.Invalid as exc:
        raise _fail(exc)
    audit.record(user.username, "unbound.install.request", server.name, f"settings={settings}", request)
    await unbound_install.drive_server(session, server)  # learns the host's memory so the plan can be shown
    session.expire_all()
    return unbound_install.view(session, _server(session, server_id))


@router.post("/install/approve")
async def install_approve(server_id: int, body: ApproveRequest, user: RequireAdmin, session: SessionDep, request: Request):
    server = _server(session, server_id)
    try:
        unbound_install.approve(session, server, body.plan_hash, user.username)
    except unbound_install.Invalid as exc:
        raise _fail(exc)
    audit.record(user.username, "unbound.install.approve", server.name, f"plan={body.plan_hash[:12]}", request)
    await unbound_install.drive_server(session, server)
    session.expire_all()
    return unbound_install.view(session, _server(session, server_id))


@router.delete("/install")
def install_cancel(server_id: int, user: RequireAdmin, session: SessionDep, request: Request):
    server = _server(session, server_id)
    try:
        unbound_install.cancel_intent(session, server)
    except unbound_install.Invalid as exc:
        raise _fail(exc)
    audit.record(user.username, "unbound.install.cancel", server.name, "", request)
    return unbound_install.view(session, server)


@router.post("/install/retry")
async def install_retry(server_id: int, user: RequireAdmin, session: SessionDep, request: Request):
    server = _server(session, server_id)
    try:
        out = await unbound_install.retry(session, server)
    except unbound_install.Invalid as exc:
        raise _fail(exc)
    audit.record(user.username, "unbound.install.retry", server.name, "", request)
    return out


# --------------------------------------------------------------------------- #
# R6.3 C3: adoption of an EXISTING Unbound (observe, or one fragment file). Administrators only; every change is previewed, bound to a hash
# and audited. Nothing here restarts Unbound, edits an operator file, replaces a certificate or changes a listener.
# --------------------------------------------------------------------------- #
class AdoptPreviewRequest(BaseModel):
    level: str
    options: dict[str, str] = {}
    override: dict[str, bool] = {}


class AdoptApplyRequest(BaseModel):
    preview_hash: str


class AdoptReleaseRequest(BaseModel):
    remove_fragment: bool = False


def _adopt_fail(exc: unbound_adopt.Invalid) -> HTTPException:
    return HTTPException(status_code=409, detail=str(exc))


@router.get("/adopt")
def adopt_read(server_id: int, _: CurrentUser, session: SessionDep):
    return unbound_adopt.view(session, _server(session, server_id))


@router.post("/adopt/preview")
async def adopt_preview(server_id: int, body: AdoptPreviewRequest, user: RequireAdmin, session: SessionDep, request: Request):
    server = _server(session, server_id)
    try:
        out = await unbound_adopt.preview(session, server, body.level, body.options, body.override, user.username)
    except unbound_adopt.Invalid as exc:
        raise _adopt_fail(exc)
    audit.record(user.username, "unbound.adopt.preview", server.name, f"level={body.level} options={sorted(body.options)}", request)
    return out


@router.post("/adopt/apply")
async def adopt_apply(server_id: int, body: AdoptApplyRequest, user: RequireAdmin, session: SessionDep, request: Request):
    server = _server(session, server_id)
    try:
        out = await unbound_adopt.apply(session, server, body.preview_hash, user.username)
    except unbound_adopt.Invalid as exc:
        audit.record(user.username, "unbound.adopt.refused", server.name, str(exc)[:200], request)
        raise _adopt_fail(exc)
    audit.record(user.username, "unbound.adopt.apply", server.name, f"preview={body.preview_hash[:12]} state={out['state']}", request)
    return out


@router.post("/adopt/rollback")
async def adopt_rollback(server_id: int, user: RequireAdmin, session: SessionDep, request: Request):
    server = _server(session, server_id)
    try:
        out = await unbound_adopt.action(session, server, "rollback", user.username)
    except unbound_adopt.Invalid as exc:
        raise _adopt_fail(exc)
    audit.record(user.username, "unbound.adopt.rollback", server.name, f"state={out['state']}", request)
    return out


@router.post("/adopt/release")
async def adopt_release(server_id: int, body: AdoptReleaseRequest, user: RequireAdmin, session: SessionDep, request: Request):
    server = _server(session, server_id)
    try:
        out = await unbound_adopt.action(session, server, "release", user.username, remove_fragment=body.remove_fragment)
    except unbound_adopt.Invalid as exc:
        raise _adopt_fail(exc)
    audit.record(user.username, "unbound.adopt.release", server.name, f"remove_fragment={body.remove_fragment} state={out['state']}", request)
    return out


# --------------------------------------------------------------------------- #
# R6.3 C4: the managed configuration. Administrators only. The page edits a fixed catalog of options on an agent-owned file; every change is
# previewed, approved against the preview hash, the configuration revision and the host fingerprint, run by the agent, and WATCHED with GET
# requests until it has an outcome. Nothing here restarts Unbound, edits an operator file or touches a listener, certificate or upstream.
# --------------------------------------------------------------------------- #
class ConfigPreviewRequest(BaseModel):
    kind: str = "apply"
    set: dict[str, str] = {}
    unset: list[str] = []
    override: dict[str, bool] = {}
    expand: list[str] = []


class ConfigApplyRequest(BaseModel):
    preview_hash: str


def _config_fail(exc: unbound_config.Invalid) -> HTTPException:
    return HTTPException(status_code=409, detail=str(exc))


@router.get("/config")
def config_read(server_id: int, _: CurrentUser, session: SessionDep):
    return unbound_config.view(session, _server(session, server_id))


@router.post("/config/refresh")
async def config_refresh(server_id: int, user: RequireAdmin, session: SessionDep):
    try:
        return await unbound_config.refresh(session, _server(session, server_id))
    except unbound_config.Invalid as exc:
        raise _config_fail(exc)


@router.post("/config/preview")
async def config_preview(server_id: int, body: ConfigPreviewRequest, user: RequireAdmin, session: SessionDep, request: Request):
    server = _server(session, server_id)
    try:
        req = unbound_config.validate_request(body.kind, body.set, body.unset, body.override, body.expand)
        out = await unbound_config.preview(session, server, req, user.username)
    except unbound_config.Invalid as exc:
        raise _config_fail(exc)
    audit.record(user.username, "unbound.config.preview", server.name, f"kind={req['kind']} options={sorted([*req['set'], *req['unset']])}", request)
    return out


@router.post("/config/preview/cancel")
async def config_cancel_preview(server_id: int, body: ConfigApplyRequest, user: RequireAdmin, session: SessionDep, request: Request):
    server = _server(session, server_id)
    try:
        out = unbound_config.cancel_preview(session, server, body.preview_hash, user.username)
    except unbound_config.Invalid as exc:
        raise _config_fail(exc)
    audit.record(user.username, "unbound.config.preview_cancel", server.name, f"preview={body.preview_hash[:12]}", request)
    return out


@router.post("/config/apply", status_code=202)
async def config_apply(server_id: int, body: ConfigApplyRequest, user: RequireAdmin, session: SessionDep, request: Request):
    """202: the change is STARTED, not done. Read `open_operation` (or GET .../config/operations/{id}) for its outcome."""
    server = _server(session, server_id)
    try:
        out = await unbound_config.apply(session, server, body.preview_hash, user.username)
    except unbound_config.Invalid as exc:
        audit.record(user.username, "unbound.config.refused", server.name, str(exc)[:200], request)
        raise _config_fail(exc)
    op = (out.get("operations") or [{}])[0]
    action = "unbound.config.rollback" if op.get("kind") == "rollback" else "unbound.config.apply"
    audit.record(user.username, action, server.name, f"kind={op.get('kind')} preview={body.preview_hash[:12]} operation={op.get('id')}", request)
    return out


@router.get("/config/operations/{op_id}")
async def config_operation(server_id: int, op_id: str, _: CurrentUser, session: SessionDep):
    """Reconciliation by reading: the manager asks the agent what it recorded for this operation and keeps the answer. Never a second mutation."""
    server = _server(session, server_id)
    try:
        return await unbound_config.reconcile_op(session, server, op_id)
    except unbound_config.Invalid as exc:
        raise HTTPException(status_code=404, detail=str(exc))


# --------------------------------------------------------------------------- #
# R6.3 C7: operator-controlled lifecycle of a managed Unbound (update, release, remove configuration, uninstall)
# --------------------------------------------------------------------------- #
class LifeCheckRequest(BaseModel):
    refresh_index: bool = False


class LifePreviewRequest(BaseModel):
    kind: str


class LifeApplyRequest(BaseModel):
    preview_hash: str
    confirm: Optional[str] = None


def _life_fail(exc: unbound_life.Invalid) -> HTTPException:
    return HTTPException(status_code=409, detail=str(exc))


@router.get("/lifecycle")
def life_read(server_id: int, _: CurrentUser, session: SessionDep):
    return unbound_life.view(session, _server(session, server_id))


@router.post("/lifecycle/refresh")
async def life_refresh(server_id: int, user: RequireAdmin, session: SessionDep):
    try:
        return await unbound_life.refresh(session, _server(session, server_id))
    except unbound_life.Invalid as exc:
        raise _life_fail(exc)


@router.post("/lifecycle/check-updates")
async def life_check(server_id: int, body: LifeCheckRequest, user: RequireAdmin, session: SessionDep, request: Request):
    """Reads installed and offered versions. The package index is refreshed (an index update on the host) only when `refresh_index` is true."""
    server = _server(session, server_id)
    try:
        out = await unbound_life.check_updates(session, server, body.refresh_index, user.username)
    except unbound_life.Invalid as exc:
        raise _life_fail(exc)
    audit.record(user.username, "unbound.lifecycle.check_updates", server.name, f"refresh_index={body.refresh_index}", request)
    return out


@router.post("/lifecycle/preview")
async def life_preview(server_id: int, body: LifePreviewRequest, user: RequireAdmin, session: SessionDep, request: Request):
    server = _server(session, server_id)
    try:
        out = await unbound_life.preview(session, server, body.kind, user.username)
    except unbound_life.Invalid as exc:
        raise _life_fail(exc)
    audit.record(user.username, "unbound.lifecycle.preview", server.name, f"kind={body.kind}", request)
    return out


@router.post("/lifecycle/preview/cancel")
async def life_cancel_preview(server_id: int, user: RequireAdmin, session: SessionDep, request: Request):
    server = _server(session, server_id)
    try:
        out = unbound_life.cancel_preview(session, server, user.username)
    except unbound_life.Invalid as exc:
        raise _life_fail(exc)
    audit.record(user.username, "unbound.lifecycle.preview_cancel", server.name, "", request)
    return out


@router.post("/lifecycle/withdraw")
async def life_withdraw(server_id: int, user: RequireAdmin, session: SessionDep, request: Request):
    """Turns the managed Unbound off in the desired state. Nothing is removed from the host."""
    server = _server(session, server_id)
    try:
        out = await unbound_life.withdraw(session, server, user.username)
    except unbound_life.Invalid as exc:
        audit.record(user.username, "unbound.lifecycle.refused", server.name, f"withdraw: {str(exc)[:160]}", request)
        raise _life_fail(exc)
    audit.record(user.username, "unbound.lifecycle.withdraw", server.name, "managed Unbound turned off in the desired state", request)
    return out


@router.post("/lifecycle/resume")
async def life_resume(server_id: int, user: RequireAdmin, session: SessionDep, request: Request):
    server = _server(session, server_id)
    try:
        out = await unbound_life.resume(session, server, user.username)
    except unbound_life.Invalid as exc:
        raise _life_fail(exc)
    audit.record(user.username, "unbound.lifecycle.resume", server.name, "", request)
    return out


@router.post("/lifecycle/apply", status_code=202)
async def life_apply(server_id: int, body: LifeApplyRequest, user: RequireAdmin, session: SessionDep, request: Request):
    """202: the action is STARTED, not done. Read `open_operation` (or GET .../lifecycle/operations/{id}) for its outcome."""
    server = _server(session, server_id)
    try:
        out = await unbound_life.apply(session, server, body.preview_hash, body.confirm, user.username)
    except unbound_life.Invalid as exc:
        audit.record(user.username, "unbound.lifecycle.refused", server.name, str(exc)[:200], request)
        raise _life_fail(exc)
    op = (out.get("operations") or [{}])[0]
    audit.record(user.username, f"unbound.lifecycle.{op.get('kind')}", server.name, f"preview={body.preview_hash[:12]} operation={op.get('id')}", request)
    return out


@router.get("/lifecycle/operations/{op_id}")
async def life_operation(server_id: int, op_id: str, _: CurrentUser, session: SessionDep):
    server = _server(session, server_id)
    try:
        return await unbound_life.reconcile_op(session, server, op_id)
    except unbound_life.Invalid as exc:
        raise HTTPException(status_code=404, detail=str(exc))


# --------------------------------------------------------------------------- #
# R6.3 C5: AdGuard Home upstream integration (off by default; every change is previewed, hash-bound and explicit)
# --------------------------------------------------------------------------- #
class UpstreamPreviewRequest(BaseModel):
    action: str
    port: Optional[int] = None
    ipv6: bool = False
    confirm_replace: bool = False
    transport: str = "plain"


def _upstream_fail(exc: unbound_upstream.Invalid) -> HTTPException:
    return HTTPException(status_code=409, detail=str(exc))


@router.get("/upstream")
async def upstream_read(server_id: int, _: CurrentUser, session: SessionDep):
    """Read-only. It reads AdGuard Home's current list and changes nothing."""
    return await unbound_upstream.view(session, _server(session, server_id))


@router.post("/upstream/preview")
async def upstream_preview(server_id: int, body: UpstreamPreviewRequest, user: RequireAdmin, session: SessionDep, request: Request):
    server = _server(session, server_id)
    try:
        req = unbound_upstream.validate_request(body.action, body.port, body.ipv6, body.confirm_replace, body.transport)
        out = await unbound_upstream.preview(session, server, req, user.username)
    except unbound_upstream.Invalid as exc:
        audit.record(user.username, "unbound.upstream.refused", server.name, f"preview {body.action}: {str(exc)[:160]}", request)
        raise _upstream_fail(exc)
    audit.record(user.username, "unbound.upstream.preview", server.name, f"action={req['action']} +{len(out['added'])} -{len(out['removed'])}", request)
    return out


@router.post("/upstream/preview/cancel")
async def upstream_cancel(server_id: int, body: ConfigApplyRequest, user: RequireAdmin, session: SessionDep, request: Request):
    server = _server(session, server_id)
    try:
        out = unbound_upstream.cancel_preview(session, server, body.preview_hash, user.username)
    except unbound_upstream.Invalid as exc:
        raise _upstream_fail(exc)
    audit.record(user.username, "unbound.upstream.preview_cancel", server.name, f"preview={body.preview_hash[:12]}", request)
    return out


@router.post("/upstream/apply")
async def upstream_apply(server_id: int, body: ConfigApplyRequest, user: RequireAdmin, session: SessionDep, request: Request):
    """Writes only AdGuard Home's upstream_dns list, reads it back, and says what it did. Synchronous: AdGuard Home answers in seconds."""
    server = _server(session, server_id)
    try:
        out = await unbound_upstream.apply(session, server, body.preview_hash, user.username)
    except unbound_upstream.Invalid as exc:
        audit.record(user.username, "unbound.upstream.refused", server.name, str(exc)[:200], request)
        raise _upstream_fail(exc)
    audit.record(user.username, f"unbound.upstream.{out['action']}", server.name,
                 f"mode={out['mode']} entries_before={len(out['before'])} entries_after={len(out['after'])} preview={body.preview_hash[:12]}", request)
    return out


# --------------------------------------------------------------------------- #
# R6.3 C6: the local DNS-over-TLS listener (off by default; needs the operator's DoT authorization; never switches an AdGuard upstream)
# --------------------------------------------------------------------------- #
class DotRequest(BaseModel):
    enabled: bool
    tls_name: Optional[str] = None
    min_remaining_hours: Optional[int] = None


@router.get("/dot")
async def dot_read(server_id: int, _: CurrentUser, session: SessionDep, live: bool = False):
    """The wish, the authorization, the last status and (with live=true) a measurement taken now. Reads only."""
    return await unbound_dot.view(session, _server(session, server_id), live=live)


@router.put("/dot")
async def dot_set(server_id: int, body: DotRequest, user: RequireAdmin, session: SessionDep, request: Request):
    """Turn the DoT listener on or off. Turning it off is refused while AdGuard Home uses it; the agent does the work on its next pass."""
    server = _server(session, server_id)
    try:
        out = unbound_dot.set_desired(session, server, enabled=body.enabled, tls_name=body.tls_name,
                                      min_remaining_hours=body.min_remaining_hours, actor=user.username)
    except unbound_dot.Invalid as exc:
        audit.record(user.username, "unbound.dot.refused", server.name, f"enabled={body.enabled}: {str(exc)[:160]}", request)
        raise HTTPException(status_code=409, detail=str(exc))
    audit.record(user.username, "unbound.dot.enable" if body.enabled else "unbound.dot.disable", server.name,
                 f"name={(body.tls_name or '')[:80]} changed={out['changed']}", request)
    return await unbound_dot.view(session, server)


class DotTrustRequest(BaseModel):
    action: str
    hash: str = ""
    approve_restart: bool = False


@router.post("/dot/trust/preview")
async def dot_trust_preview(server_id: int, body: DotTrustRequest, _: RequireAdmin, session: SessionDep):
    """What making AdGuard Home trust the private DoT CA (or undoing that) would change on this host. Changes nothing."""
    try:
        return await unbound_dot.trust_preview(session, _server(session, server_id), body.action)
    except unbound_dot.Invalid as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@router.post("/dot/trust/apply")
async def dot_trust_apply(server_id: int, body: DotTrustRequest, user: RequireAdmin, session: SessionDep, request: Request):
    """Do one approved change: AdGuard Home on this one host restarts once, and everything goes back if plain DNS does not return."""
    server = _server(session, server_id)
    try:
        out = await unbound_dot.trust_apply(session, server, body.action, body.hash, body.approve_restart, user.username)
    except unbound_dot.Invalid as exc:
        audit.record(user.username, "unbound.dot.trust.refused", server.name, f"action={body.action[:20]}: {str(exc)[:160]}", request)
        raise HTTPException(status_code=409, detail=str(exc))
    audit.record(user.username, "unbound.dot.trust", server.name, f"action={out['action']} outcome={out['outcome']} preview={body.hash[:12]}", request)
    return out
