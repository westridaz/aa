"""The agent's readiness probe as an identified AdGuard Home client (R6.2.7).

The DoH gateway asks its own AdGuard Home for the root NS record every five seconds. Sent as /dns-query/<ClientID>,
AdGuard Home can tell that probe apart from real traffic. With a matching *persistent* client carrying
``ignore_querylog`` and ``ignore_statistics`` it leaves the probe out of its own query log and statistics. That was
verified against real AdGuard Home v1.0.2 and v0.107.73 (same behaviour, also after a restart).

This module owns the one managed client. Rules:

* Only the exact client (name AND id) is ever created, changed or removed; every operator-made client is left alone.
* An operator client that already uses the id, or the managed name with other ids, is a conflict: reported, never
  touched, and the probe stays unidentified.
* Access lists are only READ. An allow-list or deny-list that would refuse the id is reported, never altered.
* The agent is told to use the id only when the client is verified present with the wanted flags, and readiness never
  depends on it (the agent falls back to the unidentified probe and still requires NOERROR).
* Query-log exclusion is verified from the server's own log; statistics exclusion is verified by reading the client
  back, because AdGuard Home exposes no per-client statistics to check against. Nothing is estimated or subtracted.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone

from sqlmodel import Session

from .adguard_client import AdGuardClient, AdGuardError
from .models import AppSetting
from .sync_settings import client_differs, client_payload

PROBE_CLIENT_ID = "aa-health-probe"
PROBE_CLIENT_NAME = "AdGuard Admin health check"
PROBE_INTERVAL_SECONDS = 5
SETTINGS_KEY = "health_identity"
STATUS_PREFIX = "health_identity_status:"
DEFAULTS = {"enabled": True, "exclude_querylog": True, "exclude_statistics": True}
# How long after the client was first verified before probe entries in the log count as "not excluded".
GRACE = timedelta(seconds=60)


def get_settings(session: Session) -> dict:
    row = session.get(AppSetting, SETTINGS_KEY)
    raw = row.value if row and isinstance(row.value, dict) else {}
    return {k: bool(raw.get(k, v)) for k, v in DEFAULTS.items()}


def set_settings(session: Session, changes: dict) -> dict:
    cur = get_settings(session)
    for k in DEFAULTS:
        if k in changes:
            if not isinstance(changes[k], bool):
                raise ValueError(f"{k} must be true or false")
            cur[k] = changes[k]
    row = session.get(AppSetting, SETTINGS_KEY)
    if row is None:
        session.add(AppSetting(key=SETTINGS_KEY, value=cur))
    else:
        row.value = cur
        session.add(row)
    session.commit()
    return cur


def get_status(session: Session, server_id: int) -> dict:
    row = session.get(AppSetting, STATUS_PREFIX + str(server_id))
    return dict(row.value) if row and isinstance(row.value, dict) else {}


def put_status(session: Session, server_id: int, status: dict | None) -> None:
    row = session.get(AppSetting, STATUS_PREFIX + str(server_id))
    if status is None:
        if row is not None:
            session.delete(row)
        return
    if row is None:
        session.add(AppSetting(key=STATUS_PREFIX + str(server_id), value=status))
    else:
        row.value = status
        session.add(row)


def probe_client_id_for(session: Session, server_id: int, settings: dict | None = None) -> str | None:
    """The id the agent may use for this server's probe, or None: only a verified, still-wanted client counts."""
    s = settings if settings is not None else get_settings(session)
    if not s["enabled"]:
        return None
    return PROBE_CLIENT_ID if get_status(session, server_id).get("state") == "provisioned" else None


def desired_client(settings: dict) -> dict:
    """The managed client in the shape sync_settings.client_payload expects."""
    return {
        "name": PROBE_CLIENT_NAME, "ids": [PROBE_CLIENT_ID], "tags": [],
        "use_global_settings": True, "filtering_enabled": True, "parental_enabled": False,
        "safebrowsing_enabled": False, "safesearch_enabled": False, "use_global_blocked_services": True,
        "blocked_services": [], "upstreams": [],
        "ignore_querylog": bool(settings["exclude_querylog"]), "ignore_statistics": bool(settings["exclude_statistics"]),
    }


def _is_ours(c: dict) -> bool:
    return c.get("name") == PROBE_CLIENT_NAME and [str(i) for i in (c.get("ids") or [])] == [PROBE_CLIENT_ID]


def classify(clients: list[dict]) -> tuple[dict | None, str | None]:
    """(our client or None, conflict reason or None) from the server's persistent clients."""
    ours = None
    for c in clients:
        ids = [str(i) for i in (c.get("ids") or [])]
        if _is_ours(c):
            ours = c
        elif c.get("name") == PROBE_CLIENT_NAME:
            return None, f"A client named “{PROBE_CLIENT_NAME}” already exists with other identifiers."
        elif PROBE_CLIENT_ID in ids:
            return None, f"The client “{c.get('name')}” already uses the identifier {PROBE_CLIENT_ID}."
    return ours, None


def access_state(access: dict) -> tuple[str, str]:
    """Would AdGuard Home's access lists refuse the identified probe? Read-only. -> (state, reason)."""
    allowed = [str(x).strip() for x in (access.get("allowed_clients") or []) if str(x).strip()]
    denied = [str(x).strip() for x in (access.get("disallowed_clients") or []) if str(x).strip()]
    if PROBE_CLIENT_ID in denied:
        return "blocked_by_denylist", f"The disallowed-clients list contains {PROBE_CLIENT_ID}."
    if allowed and PROBE_CLIENT_ID not in allowed and not _covers_loopback(allowed):
        return "blocked_by_allowlist", (f"The allowed-clients list is not empty and lists neither {PROBE_CLIENT_ID} "
                                         "nor the loopback address, so AdGuard Home refuses the probe.")
    return "ok", ""


def _covers_loopback(entries: list[str]) -> bool:
    lo = ipaddress.ip_address("127.0.0.1")
    for e in entries:
        try:
            if "/" in e:
                if lo in ipaddress.ip_network(e, strict=False):
                    return True
            elif ipaddress.ip_address(e) == lo:
                return True
        except ValueError:
            continue  # a ClientID or a name, not an address
    return False


def _parse_time(v) -> datetime | None:
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def leaked_entries(entries: list[dict], since: datetime) -> int:
    """Probe entries in the server's own log that are newer than ``since`` (the identity should have hidden them)."""
    n = 0
    for e in entries:
        if str(e.get("client_id") or "") != PROBE_CLIENT_ID:
            continue
        t = _parse_time(e.get("time"))
        if t is not None and t > since:
            n += 1
    return n


def _now() -> datetime:
    return datetime.now(timezone.utc)


async def reconcile(client: AdGuardClient, settings: dict, wanted: bool, previous: dict, agent_identity: str | None,
                    dry_run: bool = False) -> dict:
    """Bring the one managed client in line and return this server's status. Never raises for AdGuard answers."""
    st: dict = {"client_id": PROBE_CLIENT_ID, "client_name": PROBE_CLIENT_NAME, "interval_seconds": PROBE_INTERVAL_SECONDS,
                "exclude_querylog": bool(settings["exclude_querylog"]), "exclude_statistics": bool(settings["exclude_statistics"]),
                "checked_at": _now().isoformat(), "access": "unknown", "querylog": "unknown", "statistics": "unknown"}
    try:
        clients = await client.clients_list()
        ours, conflict = classify(clients)
        if not (settings["enabled"] and wanted):
            if ours is not None and not dry_run:
                await client.client_delete(PROBE_CLIENT_NAME)
            st.update(state="off", reason="" if not settings["enabled"] else "This backend does not serve DoH.")
            return st
        if conflict:
            st.update(state="conflict", reason=conflict)
            return st
        want = desired_client(settings)
        if not dry_run:
            if ours is None:
                await client.client_add(client_payload(want, None))
            elif client_differs(ours, want):
                await client.client_update(ours["name"], client_payload(want, ours))
        verified, _ = classify(await client.clients_list()) if not dry_run else (ours, None)
        if verified is None or client_differs(verified, want):
            st.update(state="error", reason="AdGuard Home did not keep the managed client as configured.")
            return st
        # Read back what AdGuard Home really holds: that is what the operator sees, not what was asked for.
        st["exclude_querylog"] = bool(verified.get("ignore_querylog"))
        st["exclude_statistics"] = bool(verified.get("ignore_statistics"))
        st["statistics"] = "configured" if st["exclude_statistics"] else "counted"
        try:
            acc, why = access_state(await client.access_list())
        except AdGuardError:
            acc, why = "unknown", ""
        st["access"] = acc
        if acc != "ok" and acc != "unknown":
            st.update(state="blocked", reason=why)
            return st
        st["state"], st["reason"] = "provisioned", ""
        since = _parse_time(previous.get("verified_at")) if previous.get("state") == "provisioned" else None
        st["verified_at"] = (since or _now()).isoformat()
        # Runtime evidence for the query log: probes are running with the identity, yet the log shows them.
        if not st["exclude_querylog"]:
            st["querylog"] = "logged"
        elif agent_identity == "identified":
            try:
                if not (await client.querylog_settings()).get("enabled", True):
                    st["querylog"] = "log_disabled"
                else:
                    entries = (await client.query_log({"limit": 200})).get("data") or []
                    leaks = leaked_entries(entries, (since or _now()) + GRACE)
                    st["querylog"] = "leaking" if leaks else "excluded"
                    if leaks:
                        st["querylog_reason"] = f"{leaks} probe entries were logged after the exclusion was set."
            except AdGuardError:
                st["querylog"] = "unknown"
        return st
    except AdGuardError as exc:
        st.update(state="error", reason=f"AdGuard Home refused the request: {exc}")
        return st
