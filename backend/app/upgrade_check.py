"""Role-appropriate confirmation of an agent upgrade (R6.2.5).

An upgrade is confirmed only after a fresh runtime verification in the same reconcile pass: the shipped version and
artifact are running, the agent answered its health check, and every role it runs says it is working. What "working"
means depends on the role, because the agent's roles do not report the same thing:

* ``adguard``, ``ipvs_backend``, ``activation``, ``dnsdist``, ``keepalived`` report a lifecycle ``state``: ``ready``.
* ``doh_gateway`` reports ``ready`` (a bool) and its own ``state``.
* ``admin_access`` has no lifecycle state. It answers its status, and a management listener that failed to bind is a
  management problem shown on the Management tab, not a reason to keep a healthy DNS agent's upgrade open for ever.
* ``certificates`` is judged by what it actually holds. ``available`` is the COMPILE-TIME flag (false in every production
  build, whose role runs through run-time activation) and says nothing about readiness (R6.2.6 live finding); it is
  never used. A new agent reports ``ready`` itself; an older one is judged by its live certificate: ok, warning or
  critical (valid, unexpired) is working, none or expired is not. Fail closed: no certificate evidence is never ready.

Nothing here asks a DNS-only host for director evidence, and a reported version alone confirms nothing.
"""
from __future__ import annotations

from datetime import datetime, timezone

# How long an installed-but-unconfirmed upgrade is shown as merely "verifying", and when it becomes "blocked" with the
# reason, and when the dashboard says that it has timed out. The operation stays visible in every case.
VERIFY_GRACE_SECONDS = 300
VERIFY_TIMEOUT_SECONDS = 1800
FRESH_SECONDS = 180


def role_route(role: str) -> str:
    """The agent routes roles with hyphens (``/v1/ipvs-backend``); its role names use underscores."""
    return role.replace("_", "-")


def role_ready(role: str, status: object) -> tuple[bool, str | None]:
    """(working, why not). ``status`` is the body the agent returned for the role."""
    if not isinstance(status, dict):
        return False, f"role {role} returned no status"
    if role == "doh_gateway":
        if status.get("ready") is True or status.get("state") == "ready":
            return True, None
        return False, f"role {role} is {status.get('state') or 'not ready'}" + (f": {status['message']}" if status.get("message") else "")
    if role == "certificates":
        return certificates_ready(status)
    if role == "admin_access":
        return True, None   # it answered; its listeners are reported (and blocked or failed) on the Management tab
    state = status.get("state")
    if state == "ready":
        return True, None
    why = f"role {role} is {state or 'not reporting a state'}"
    if status.get("message"):
        why += f": {status['message']}"
    return False, why


def certificates_ready(status: dict) -> tuple[bool, str | None]:
    """The certificates role is ready when it holds a usable live certificate, whatever the build flag says."""
    if status.get("ready") is True:
        return True, None            # an agent that evaluates readiness itself (R6.2.6)
    cert = status.get("certificate")
    state = cert.get("state") if isinstance(cert, dict) else None
    if status.get("ready") is False and state in ("ok", "warning", "critical"):
        # a new agent says no although a certificate is held: it knows something the manager does not (not authorized)
        return False, "role certificates is not authorized or not ready on the agent although a certificate is held"
    if state in ("ok", "warning", "critical"):
        return True, None            # an agent without the field: judged by the certificate it really serves
    if state == "expired":
        return False, "role certificates holds an expired certificate"
    return False, "role certificates reports no live certificate" + ("" if status.get("authorized") is not False else " and is not authorized")


def parse_time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def utc(dt: datetime | None) -> datetime | None:
    """A naive datetime is UTC in this application (the database drops the zone)."""
    return dt if dt is None or dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def is_superseded(up: dict, shipped: str | None) -> bool:
    """An unconfirmed (installed) or rolled-back upgrade whose target is not the release this manager ships.

    Only decided when the manager really ships a release: with none, nothing is known and nothing is reclassified. The
    shipped target itself is never superseded, so an upgrade to the shipped artifact is verified as before, and the
    check never confirms anything on its own.
    """
    return bool(shipped) and up.get("phase") in ("installed", "rolled_back") and up.get("to") != shipped


def upgrade_state(*, phase: str, started: datetime | None, check: dict | None, last_seen: datetime | None,
                  now: datetime) -> tuple[str, str | None]:
    """The dashboard state of one upgrade in flight, with the exact reason: (state, reason).

    ``applying`` / ``verifying`` while it is progressing normally, ``blocked`` once verification has failed for longer
    than the grace period (the reason names what failed, and says so when it has timed out), and ``unknown`` when there
    is no fresh observation of the agent, so nothing is claimed about it.
    """
    now, last_seen, started = utc(now), utc(last_seen), utc(started)
    if last_seen is None or (now - last_seen).total_seconds() > FRESH_SECONDS:
        return "unknown", "no fresh observation of this agent: what is shown is the last upgrade record it reported"
    if phase == "prepared":
        return "applying", None
    age = (now - started).total_seconds() if started else None
    checked = parse_time((check or {}).get("checked_at"))
    fresh_check = checked is not None and (now - checked).total_seconds() <= FRESH_SECONDS
    if not check or not fresh_check:
        if age is not None and age >= VERIFY_TIMEOUT_SECONDS:
            return "blocked", (f"Not confirmed {int(age // 60)} minutes after the install (timed out), and the manager has no "
                               "fresh verification result for it. The manager has not been able to run its check on this agent.")
        return "verifying", "waiting for the first runtime verification after the install"
    if check.get("ok"):
        return "verifying", "verified; the confirmation was sent and the agent has not reported it yet"
    reason = check.get("reason") or "the runtime verification has not passed"
    if age is not None and age >= VERIFY_TIMEOUT_SECONDS:
        return "blocked", f"Not confirmed {int(age // 60)} minutes after the install (timed out). {reason}"
    if age is not None and age >= VERIFY_GRACE_SECONDS:
        return "blocked", reason
    return "verifying", reason
