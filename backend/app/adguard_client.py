"""Thin async client for the AdGuard Home control API.

We touch the pieces needed to manage DNS rewrites, upstream config, stats and
the query log. Errors are surfaced as AdGuardError carrying the HTTP status code
and (for 429s) a retry-after hint, so the reconcile loop can back off instead of
hammering a server — AdGuard has brute-force protection that blocks auth after
repeated failures.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

import httpx


@dataclass(frozen=True)
class Rewrite:
    domain: str
    answer: str

    def key(self) -> tuple[str, str]:
        return (self.domain.strip().lower(), self.answer.strip())


class AdGuardError(Exception):
    def __init__(self, message: str, status_code: int | None = None, retry_after: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retry_after = retry_after


# httpx timeout classes stringify to an empty message, which produced the
# uselessly bare "GET /control/status failed:" in the UI. Name the failure mode.
_TRANSPORT_HINTS: list[tuple[type[Exception], str]] = [
    (httpx.ConnectTimeout, "timed out establishing a TCP/TLS connection"),
    (httpx.ReadTimeout, "connected, but the server sent no response in time"),
    (httpx.WriteTimeout, "timed out sending the request"),
    (httpx.PoolTimeout, "timed out waiting for a free connection in the client pool"),
    (httpx.ConnectError, "could not connect (DNS failure, refused, or unroutable)"),
    (httpx.ReadError, "the connection dropped while reading the response"),
    (httpx.RemoteProtocolError, "the server spoke invalid HTTP"),
    (httpx.TooManyRedirects, "too many redirects"),
]


def describe_transport_error(exc: Exception, timeout: float | None = None) -> str:
    """Human-readable cause for an httpx failure.

    Always returns something: `str(exc)` is empty for every timeout subclass, so
    falling back to it alone hid the actual problem from operators.
    """
    detail = str(exc).strip()
    hint = next((h for cls, h in _TRANSPORT_HINTS if isinstance(exc, cls)), None)
    if hint is None:
        hint = exc.__class__.__name__
    if isinstance(exc, httpx.TimeoutException) and timeout is not None:
        hint = f"{hint} after {timeout:g}s"
    return f"{hint} ({detail})" if detail else hint


_DETAIL_MAX = 160


def _error_detail(resp: httpx.Response) -> str:
    """AdGuard's own reason for refusing a request, shortened for the UI.

    AdGuard answers a bad request with a one-line plain-text reason ("upstream
    is invalid", "rewrite already exists"); without it the operator only sees
    "HTTP 400" and has to go and read the server's log. Auth failures and HTML
    error pages (a reverse proxy in front of the box) carry nothing useful, so
    they are left out, and control characters are stripped so a hostile server
    cannot smuggle terminal escapes into our logs.
    """
    if resp.status_code in (401, 403):
        return ""
    try:
        text = resp.text or ""
    except Exception:
        return ""
    if "<html" in text[:200].lower():
        return ""
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    text = " ".join(text.split())
    if len(text) > _DETAIL_MAX:
        text = text[: _DETAIL_MAX - 1] + "…"
    return text


def _retry_after(resp: httpx.Response) -> int | None:
    ra = resp.headers.get("retry-after")
    if ra:
        try:
            return int(float(ra))
        except ValueError:
            pass
    # AdGuard's lockout message looks like: "auth: blocked for 13m47.96s"
    try:
        m = re.search(r"blocked for\s+(?:(\d+)m)?([\d.]+)s", resp.text or "")
    except Exception:
        m = None
    if m:
        return int(int(m.group(1) or 0) * 60 + float(m.group(2) or 0)) + 1
    return None


class AdGuardClient:
    def __init__(
        self,
        base_url: str,
        username: Optional[str] = None,
        password: Optional[str] = None,
        timeout: float = 10.0,
        verify=True,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        auth = (username, password) if username else None
        # `verify` may be True/False or an ssl.SSLContext pinned to a server cert.
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            auth=auth,
            timeout=timeout,
            follow_redirects=True,
            verify=verify,
        )

    async def __aenter__(self) -> "AdGuardClient":
        return self

    async def __aexit__(self, *exc) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _request(self, method: str, path: str, **kwargs) -> httpx.Response:
        try:
            resp = await self._client.request(method, path, **kwargs)
            resp.raise_for_status()
            return resp
        except httpx.HTTPStatusError as exc:
            r = exc.response
            detail = _error_detail(r)
            raise AdGuardError(
                f"{method} {path} -> HTTP {r.status_code}" + (f": {detail}" if detail else ""),
                status_code=r.status_code,
                retry_after=_retry_after(r),
            ) from exc
        except httpx.HTTPError as exc:
            raise AdGuardError(
                f"{method} {path} failed: {describe_transport_error(exc, self.timeout)}"
            ) from exc

    async def status(self) -> dict:
        return (await self._request("GET", "/control/status")).json()

    async def check_host(self, name: str) -> dict:
        """GET /control/filtering/check_host: is this name filtered, and by which rule."""
        return (await self._request("GET", "/control/filtering/check_host", params={"name": name})).json()

    async def stats(self) -> dict:
        """GET /control/stats — query counts, blocked counts, top lists, timings."""
        return (await self._request("GET", "/control/stats")).json()

    async def version_check(self, recheck: bool = False) -> dict:
        """POST /control/version.json — returns {new_version, announcement, ...}."""
        return (await self._request("POST", "/control/version.json", json={"recheck_now": recheck})).json()

    async def update_now(self) -> None:
        """POST /control/update — begin AdGuard's own upgrade procedure.

        The server downloads the new release, replaces its binary and restarts,
        so the response often never arrives: the connection dies mid-reply. The
        caller treats a transport error here as "probably restarting" and
        confirms by polling for the new version. Only an HTTP status error means
        the request was actually refused.
        """
        await self._request("POST", "/control/update", timeout=self.timeout * 3)

    async def query_log(self, params: dict) -> dict:
        """GET /control/querylog — recent DNS queries. Supports limit/search/response_status."""
        return (await self._request("GET", "/control/querylog", params=params)).json()

    async def dns_info(self) -> dict:
        """GET /control/dns_info — current DNS config (upstreams, bootstrap, etc.)."""
        return (await self._request("GET", "/control/dns_info")).json()

    async def set_dns_config(self, config: dict) -> None:
        """Partial update of DNS config (only the keys provided)."""
        await self._request("POST", "/control/dns_config", json=config)

    async def test_upstream_dns(self, upstreams: list[str], bootstrap: list[str] | None = None) -> dict:
        """POST /control/test_upstream_dns — AdGuard Home resolves through each given upstream and answers {upstream: "OK" | error}.

        Nothing is saved by this call; it only asks AdGuard Home whether the address works from where AdGuard Home runs."""
        return (await self._request("POST", "/control/test_upstream_dns", json={"upstream_dns": upstreams, "bootstrap_dns": list(bootstrap or []), "private_upstream": []})).json() or {}

    async def list_rewrites(self) -> list[Rewrite]:
        data = (await self._request("GET", "/control/rewrite/list")).json() or []
        try:
            return [Rewrite(domain=r["domain"], answer=r["answer"]) for r in data]
        except (KeyError, TypeError) as exc:
            raise AdGuardError(f"unexpected rewrite payload: {exc}") from exc

    async def add_rewrite(self, rewrite: Rewrite) -> None:
        await self._request("POST", "/control/rewrite/add",
                            json={"domain": rewrite.domain, "answer": rewrite.answer})

    async def delete_rewrite(self, rewrite: Rewrite) -> None:
        await self._request("POST", "/control/rewrite/delete",
                            json={"domain": rewrite.domain, "answer": rewrite.answer})

    # --- Filtering: blocklists / allowlists ---------------------------------
    async def filtering_status(self) -> dict:
        """GET /control/filtering/status — {enabled, interval, filters,
        whitelist_filters, user_rules}. Each filter has url/name/enabled."""
        return (await self._request("GET", "/control/filtering/status")).json()

    async def filtering_config(self, enabled: bool, interval: int) -> None:
        """POST /control/filtering/config — toggle filtering + update interval."""
        await self._request("POST", "/control/filtering/config",
                            json={"enabled": enabled, "interval": interval})

    async def filtering_add_url(self, name: str, url: str, whitelist: bool = False) -> None:
        await self._request("POST", "/control/filtering/add_url",
                            json={"name": name, "url": url, "whitelist": whitelist})

    async def filtering_remove_url(self, url: str, whitelist: bool = False) -> None:
        await self._request("POST", "/control/filtering/remove_url",
                            json={"url": url, "whitelist": whitelist})

    async def filtering_set_url(self, url: str, data: dict, whitelist: bool = False) -> None:
        """Enable/disable or edit a filter. `data` = {enabled, name, url}."""
        await self._request("POST", "/control/filtering/set_url",
                            json={"url": url, "whitelist": whitelist, "data": data})

    async def filtering_refresh(self, whitelist: bool = False, force: bool = False) -> dict:
        """POST /control/filtering/refresh — re-download the filter lists now."""
        return (await self._request(
            "POST", "/control/filtering/refresh",
            params={"force": "true" if force else "false"},
            json={"whitelist": whitelist},
        )).json()

    # --- Protection, safety services and the query log ----------------------
    async def set_protection(self, enabled: bool, duration_ms: int | None = None) -> None:
        """Toggle the master DNS-filtering switch.

        AdGuard grew a dedicated /control/protection around v0.107.30; before
        that the only way was a partial dns_config write. We try the modern
        endpoint and fall back, so the fleet can hold a mix of versions. The
        fallback has no notion of a timed disable, so `duration_ms` is dropped —
        protection stays off until something turns it back on.
        """
        payload: dict = {"enabled": enabled}
        if duration_ms:
            payload["duration"] = duration_ms
        try:
            await self._request("POST", "/control/protection", json=payload)
        except AdGuardError as exc:
            if exc.status_code not in (404, 405):
                raise
            await self.set_dns_config({"protection_enabled": enabled})

    async def safety_status(self, service: str) -> dict:
        """GET /control/{safebrowsing,parental,safesearch}/status -> {enabled}."""
        return (await self._request("GET", f"/control/{service}/status")).json()

    async def set_safety(self, service: str, enabled: bool) -> None:
        """POST /control/{service}/{enable,disable} — these take no body.

        Safe Search is the exception: newer AdGuard dropped its enable/disable
        endpoints for one settings object with a switch per search engine.
        """
        if service == "safesearch":
            await self.set_safesearch(enabled)
            return
        action = "enable" if enabled else "disable"
        await self._request("POST", f"/control/{service}/{action}")

    _SEARCH_ENGINES = ("bing", "duckduckgo", "ecosia", "google", "pixabay", "yandex", "youtube")

    async def set_safesearch(self, enabled: bool) -> None:
        """Turn Safe Search on or off, on either generation of AdGuard Home.

        Newer versions take PUT /control/safesearch/settings. Turning it on
        with every engine off would do nothing, so when none is selected they
        are all selected; engines someone chose are left as they are.
        """
        try:
            current = await self.safety_status("safesearch")
        except AdGuardError as exc:
            if exc.status_code not in (404, 405):
                raise
            current = {}
        if any(e in current for e in self._SEARCH_ENGINES):
            settings = {e: bool(current.get(e)) for e in self._SEARCH_ENGINES}
            if enabled and not any(settings.values()):
                settings = {e: True for e in self._SEARCH_ENGINES}
            try:
                await self._request("PUT", "/control/safesearch/settings", json={"enabled": enabled, **settings})
                return
            except AdGuardError as exc:
                if exc.status_code not in (404, 405):
                    raise
        action = "enable" if enabled else "disable"
        await self._request("POST", f"/control/safesearch/{action}")

    async def querylog_info(self) -> dict:
        """GET /control/querylog_info — {enabled, interval, anonymize_client_ip}."""
        return (await self._request("GET", "/control/querylog_info")).json()

    async def querylog_config(self, enabled: bool, interval: float) -> None:
        """POST /control/querylog_config — toggle the log + its retention."""
        await self._request("POST", "/control/querylog_config",
                            json={"enabled": enabled, "interval": interval})

    # --- Blocked services ---------------------------------------------------
    async def blocked_services_all(self) -> dict:
        """GET /control/blocked_services/all — every blockable service + groups."""
        return (await self._request("GET", "/control/blocked_services/all")).json()

    async def blocked_services_get(self) -> dict:
        """GET /control/blocked_services/get — {ids, schedule} currently blocked."""
        return (await self._request("GET", "/control/blocked_services/get")).json()

    async def blocked_services_update(self, ids: list[str], schedule: dict | None = None) -> None:
        """PUT /control/blocked_services/update — replace the blocked-service set."""
        payload: dict = {"ids": ids}
        if schedule is not None:
            payload["schedule"] = schedule
        await self._request("PUT", "/control/blocked_services/update", json=payload)

    # --- Query log and statistics settings ----------------------------------
    _DAY_MS = 86_400_000

    @classmethod
    def _days(cls, interval) -> float | None:
        """AdGuard reports a retention as milliseconds (newer) or days (older)."""
        if interval is None:
            return None
        interval = float(interval)
        return interval / cls._DAY_MS if interval > 1000 else interval

    async def querylog_settings(self) -> dict:
        """{enabled, interval_days, anonymize_client_ip, _raw}, on either API generation."""
        try:
            raw = (await self._request("GET", "/control/querylog/config")).json()
        except AdGuardError as exc:
            if exc.status_code not in (404, 405):
                raise
            raw = (await self._request("GET", "/control/querylog_info")).json()
            raw["_legacy"] = True
        return {
            "enabled": bool(raw.get("enabled")),
            "interval_days": self._days(raw.get("interval")),
            "anonymize_client_ip": bool(raw.get("anonymize_client_ip")),
            "_raw": raw,
        }

    async def set_querylog_settings(self, current: dict, changes: dict) -> None:
        """Apply `changes` (any of enabled / interval_days / anonymize_client_ip) on top of `current`."""
        raw = dict(current.get("_raw") or {})
        legacy = bool(raw.pop("_legacy", False))
        enabled = changes.get("enabled", current.get("enabled"))
        days = changes.get("interval_days", current.get("interval_days"))
        anonymize = changes.get("anonymize_client_ip", current.get("anonymize_client_ip"))
        if legacy:
            await self._request("POST", "/control/querylog_config", json={
                "enabled": enabled, "interval": days, "anonymize_client_ip": anonymize})
            return
        raw.update({"enabled": enabled, "interval": int(days * self._DAY_MS), "anonymize_client_ip": anonymize})
        await self._request("PUT", "/control/querylog/config/update", json=raw)

    async def stats_settings(self) -> dict:
        """{enabled, interval_days, _raw}, on either API generation (older has no switch)."""
        try:
            raw = (await self._request("GET", "/control/stats/config")).json()
        except AdGuardError as exc:
            if exc.status_code not in (404, 405):
                raise
            raw = (await self._request("GET", "/control/stats_info")).json()
            raw["_legacy"] = True
        return {
            "enabled": bool(raw.get("enabled", True)),
            "interval_days": self._days(raw.get("interval")),
            "_raw": raw,
        }

    async def set_stats_settings(self, current: dict, changes: dict) -> None:
        raw = dict(current.get("_raw") or {})
        legacy = bool(raw.pop("_legacy", False))
        enabled = changes.get("enabled", current.get("enabled"))
        days = changes.get("interval_days", current.get("interval_days"))
        if legacy:
            await self._request("POST", "/control/stats_config", json={"interval": days})
            return
        raw.update({"enabled": enabled, "interval": int(days * self._DAY_MS)})
        await self._request("PUT", "/control/stats/config/update", json=raw)

    # --- Access lists, custom rules, profile --------------------------------
    async def access_list(self) -> dict:
        """GET /control/access/list — {allowed_clients, disallowed_clients, blocked_hosts}."""
        return (await self._request("GET", "/control/access/list")).json()

    async def access_set(self, allowed: list[str], disallowed: list[str], blocked_hosts: list[str]) -> None:
        await self._request("POST", "/control/access/set", json={
            "allowed_clients": allowed, "disallowed_clients": disallowed, "blocked_hosts": blocked_hosts})

    async def filtering_set_rules(self, rules: list[str]) -> None:
        """POST /control/filtering/set_rules — replace the custom filtering rules."""
        await self._request("POST", "/control/filtering/set_rules", json={"rules": rules})

    async def profile(self) -> dict:
        """GET /control/profile — {name, language, theme}."""
        return (await self._request("GET", "/control/profile")).json()

    async def set_profile(self, profile: dict) -> None:
        await self._request("PUT", "/control/profile/update", json=profile)

    # --- Persistent clients -------------------------------------------------
    async def clients_list(self) -> list[dict]:
        data = (await self._request("GET", "/control/clients")).json() or {}
        return list(data.get("clients") or [])

    async def client_add(self, client: dict) -> None:
        await self._request("POST", "/control/clients/add", json=client)

    async def client_update(self, name: str, client: dict) -> None:
        await self._request("POST", "/control/clients/update", json={"name": name, "data": client})

    async def client_delete(self, name: str) -> None:
        await self._request("POST", "/control/clients/delete", json={"name": name})

    # --- DHCP ---------------------------------------------------------------
    async def dhcp_status(self) -> dict:
        return (await self._request("GET", "/control/dhcp/status")).json()

    async def dhcp_set_config(self, config: dict) -> None:
        await self._request("POST", "/control/dhcp/set_config", json=config)

    async def dhcp_add_static_lease(self, lease: dict) -> None:
        await self._request("POST", "/control/dhcp/add_static_lease", json=lease)

    async def dhcp_update_static_lease(self, lease: dict) -> None:
        await self._request("POST", "/control/dhcp/update_static_lease", json=lease)

    async def dhcp_remove_static_lease(self, lease: dict) -> None:
        await self._request("POST", "/control/dhcp/remove_static_lease", json=lease)

