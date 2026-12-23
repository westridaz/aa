"""Async client for the on-box agent (docs/design/agent-api.md, section 2).

Every call is mutual TLS: the context trusts only our CA and presents our client
certificate. Errors surface as AgentError with the HTTP status (None for
transport failures) so callers can tell "the agent refused" from "the host is
down".
"""
from __future__ import annotations

import logging
import re
from typing import Any, Optional

import httpx

from .adguard_client import describe_transport_error
from .config import settings
from .pki import Pki, client_ssl_context, get_pki

logger = logging.getLogger("adguard_admin.agent_client")

SERVICES = ("adguard", "dnsdist", "keepalived", "agent")


class AgentError(Exception):
    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class AgentClient:
    def __init__(self, base_url: str, *, pki: Pki | None = None, timeout: float | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout if timeout is not None else settings.agent_timeout_seconds
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=self.timeout,
            verify=client_ssl_context(pki or get_pki()),
            follow_redirects=False,
        )

    async def __aenter__(self) -> "AgentClient":
        return self

    async def __aexit__(self, *exc) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _request(self, method: str, path: str, **kwargs) -> Any:
        try:
            resp = await self._client.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise AgentError(
                f"{method} {path} failed: {describe_transport_error(exc, self.timeout)}"
            ) from exc
        if resp.status_code >= 400:
            detail = ""
            try:
                detail = resp.json().get("error") or ""
            except Exception:  # noqa: BLE001 - non-JSON error body
                detail = (resp.text or "")[:200]
            raise AgentError(
                f"{method} {path} -> HTTP {resp.status_code}{': ' + detail if detail else ''}",
                status_code=resp.status_code,
            )
        if resp.status_code == 204 or not resp.content:
            return None
        try:
            return resp.json()
        except ValueError as exc:
            raise AgentError(f"{method} {path} returned a non-JSON body") from exc

    # ---- host ------------------------------------------------------------ #
    async def info(self) -> dict:
        return await self._request("GET", "/v1/info")

    async def health(self) -> dict:
        return await self._request("GET", "/v1/health")

    async def unbound_discovery(self) -> dict:
        """The read-only observation of an existing Unbound (R6.3 C1). It takes no parameters; nothing here can select a path or a command."""
        return await self._request("GET", "/v1/resolver/unbound")

    async def unbound_upstream_proof(self) -> dict:
        """The fresh, read-only proof asked for before AdGuard Home is pointed at a managed Unbound (R6.3 C5-R1): the installation's verification run
        NOW (configuration, sockets, recursive resolution, DNSSEC) and every forward-zone and stub-zone of the configuration. Takes no input."""
        return await self._request("GET", "/v1/unbound/upstream-proof")

    async def unbound_dot_check(self) -> dict:
        """The DoT service measured NOW on the host (read-only): installed certificate, strict handshake, plain DNS, effective configuration (R6.3 C6)."""
        return await self._request("GET", "/v1/unbound-dot/check")

    async def unbound_dot_resolution(self, name: str, bootstrap: list[str]) -> dict:
        """Where `name` leads from AdGuard Home's point of view: the hosts file and each bootstrap server it is configured with (read-only)."""
        return await self._request("POST", "/v1/unbound-dot/resolution", json={"name": name, "bootstrap": bootstrap})

    async def unbound_dot_csr(self, name: str) -> str:
        """A request for the host's own DoT certificate: the host makes the key and sends back only the public part (R6.4.4)."""
        return (await self._request("POST", "/v1/unbound-dot/csr", json={"name": name}))["csr_pem"]

    async def unbound_dot_install(self, cert_pem: str, ca_pem: str) -> dict:
        return await self._request("PUT", "/v1/unbound-dot/identity", json={"cert_pem": cert_pem, "ca_pem": ca_pem})

    async def unbound_dot_trust_preview(self, action: str) -> dict:
        return await self._request("POST", "/v1/unbound-dot/trust/preview", json={"action": action})

    async def unbound_dot_trust_apply(self, action: str, approved_hash: str) -> dict:
        """Restarts AdGuard Home on the host once (R6.4.4). Only ever called for one approved preview."""
        return await self._request("POST", "/v1/unbound-dot/trust/apply", json={"action": action, "hash": approved_hash})

    async def unbound_adopt(self, action: str, body: dict | None = None) -> dict:
        """An explicit action on an existing Unbound (R6.3 C3): status | preview | apply | rollback | release. Never reached by convergence."""
        if action == "status":
            return await self._request("GET", "/v1/unbound/adopt")
        if action not in ("preview", "apply", "rollback", "release"):
            raise ValueError(f"unknown adoption action {action!r}")
        return await self._request("POST", f"/v1/unbound/adopt/{action}", json=body or {})

    async def unbound_config(self, action: str, body: dict | None = None, op_id: str | None = None) -> dict:
        """The managed configuration of an Unbound this agent owns (R6.3 C4): document | preview | apply | operations | operation.

        `apply` answers 202 with the operation record: the START of a change, never its result. Everything else that reads is a GET, and the
        manager settles an unclear outcome only with GETs, never by sending an apply again."""
        if action == "document":
            return await self._request("GET", "/v1/unbound/config")
        if action == "operations":
            return await self._request("GET", "/v1/unbound/config/operations")
        if action == "operation":
            if not op_id or not re.fullmatch(r"[a-f0-9][a-f0-9-]{7,63}", op_id):
                raise ValueError("bad operation id")
            return await self._request("GET", f"/v1/unbound/config/operations/{op_id}")
        if action not in ("preview", "apply"):
            raise ValueError(f"unknown configuration action {action!r}")
        return await self._request("POST", f"/v1/unbound/config/{action}", json=body or {})

    async def unbound_life(self, action: str, body: dict | None = None, op_id: str | None = None) -> dict:
        """The lifecycle of a managed Unbound (R6.3 C7): facts | check-updates | preview | apply | operations | operation.

        `apply` answers 202 with the operation record: the START of an action. The outcome is read with GET requests; an apply is never sent twice."""
        if action == "facts":
            return await self._request("GET", "/v1/unbound/lifecycle")
        if action == "operations":
            return await self._request("GET", "/v1/unbound/lifecycle/operations")
        if action == "operation":
            if not op_id or not re.fullmatch(r"[A-Za-z0-9-]{8,64}", op_id):
                raise ValueError("bad operation id")
            return await self._request("GET", f"/v1/unbound/lifecycle/operations/{op_id}")
        if action not in ("check-updates", "preview", "apply"):
            raise ValueError(f"unknown lifecycle action {action!r}")
        return await self._request("POST", f"/v1/unbound/lifecycle/{action}", json=body or {})

    # ---- roles ----------------------------------------------------------- #
    # The agent routes roles with hyphens (/v1/ipvs-backend) while its role names use underscores (ipvs_backend, which is
    # what /v1/info lists). Both spellings are accepted here, so a role name taken from /v1/info can be used as it is.
    async def put_role(self, role: str, spec: dict) -> dict:
        return await self._request("PUT", f"/v1/{role.replace('_', '-')}", json=spec)

    async def get_role(self, role: str) -> dict:
        return await self._request("GET", f"/v1/{role.replace('_', '-')}")

    async def cert_delivery_status(self) -> dict:
        """What the host's certificate store holds and how its last managed delivery went (R6.4.3). Read-only."""
        return await self._request("GET", "/v1/certificates/delivery")

    async def cert_deliver(self, body: dict) -> dict:
        """Hand one certificate generation to an authorised host. The body carries a private key: it is never logged here, and the
        agent's answers and refusals are fixed words. 202 means the delivery STARTED; the outcome is read with cert_delivery_status."""
        return await self._request("POST", "/v1/certificates/delivery", json=body)

    async def mgmt_csr(self, purpose: str) -> str:
        """A request for one management identity: the host makes the key and sends back only the public part (R6.2.6)."""
        body = await self._request("POST", "/v1/admin-access/csr", json={"purpose": purpose})
        return body["csr_pem"]

    async def mgmt_install(self, purpose: str, cert_pem: str, ca_pem: str) -> dict:
        return await self._request("PUT", f"/v1/admin-access/certs/{purpose}", json={"cert_pem": cert_pem, "ca_pem": ca_pem})

    async def mgmt_remove(self, purpose: str) -> dict:
        return await self._request("DELETE", f"/v1/admin-access/certs/{purpose}")

    async def retry(self, role: str) -> dict:
        """End a held deterministic failure of one role for one attempt (R6.2.2)."""
        return await self._request("POST", f"/v1/{role.replace('_', '-')}/retry")

    async def adguard_update(self) -> dict:
        return await self._request("POST", "/v1/adguard/update")

    async def adguard_reset(self) -> dict:
        """Wipe the AdGuard instance on the host and re-run its first-run setup."""
        return await self._request("POST", "/v1/adguard/reset")

    async def self_update(self, version: str, url: str, sha256: str, *, arch: str | None = None, commit: str | None = None) -> dict:
        """Ask the agent to replace its own binary; it restarts on success.

        arch and commit come from the release manifest (R6.4): the agent refuses a
        candidate that is not exactly that build, before replacing anything.
        """
        body: dict = {"version": version, "url": url, "sha256": sha256}
        if arch:
            body["arch"] = arch
        if commit:
            body["commit"] = commit
        return await self._request("POST", "/v1/self-update", json=body, timeout=180.0)

    async def confirm_upgrade(self) -> dict:
        """Tell the agent its upgrade was verified, so the preserved binary may rest."""
        return await self._request("POST", "/v1/self-update/confirm", json={}, timeout=30.0)

    async def rollback_upgrade(self) -> dict:
        """Restore the preserved previous binary (refused if it would lose a needed capability)."""
        return await self._request("POST", "/v1/self-update/rollback", json={}, timeout=30.0)

    async def drain(self, backend: str, *, undrain: bool = False, role: str = "dnsdist") -> dict:
        """Take a backend out of rotation on dnsdist or on the IPVS table (keepalived)."""
        action = "undrain" if undrain else "drain"
        return await self._request("POST", f"/v1/{role}/backends/{backend}/{action}")

    # ---- services -------------------------------------------------------- #
    async def restart(self, service: str) -> dict:
        return await self._request("POST", f"/v1/services/{service}/restart")

    async def logs(self, service: str, lines: int = 200) -> list[str]:
        data = await self._request("GET", "/v1/logs", params={"service": service, "lines": lines})
        return list((data or {}).get("lines") or [])

    # ---- certificate ----------------------------------------------------- #
    async def renew_csr(self) -> str:
        data = await self._request("POST", "/v1/cert/renew")
        csr = (data or {}).get("csr_pem")
        if not csr:
            raise AgentError("agent returned no CSR")
        return csr

    async def install_cert(self, cert_pem: str, ca_pem: Optional[str] = None) -> dict:
        body = {"cert_pem": cert_pem}
        if ca_pem:
            body["ca_pem"] = ca_pem
        return await self._request("PUT", "/v1/cert", json=body)
