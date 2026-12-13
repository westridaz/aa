"""The address of the person making a request, also when a trusted reverse proxy sits in between."""
from __future__ import annotations

import ipaddress
from functools import lru_cache

from fastapi import Request

from .config import settings


@lru_cache(maxsize=8)
def _nets(raw: str):
    out = []
    for part in raw.split(","):
        part = part.strip()
        if part:
            try:
                out.append(ipaddress.ip_network(part, strict=False))
            except ValueError:
                continue
    return tuple(out)


def _is_trusted(addr: str, nets) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return any(ip in n for n in nets)


def _valid(addr: str | None) -> str | None:
    try:
        return str(ipaddress.ip_address((addr or "").strip()))
    except ValueError:
        return None


def client_ip(request: Request) -> str:
    """The connecting address, unless it is one of TRUSTED_PROXIES. For a trusted proxy the real
    client is read from Cloudflare's CF-Connecting-IP, else from X-Forwarded-For (walking from the
    right and skipping further trusted proxies). Anything from an untrusted peer is ignored, so the
    headers cannot be forged by someone connecting directly."""
    peer = request.client.host if request.client else "unknown"
    nets = _nets(settings.trusted_proxies)
    if not nets or not _is_trusted(peer, nets):
        return peer
    cf = _valid(request.headers.get("cf-connecting-ip"))
    if cf:
        return cf
    for hop in reversed([h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]):
        ip = _valid(hop)
        if ip and not _is_trusted(ip, nets):
            return ip
    return peer
