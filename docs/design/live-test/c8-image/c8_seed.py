"""Synthetic test data for GAP-3, created through the manager's own HTTP API (so the earlier release writes it in its own format).
Nothing here is real: documentation-range addresses (RFC 5737 / .test names), a throwaway local password. PREPARED, NOT RUN LIVE."""
from __future__ import annotations

SYNTH_PASSWORD = "C8-synthetic-Passw0rd-123"

SEED_MINIMUM = {"zone": 2, "dnsrecord": 3, "user": 2, "upstream": 1, "forwardzone": 1, "localentry": 2, "server": 1}


def seed(api) -> dict:
    made: dict = {}
    for name, slug in (("C8 Synthetic Zone A", "c8-a"), ("C8 Synthetic Zone B", "c8-b")):
        code, z = api.post("/api/zones", {"name": name, "slug": slug})
        assert code in (200, 201), f"zone: {code} {z}"
        made.setdefault("zones", []).append(z["id"])
    for dom, ans in (("c8-one.test", "192.0.2.11"), ("c8-two.test", "192.0.2.12"), ("c8-three.test", "2001:db8::13")):
        code, r = api.post("/api/records", {"domain": dom, "answer": ans, "description": "C8 synthetic"})
        assert code in (200, 201), f"record {dom}: {code} {r}"
    code, u = api.post("/api/users", {"username": "c8-editor", "password": SYNTH_PASSWORD, "role": "editor"})
    assert code in (200, 201), f"user: {code} {u}"
    code, r = api.post("/api/upstreams", {"address": "192.0.2.53", "description": "C8 synthetic"})
    assert code in (200, 201), f"upstream: {code} {r}"
    code, r = api.post("/api/forward-zones", {"domains": "c8-corp.test", "upstreams": "192.0.2.54"})
    assert code in (200, 201), f"forward zone: {code} {r}"
    for kind, dom in (("blocklist", "c8-blocked.test"), ("allowlist", "c8-allowed.test")):
        code, r = api.post("/api/lists/local", {"kind": kind, "domain": dom, "note": "C8 synthetic"})
        assert code in (200, 201), f"local entry: {code} {r}"
    code, s = api.post("/api/servers", {"name": "c8-synthetic-disabled", "url": "http://192.0.2.1:3000", "username": "x", "password": "unused", "enabled": False, "zone_id": made["zones"][0]})
    assert code in (200, 201), f"server: {code} {s}"
    return made
