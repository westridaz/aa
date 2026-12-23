"""A second, throwaway backend for the R6.4.3 browser test: certificate delivery switched on, and SYNTHETIC hosts.

The router, the database, the rollout logic and the interface are the real code. Only the call to a host is replaced: three invented hosts
that answer like the agent's delivery endpoint and can be told to misbehave through POST /__host/<name>. It listens on loopback only and
never runs in production. Run from backend/ with the backend's environment:   python3 serve_delivery.py <port>
"""
import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))

import uvicorn  # noqa: E402
from fastapi import Request  # noqa: E402
from sqlmodel import Session, select  # noqa: E402

from app import certdelivery, certmgr  # noqa: E402
from app.agent_client import AgentError  # noqa: E402
from app.database import engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import CertificateGeneration  # noqa: E402

HOSTS = {}


class Host:
    def __init__(self):
        self.online, self.fail, self.live, self.last, self.keys = True, None, None, {"phase": "idle"}, 0
        self.mirror = {"enabled": False, "state": "off", "existing_leaf_fingerprint": ""}

    def status(self):
        return json.loads(json.dumps({"authorized": True, **self.last, "live": self.live, "mirror": self.mirror}))


class Client:
    def __init__(self, name):
        self.h = HOSTS.setdefault(name, Host())

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return None

    async def cert_delivery_status(self):
        if not self.h.online:
            raise AgentError("no answer")
        return self.h.status()

    async def cert_deliver(self, b):
        h = self.h
        h.keys += "PRIVATE KEY" in b["private_key_pem"]
        ids = {k: b[k] for k in ("delivery_id", "generation", "leaf_fingerprint", "chain_fingerprint")}
        checks = [{"protocol": "dot", "family": f, "ok": not h.fail, "result": "no_valid_answer" if h.fail else "served"} for f in ("ipv4", "ipv6")]
        if h.fail:
            h.last = {**ids, "phase": "rolled_back", "reason": h.fail, "rollback_proven": True, "checks": checks}
            return h.status()
        with Session(engine) as s:
            g = s.exec(select(CertificateGeneration).where(CertificateGeneration.leaf_fp == b["leaf_fingerprint"])).first()
        h.live = {"leaf_fingerprint": g.leaf_fp, "chain_fingerprint": g.chain_fp, "not_after": certmgr._iso(g.not_after), "managed": True}
        h.last = {**ids, "phase": "verified", "checks": checks}
        m, there = b["mirror"], h.mirror["existing_leaf_fingerprint"]
        h.mirror["enabled"] = m["enabled"]
        if not m["enabled"]:
            h.mirror["state"] = "off"
        elif there in ("", m["takeover_fingerprint"], h.mirror.get("leaf_fingerprint")):
            h.mirror.update(state="current", leaf_fingerprint=g.leaf_fp, existing_leaf_fingerprint=g.leaf_fp)
        else:
            h.mirror["state"] = "takeover_required"
        return h.status()


@app.post("/__host/{name}")
async def control(name: str, request: Request):
    h = HOSTS.setdefault(name, Host())
    for k, v in (await request.json()).items():
        if k == "existing":
            h.mirror["existing_leaf_fingerprint"] = v
        else:
            setattr(h, k, v)
    return {"keys": h.keys, "live": h.live}


app.router.routes.insert(0, app.router.routes.pop())        # before the interface's catch-all
certdelivery.make_client = lambda agent: Client(agent.name)
_sleep = asyncio.sleep


async def loop():
    while True:
        await certdelivery.run_once()
        await _sleep(0.3)


certdelivery.loop = loop
certdelivery.BACKOFF_MAX = certdelivery.timedelta(seconds=1)
uvicorn.run(app, host="127.0.0.1", port=int(sys.argv[1]), log_level="warning")
