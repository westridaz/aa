"""Seed synthetic Resolver (Unbound) data for the C1 browser test (R6.3 C1).

The browser test drives the REAL built interface against the REAL backend. No agent runs in CI, so this writes a fake
agent, a server that uses it and one discovery observation (built from the Ubuntu 26.04 contract sample that the Go fixture
generates) into the THROWAWAY test database. It is a fixture: it never runs in production, and screenshots made with it are
labelled synthetic.

  python3 seed_unbound.py <zone_id> '<json>'     run from backend/, with the backend's environment
  json keys: name, capability (bool, default true), variant (reference | not_installed | unsupported | failed | none)
Prints the new server id.
"""
import copy
import json
import sys
from pathlib import Path

from sqlmodel import Session

from app.database import engine
from app.models import Agent, InstallMethod, Server, SyncStatus, UnboundConfig, UnboundObservation, utcnow
from app.security import encrypt_secret

GOLDEN = Path(__file__).resolve().parents[2] / "backend" / "tests" / "golden" / "unbound_ubuntu2604.json"


def payload(variant):
    p = json.loads(GOLDEN.read_text())
    if variant == "not_installed":
        p.update(state="not_installed", state_reason="no_package_no_binary", listeners=[], certificates=[])
    elif variant == "unsupported":
        p["state"] = "existing_unsupported"
        p["state_reason"] = "unsupported_os"
        p["host"] = {**p["host"], "os_id": "alpine", "version_id": "3.20", "pretty_name": "Alpine Linux 3.20"}
    return p


def main(zone_id, patch):
    name = patch.get("name", "TEST-DNS")
    variant = patch.get("variant", "reference")
    caps = ["ipvs.services.v1"] + (["resolver.unbound.discovery.v1"] if patch.get("capability", True) else [])
    with Session(engine) as s:
        agent = Agent(name=f"{name}-host", url="https://127.0.0.1:9", address="127.0.0.3", port=9, zone_id=zone_id,
                      cert_pem="-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----", status=SyncStatus.online,
                      version="0.6.0-rc1-dev.synthetic0000", info={"capabilities": caps})
        s.add(agent)
        s.commit()
        s.refresh(agent)
        server = Server(name=name, zone_id=zone_id, enabled=True, url="http://127.0.0.3:3000", username="admin",
                        password_enc=encrypt_secret("pw"), agent_id=agent.id, install_method=InstallMethod.docker, dns_port=53,
                        agent_state={"state": "ready"})
        s.add(server)
        s.commit()
        s.refresh(server)
        if variant != "none":
            if variant == "failed":
                s.add(UnboundObservation(server_id=server.id, ok=True, state="discovered_unmanaged", discovery_hash=payload("reference")["discovery_hash"],
                                         agent_version="0.6.0-rc1-dev.synthetic0000", actor="synthetic", payload=payload("reference")))
                s.add(UnboundObservation(server_id=server.id, ok=False, state="unreachable", reason="agent_unreachable", actor="synthetic",
                                         error="The agent did not answer."))
                state = "unreachable"
            else:
                p = payload(variant)
                s.add(UnboundObservation(server_id=server.id, ok=True, state=p["state"], reason=p["state_reason"], discovery_hash=p["discovery_hash"],
                                         agent_version="0.6.0-rc1-dev.synthetic0000", actor="synthetic", payload=p))
                state = p["state"]
            s.add(UnboundConfig(server_id=server.id, state=state, managed=False, observed_hash=payload("reference")["discovery_hash"], last_observed_at=utcnow()))
            s.commit()
        print(server.id)


if __name__ == "__main__":
    main(int(sys.argv[1]), json.loads(sys.argv[2]) if len(sys.argv) > 2 else {})
