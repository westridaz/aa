"""Seed SYNTHETIC installation states for the C2 browser test (R6.3 C2).

No agent runs in CI, so this writes a fake agent (the manager cannot reach it: its address is a closed port), a server that uses it
and the manager's record of an installation in one phase, into the THROWAWAY test database. Screenshots made from it are labelled
synthetic. Nothing here is a measurement of a real host.

  python3 seed_unbound_install.py <zone_id> '<json>'     run from backend/, with the backend's environment
  json keys: name, variant (fresh | awaiting | installing | not_verified | failed | ready | load_balancer | old_agent | existing), mem
Prints the new server id.
"""
import json
import sys

from sqlmodel import Session

from app.database import engine
from app.models import Agent, InstallMethod, LoadBalancer, Server, SyncStatus, UnboundConfig, UnboundObservation, utcnow
from app.security import encrypt_secret
import importlib.util, pathlib

spec = importlib.util.spec_from_file_location("seed_unbound", pathlib.Path(__file__).with_name("seed_unbound.py"))
seed_unbound = importlib.util.module_from_spec(spec)
spec.loader.exec_module(seed_unbound)

CAP_INSTALL = "resolver.unbound.install.v1"
PASS = "passed"


def report(**over):
    ids = [("package_installed", "package"), ("config_valid", "config"), ("process_running", "process"), ("sockets_expected", "sockets"),
           ("resolution", "resolution"), ("dnssec_valid", "dnssec"), ("dnssec_bogus", "dnssec")]
    checks = [{"id": i, "group": g, "status": over.get(g, PASS), "detail": over.get(g + "_detail", "")} for i, g in ids]
    return {"checks": checks, "ready": all(c["status"] == PASS for c in checks), "checked_at": utcnow().isoformat(), "dns_checked": True}


def main(zone_id, patch):
    name = patch.get("name", "fresh-dns")
    variant = patch.get("variant", "awaiting")
    mem = int(patch.get("mem", 4096))
    caps = ["ipvs.services.v1"] + ([] if variant == "old_agent" else [CAP_INSTALL, "resolver.unbound.discovery.v1"])
    with Session(engine) as s:
        agent = Agent(name=f"{name}-host", url="https://127.0.0.1:9", address="127.0.0.4", port=9, zone_id=zone_id,
                      cert_pem="-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----", status=SyncStatus.online,
                      version="0.6.0-rc1-dev.synthetic0000", info={"capabilities": caps})
        s.add(agent)
        s.commit()
        s.refresh(agent)
        server = Server(name=name, zone_id=zone_id, enabled=True, url="http://127.0.0.4:3000", username="admin", password_enc=encrypt_secret("pw"),
                        agent_id=agent.id, install_method=InstallMethod.docker, dns_port=53, agent_state={"state": "ready"})
        s.add(server)
        s.commit()
        s.refresh(server)
        if variant == "load_balancer":
            s.add(LoadBalancer(name=f"{name}-lb", zone_id=zone_id, agent_id=agent.id))
        obs = seed_unbound.payload("reference" if variant == "existing" else "not_installed")
        if variant != "existing":
            # a host with nothing on it has nothing to have verified: every discovery statement is "not checked"
            obs["checks"] = {k: {"status": "not_checked", "detail": "nothing is installed"} for k in obs["checks"]}
        s.add(UnboundObservation(server_id=server.id, ok=True, state=obs["state"], reason=obs["state_reason"], discovery_hash=obs["discovery_hash"],
                                 agent_version="0.6.0-rc1-dev.synthetic0000", actor="synthetic", payload=obs))
        cfg = UnboundConfig(server_id=server.id, state=obs["state"], managed=False, observed_hash=obs["discovery_hash"], last_observed_at=utcnow())
        host = {"mem_total_mib": mem, "cpus": 2}
        intent = {"enabled": True, "settings": {}, "requested_by": "synthetic", "requested_at": utcnow().isoformat()}
        now = utcnow().isoformat()
        if variant in ("awaiting", "installing", "not_verified", "failed", "ready"):
            inst = {"intent": intent, "phase": "awaiting_approval", "agent": {"state": "installing", "host": host}, "checked_at": now}
            if variant != "awaiting":
                from app import unbound_install as ui
                plan = ui.plan_hash(ui.normalize({}, mem))
                inst["approval"] = {"plan_hash": plan, "approved_by": "admin", "approved_at": now}
            if variant == "installing":
                inst.update(phase="installing", agent={"state": "installing", "host": host, "install": {"phase": "unpacked"}})
            elif variant == "not_verified":
                inst.update(phase="not_verified", reason="Unbound is installed and running on loopback but not verified yet: no outbound DNS",
                            agent={"state": "error", "host": host, "install": {"phase": "started"}, "message": "Unbound is installed and running on loopback but not verified yet: no outbound DNS",
                                   "report": report(resolution="failed", resolution_detail="127.0.0.1 udp: i/o timeout", dnssec="not_checked")})
            elif variant == "failed":
                inst.update(phase="failed", reason="installation failed and was rolled back, the host is as it was: the generated configuration is not valid",
                            agent={"state": "error", "host": host, "install": {"phase": "planned"}, "retry": {"blocked": True}})
            elif variant == "ready":
                inst.update(phase="ready", agent={"state": "ready", "host": host, "install": {"phase": "ready", "ready_at": now}, "report": report()})
                cfg.managed, cfg.state = True, "managed"
            cfg.install = inst
            cfg.desired_hash = (inst.get("approval") or {}).get("plan_hash")
        s.add(cfg)
        s.commit()
        print(server.id)


if __name__ == "__main__":
    main(int(sys.argv[1]), json.loads(sys.argv[2]) if len(sys.argv) > 2 else {})
