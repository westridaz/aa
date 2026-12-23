"""Seed SYNTHETIC servers for the C5 browser test (R6.3 C5-R1). Run from backend/ with the backend's environment.

  python3 seed_unbound_upstream.py <zone_id> '<json>'     json keys: name, agent_port, adguard_port, variant
  variants: managed | adopted (an Unbound the manager did not install) | oldagent (the agent does not list the proof capability)
            | dot (managed, DoT off, a synthetic TEST DoT authorization) | dotenabled (DoT on for the synthetic name) | dotintegrated (DoT on and used by AdGuard Home)
            | integrated (already added: mode add, entry 127.0.0.1:5335, previous = the operator list) | failedunbound (integrated, last report failing)
Prints the new server id. The agent and AdGuard Home are the synthetic host in fake_upstream_host.py; nothing here is a measurement.
"""
import importlib.util
import json
import pathlib
import sys

from sqlmodel import Session

from app.database import engine
from app import encrypted
from app.models import Agent, InstallMethod, Server, SyncStatus, UnboundConfig, UnboundObservation, utcnow
from app.security import encrypt_secret

spec = importlib.util.spec_from_file_location("seed_unbound", pathlib.Path(__file__).with_name("seed_unbound.py"))
seed_unbound = importlib.util.module_from_spec(spec)
spec.loader.exec_module(seed_unbound)

CAPS = ["ipvs.services.v1", "resolver.unbound.discovery.v1", "resolver.unbound.adopt.v1", "resolver.unbound.config.v1", "resolver.unbound.upstream_proof.v1", "resolver.unbound.dot.v2"]
OPERATOR = ["https://dns.example.net/dns-query", "[/corp.lan/]10.0.0.53"]
MINE = "127.0.0.1:5335"
DOT_NAME = "dot-e2e.unbound.fournine.ltd"


def main(zone_id, patch):
    name, variant = patch["name"], patch.get("variant", "managed")
    caps = [c for c in CAPS if not (variant == "oldagent" and c.endswith("upstream_proof.v1"))]
    with Session(engine) as s:
        agent = Agent(name=f"{name}-host", url=f"https://127.0.0.1:{patch['agent_port']}", address="127.0.0.1", port=patch["agent_port"], zone_id=zone_id,
                      cert_pem="-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----", status=SyncStatus.online,
                      version="0.6.0-rc1-dev.synthetic0000", info={"capabilities": caps})
        s.add(agent)
        s.commit()
        s.refresh(agent)
        server = Server(name=name, zone_id=zone_id, enabled=True, url=f"http://127.0.0.1:{patch['adguard_port']}", username="admin",
                        password_enc=encrypt_secret("pw"), agent_id=agent.id, install_method=InstallMethod.bare_metal if variant.startswith("dot") else InstallMethod.docker, dns_port=53, agent_state={"state": "ready"})
        s.add(server)
        s.commit()
        s.refresh(server)
        obs = seed_unbound.payload("reference")
        s.add(UnboundObservation(server_id=server.id, ok=True, state=obs["state"], reason=obs["state_reason"], discovery_hash=obs["discovery_hash"],
                                 agent_version="0.6.0-rc1-dev.synthetic0000", actor="synthetic", payload=obs))
        managed = variant != "adopted"
        cfg = UnboundConfig(server_id=server.id, state="managed" if managed else "adopted_fragment", managed=managed, observed_hash=obs["discovery_hash"],
                            last_observed_at=utcnow())
        ok = variant != "failedunbound"
        cfg.install = {"phase": "ready", "intent": {"enabled": True, "port": 5335, "ipv6": "auto", "settings": {}},
                       "agent": {"install": {"phase": "ready"}, "report": {"ready": ok, "checked_at": utcnow().isoformat(), "dns_checked": True, "checks": []}}}
        if variant in ("integrated", "failedunbound"):
            cfg.upstream = {"mode": "add", "entries": [MINE], "previous": OPERATOR, "applied_list": OPERATOR + [MINE], "applied_at": utcnow().isoformat(),
                            "applied_by": "synthetic", "history": []}
        if variant in ("dot", "dotenabled", "dotintegrated"):
            if "dot" not in encrypted.active_grants(s):
                encrypted.authorize(s, "dot", scope="test", days=1, by="synthetic")          # the operator's TEST grant: a synthetic row, not a real grant
        if variant in ("dotenabled", "dotintegrated"):
            cfg.dot = {"enabled": True, "tls_name": DOT_NAME, "min_remaining_hours": 24}
        if variant == "dotintegrated":
            entry = f"tls://{DOT_NAME}:8535"
            cfg.upstream = {"mode": "add", "transport": "dot", "entries": [entry], "previous": OPERATOR, "applied_list": OPERATOR + [entry],
                            "applied_at": utcnow().isoformat(), "applied_by": "synthetic", "history": []}
        s.add(cfg)
        s.commit()
        print(server.id)


if __name__ == "__main__":
    main(int(sys.argv[1]), json.loads(sys.argv[2]))
