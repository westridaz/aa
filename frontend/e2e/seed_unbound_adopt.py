"""Seed SYNTHETIC adoption states for the C3 browser test (R6.3 C3).

No agent runs in CI, so this writes a fake agent (the manager cannot reach it: its address is a closed port), a server that uses it
and the manager's record of an adoption in one state into the THROWAWAY test database. The previews, the apply result and the status
are the agent's own contract documents (agent/internal/unboundadopt/testdata). Screenshots made from it are labelled synthetic.
Nothing here is a measurement of a real host.

  python3 seed_unbound_adopt.py <zone_id> '<json>'     run from backend/, with the backend's environment
  json keys: name, variant (offer | previewed | conflict | adopted | drifted | unavailable | observed | released_keep | released_remove |
  released_observe | rolled_back | old_agent | load_balancer)
Prints the new server id.
"""
import importlib.util
import json
import pathlib
import sys

from sqlmodel import Session

from app.database import engine
from app.models import Agent, InstallMethod, LoadBalancer, Server, SyncStatus, UnboundConfig, UnboundObservation, utcnow
from app.security import encrypt_secret

spec = importlib.util.spec_from_file_location("seed_unbound", pathlib.Path(__file__).with_name("seed_unbound.py"))
seed_unbound = importlib.util.module_from_spec(spec)
spec.loader.exec_module(seed_unbound)

DATA = pathlib.Path(__file__).resolve().parents[2] / "agent" / "internal" / "unboundadopt" / "testdata"
CAP_ADOPT = "resolver.unbound.adopt.v1"


def golden(name):
    return json.loads((DATA / f"{name}.golden.json").read_text())


def main(zone_id, patch):
    name, variant = patch.get("name", "adopt-dns"), patch.get("variant", "offer")
    caps = ["ipvs.services.v1", "resolver.unbound.discovery.v1"] + ([] if variant == "old_agent" else [CAP_ADOPT])
    with Session(engine) as s:
        agent = Agent(name=f"{name}-host", url="https://127.0.0.1:9", address="127.0.0.5", port=9, zone_id=zone_id,
                      cert_pem="-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----", status=SyncStatus.online,
                      version="0.6.0-rc1-dev.synthetic0000", info={"capabilities": caps})
        s.add(agent)
        s.commit()
        s.refresh(agent)
        server = Server(name=name, zone_id=zone_id, enabled=True, url="http://127.0.0.5:3000", username="admin", password_enc=encrypt_secret("pw"),
                        agent_id=agent.id, install_method=InstallMethod.docker, dns_port=53, agent_state={"state": "ready"})
        s.add(server)
        s.commit()
        s.refresh(server)
        if variant == "load_balancer":
            s.add(LoadBalancer(name=f"{name}-lb", zone_id=zone_id, agent_id=agent.id))
        obs = seed_unbound.payload("reference")
        s.add(UnboundObservation(server_id=server.id, ok=True, state=obs["state"], reason=obs["state_reason"], discovery_hash=obs["discovery_hash"],
                                 agent_version="0.6.0-rc1-dev.synthetic0000", actor="synthetic", payload=obs))
        cfg = UnboundConfig(server_id=server.id, state=obs["state"], managed=False, observed_hash=obs["discovery_hash"], last_observed_at=utcnow())
        now = utcnow().isoformat()
        adoption = None
        if variant in ("previewed", "conflict"):
            pv = golden("preview_conflict" if variant == "conflict" else "preview")
            pv["observed_hash"] = obs["discovery_hash"]   # the host still matches what the manager last saw
            adoption = {"preview": {"request": {"level": "fragment", "options": {}, "override": {}}, "response": pv, "at": now, "by": "synthetic"},
                        "history": [{"at": now, "action": "preview", "result": "ok", "by": "synthetic", "detail": ""}]}
        elif variant in ("released_keep", "released_remove", "released_observe", "rolled_back"):
            # after a SUCCESSFUL release or rollback the manager's state is back to discovered_unmanaged and the result is the agent's own
            res = golden("apply_result")
            observe = variant == "released_observe"
            action = "rollback" if variant == "rolled_back" else "release"
            res["record"].update(level="observe" if observe else "fragment", state="rolled_back" if action == "rollback" else "released")
            res.update(state=res["record"]["state"], changed=True)
            detail = "" if action == "rollback" else f"remove_fragment={variant == 'released_remove'}"
            adoption = {"record": res["record"], "result": {**res, "at": now},
                        "history": [{"at": now, "action": "apply", "result": "ok", "by": "admin", "detail": "level=" + res["record"]["level"]},
                                    {"at": now, "action": action, "result": "ok", "by": "admin", "detail": detail}]}
        elif variant in ("adopted", "drifted", "unavailable", "observed"):
            res = golden("apply_result")
            level = "observe" if variant == "observed" else "fragment"
            if variant == "observed":
                res["record"].update(level="observe", state="observed_only", options={}, fragment_sha256="")
            cfg.state = "observed_only" if variant == "observed" else "adopted_fragment"
            status = {"state": variant if variant in ("drifted", "unavailable") else cfg.state, "at": now,
                      "reasons": {"drifted": ["the fragment was changed after it was written"],
                                  "unavailable": ["The agent could not be asked: connection refused"]}.get(variant, [])}
            adoption = {"record": res["record"], "result": {**res, "at": now}, "status": status,
                        "approval": {"by": "admin", "at": now, "preview_hash": res["record"]["preview_hash"], "level": level},
                        "history": [{"at": now, "action": "apply", "result": "ok", "by": "admin", "detail": f"level={level}"}]}
        cfg.adoption = adoption
        s.add(cfg)
        s.commit()
        print(server.id)


if __name__ == "__main__":
    main(int(sys.argv[1]), json.loads(sys.argv[2]) if len(sys.argv) > 2 else {})
