"""Seed SYNTHETIC configuration states for the C4 browser test (R6.3 C4).

No agent runs in CI, so this writes a fake agent (the manager cannot reach it: its address is a closed port), a server that uses it and the
manager's record of a managed configuration in one state into the THROWAWAY test database. The document, previews and operations are the
agent's own contract documents (agent/internal/unboundadopt/testdata/cfg_*.golden.json). Screenshots made from it are labelled synthetic.
Nothing here is a measurement of a real host.

  python3 seed_unbound_config.py <zone_id> '<json>'     run from backend/, with the backend's environment
  json keys: name, variant (unmanaged | observed | adopted | managed | previewed | expansion | opchanged | running | committed | rolled_back |
  failed | unavailable | old_agent)
Prints the new server id.
"""
import copy
import importlib.util
import json
import pathlib
import sys

from sqlmodel import Session

from app.database import engine
from app.models import Agent, InstallMethod, Server, SyncStatus, UnboundConfig, UnboundObservation, utcnow
from app.security import encrypt_secret

spec = importlib.util.spec_from_file_location("seed_unbound", pathlib.Path(__file__).with_name("seed_unbound.py"))
seed_unbound = importlib.util.module_from_spec(spec)
spec.loader.exec_module(seed_unbound)

DATA = pathlib.Path(__file__).resolve().parents[2] / "agent" / "internal" / "unboundadopt" / "testdata"
CAPS = ["ipvs.services.v1", "resolver.unbound.discovery.v1", "resolver.unbound.adopt.v1", "resolver.unbound.config.v1"]


def golden(name):
    return json.loads((DATA / f"cfg_{name}.golden.json").read_text())


def main(zone_id, patch):
    name, variant = patch.get("name", "config-dns"), patch.get("variant", "adopted")
    caps = [c for c in CAPS if not (variant == "old_agent" and c.endswith("config.v1"))]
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
        obs = seed_unbound.payload("reference")
        s.add(UnboundObservation(server_id=server.id, ok=True, state=obs["state"], reason=obs["state_reason"], discovery_hash=obs["discovery_hash"],
                                 agent_version="0.6.0-rc1-dev.synthetic0000", actor="synthetic", payload=obs))
        cfg = UnboundConfig(server_id=server.id, state=obs["state"], managed=False, observed_hash=obs["discovery_hash"], last_observed_at=utcnow())
        now = utcnow().isoformat()
        base = golden("preview")["base_revision"]
        if variant == "observed":
            cfg.state = "observed_only"
        elif variant not in ("unmanaged", "old_agent"):
            managed = variant in ("managed", "drifted_managed") or patch.get("target") == "managed"
            cfg.state, cfg.managed = ("managed" if managed else "adopted_fragment"), managed
            doc = golden("document")
            doc["revision"] = base
            if variant != "committed":
                # the document golden was taken AFTER the change; every other state shows the host as it was before it
                for o in doc["options"]:
                    if o["name"] == "msg-cache-size":
                        o.update(desired="64m", effective="67108864", runtime="67108864")
            doc["observed_hash"] = obs["discovery_hash"]
            if managed:
                doc["target"], doc["target_path"] = "managed", "/etc/unbound/unbound.conf.d/90-adguard-admin.conf"
            if variant == "drifted_managed":
                doc.update(writable=False, in_sync=False, why=doc["target_path"] + " was changed after AdGuard Admin wrote it (drift); it is reported and never repaired. Roll back or release on the Management tab")
                cfg.install = {"intent": {"enabled": True, "settings": {}}, "phase": "configuration_drift", "agent": {
                    "install": {"phase": "ready"}, "report": {"ready": False, "checked_at": now, "checks": [
                        {"id": "config_valid", "group": "config", "status": "passed"},
                        {"id": "configuration_ownership", "group": "config", "status": "failed", "detail": "checksum mismatch"},
                    ]}}}
            if variant == "unavailable":
                state = {"document": {**doc, "at": now}, "status": {"state": "unavailable", "at": now, "reason": "The agent could not be asked: connection refused"}}
            else:
                state = {"document": {**doc, "at": now}, "status": {"state": "in_sync" if doc["in_sync"] else "needs_attention", "at": now, "reason": ""}, "history": []}
            if variant in ("previewed", "expansion", "opchanged", "conflict", "rollbackpreview"):
                pv = golden("preview_expansion" if variant == "expansion" else "preview")
                pv["observed_hash"] = obs["discovery_hash"]
                req = {"kind": "apply", "set": {"cache-max-ttl": "3600"} if variant == "expansion" else {"msg-cache-size": "96m"}, "unset": [],
                       "override": {}, "expand": []}
                if variant == "opchanged":
                    pv["operator_changed"] = True
                if variant == "conflict":
                    req["set"] = {"prefetch": "yes"}
                    pv["options"] = [{"name": "prefetch", "label": "Prefetch expiring cache entries", "group": "performance", "action": "conflict", "requested": "yes",
                                      "in_file": "no", "effective": "no", "after": "no", "source": "operator_defined", "expansion": False}]
                    pv["warnings"] = ["prefetch is set in your own file /etc/unbound/unbound.conf.d/10-operator.conf; the managed value would win only if you allow it"]
                if variant == "rollbackpreview":
                    req.update(kind="rollback", set={})
                    pv["kind"] = "rollback"
                    pv["options"][0].update(action="revert", requested="", after="67108864", in_file="96m", effective="100663296")
                state["preview"] = {"request": req, "response": pv, "at": now, "by": "synthetic"}
            if variant in ("running", "committed", "rolled_back", "failed"):
                op = golden("operation")
                op.update(approved_by="admin", approved_at=now, sent=True, preview_hash=op["request"]["preview_hash"], base_revision=base)
                if variant == "running":
                    op.update(phase="reloaded", application="reloaded", verification="pending", outcome="", new_revision=0, problems=[], notes=[])
                elif variant == "rolled_back":
                    op.update(outcome="rolled_back", application="restored", verification="failed", new_revision=0,
                              problems=["cloudflare.com over udp at 127.0.0.1:53: rcode 0 before, 2 after"])
                elif variant == "failed":
                    op.update(outcome="failed", application="failed", verification="failed", new_revision=0,
                              problems=["the service changed during the reload ROLLBACK FAILED; the previous file is saved at /var/lib/adguard-admin/unbound/cfgops/x.before"])
                state["operations"] = [op]
                if variant == "committed":
                    state["document"]["revision"] = op["new_revision"]
            cfg.config = state
        s.add(cfg)
        s.commit()
        print(server.id)


if __name__ == "__main__":
    main(int(sys.argv[1]), json.loads(sys.argv[2]) if len(sys.argv) > 2 else {})
