"""Seed or change what the (fake) agents of a zone "reported", for the browser test (R6.2.2).

The browser test drives the REAL built interface against the REAL backend. The backend only ever shows what
agents reported, and no agent runs in CI, so this writes those reports into the throwaway test database the
same way a reconcile pass would. It is a test fixture: it never runs in production and the screenshots that use
it are labelled as synthetic.

  python3 seed.py <zone_id> '<json>'      run from backend/, with the backend's environment
  json keys: setup (bool), server_state, agent_encrypted, lb_state, agent_info, last_seen_age (seconds)
  The string "@now-<seconds>" inside a value becomes that UTC time.
"""
import json
import re
import sys
from datetime import datetime, timedelta

from sqlmodel import Session, select

from app.database import engine
from app.models import Agent, InstallMethod, LbMode, LoadBalancer, Server, SyncStatus, Zone
from app.security import encrypt_secret


def stamp(value):
    if isinstance(value, dict):
        return {k: stamp(v) for k, v in value.items()}
    if isinstance(value, list):
        return [stamp(v) for v in value]
    if isinstance(value, str):
        m = re.fullmatch(r"@now-(\d+)", value)
        if m:
            return (datetime.utcnow() - timedelta(seconds=int(m.group(1)))).isoformat() + "Z"
    return value


def main(zone_id, patch):
    with Session(engine) as s:
        zone = s.get(Zone, zone_id)
        if patch.get("setup"):
            zone.vip, zone.vip6 = "192.0.2.53/24", "2001:db8:0:1::53/64"
            zone.vrrp_router_id = 53
            zone.vrrp_auth_enc = encrypt_secret("8charsMx")
            s.add(zone)
            agent = Agent(name="e2e-lb-host", url="https://127.0.0.1:9", address="127.0.0.1", port=9, zone_id=zone.id,
                          cert_pem="-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----", status=SyncStatus.online)
            backend_agent = Agent(name="TEST-DNS-host", url="https://127.0.0.1:9", address="127.0.0.2", port=9, zone_id=zone.id,
                                  cert_pem="-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----", status=SyncStatus.online)
            s.add(agent)
            s.add(backend_agent)
            s.commit()
            s.refresh(agent)
            s.refresh(backend_agent)
            s.add(Server(name="TEST-DNS", zone_id=zone.id, enabled=True, url="http://127.0.0.2:3000", username="admin",
                         password_enc=encrypt_secret("pw"), agent_id=backend_agent.id, install_method=InstallMethod.docker,
                         dns_port=53, agent_state={"state": "ready"}))
            s.add(LoadBalancer(name="TEST-LB", zone_id=zone.id, agent_id=agent.id, mode=LbMode.ipvs, vrrp_priority=150, vip_interface="eth0"))
            s.commit()
        lb = s.exec(select(LoadBalancer).where(LoadBalancer.zone_id == zone_id)).first()
        server = s.exec(select(Server).where(Server.zone_id == zone_id)).first()
        lb_agent, be_agent = s.get(Agent, lb.agent_id), s.get(Agent, server.agent_id)
        if "server_state" in patch:
            server.agent_state = stamp(patch["server_state"])
        # what the manager records when it could not build the desired director spec (null clears it)
        if "lb_last_error" in patch:
            lb.last_error = patch["lb_last_error"]
            lb.in_sync = False
        if "lb_state" in patch:
            lb.keepalived_state = stamp(patch["lb_state"])
        if "agent_encrypted" in patch:
            be_agent.encrypted_state = stamp(patch["agent_encrypted"])
        if "agent_info" in patch:
            lb_agent.info = stamp(patch["agent_info"])
            be_agent.info = stamp(patch["agent_info"])
        for key, agent in (("lb_last_seen_age", lb_agent), ("backend_last_seen_age", be_agent)):
            if key in patch:
                agent.last_seen = datetime.utcnow() - timedelta(seconds=int(patch[key]))
        # the manager's own background probe (which cannot reach these fake agents) may have marked them offline;
        # a seed states what the agents report, so it states their status too
        lb_agent.status = SyncStatus(patch.get("lb_status", "online"))
        be_agent.status = SyncStatus(patch.get("backend_status", "online"))
        for row in (server, lb, lb_agent, be_agent):
            s.add(row)
        s.commit()


if __name__ == "__main__":
    main(int(sys.argv[1]), json.loads(sys.argv[2]))
