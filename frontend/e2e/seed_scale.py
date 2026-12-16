"""SYNTHETIC multi-host fixtures for the Encrypted DNS scalability acceptance (R6.2.4).

Like seed.py, this writes what fake agents "reported" into the throwaway test database: it is a test fixture, it never
runs in production, and every screenshot taken from it is labelled synthetic. It creates any number of directors and
backends for one zone and fills in the reported state each of them would send.

  python3 seed_scale.py <zone_id> '<json>'     run from backend/, with the backend's environment
  json: {vip, vip6, directors:[{name, address, age, owner, eligible, services, verified, stale, online, version}],
         backends:[{name, address, address6, online, state, tls, doh_backend, cert_days, cert_host, gateway, version, message, retry}],
         host, caps, mgmt:{<agent name>: {state, listeners:[...], age}}}
"""
import json
import sys
from datetime import datetime, timedelta

from sqlmodel import Session, select

from app.database import engine
from app.models import Agent, InstallMethod, LbMode, LoadBalancer, Server, SyncStatus, Zone
from app.security import encrypt_secret

CERT = "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----"
CAPS = ["ipvs.services.v1", "ipvs.dot-probe.v1", "ipvs.doh.v1", "ipvs.doq.v1", "admin-access.v1"]


def now_minus(seconds):
    return (datetime.utcnow() - timedelta(seconds=seconds)).isoformat() + "Z"


def main(zone_id, spec):
    host = spec.get("host", "dns-test.example.net")
    if spec.get("mgmt_only"):
        # only what the agents reported about management access (never touches settings or ids)
        with Session(engine) as s:
            for a in s.exec(select(Agent).where(Agent.zone_id == zone_id)).all():
                key = a.name[: -len("-host")]
                if key in spec["mgmt"]:
                    m = spec["mgmt"][key]
                    a.admin_state = {"status": {"state": m.get("state", "ready"), "listeners": m.get("listeners", []), "identities": m.get("identities", [])}, "collected_at": datetime.utcnow().isoformat() + "+00:00"}
                a.status = SyncStatus.online
                s.add(a)
            s.commit()
        return
    with Session(engine) as s:
        zone = s.get(Zone, zone_id)
        if spec.get("vip"):
            zone.vip, zone.vip6 = spec["vip"], spec.get("vip6")
            zone.vrrp_router_id = 53
            zone.vrrp_auth_enc = encrypt_secret("8charsMx")
            s.add(zone)
        for old in s.exec(select(LoadBalancer).where(LoadBalancer.zone_id == zone_id)).all():
            s.delete(old)
        for old in s.exec(select(Server).where(Server.zone_id == zone_id)).all():
            s.delete(old)
        s.commit()
        caps = spec.get("caps", CAPS)
        mgmt = spec.get("mgmt", {})
        for d in spec.get("directors", []):
            info = {"capabilities": caps, "activation": [{"kind": k} for k in spec.get("activation", ["dot", "doh", "doq"])], "desired_hashes": {"admin_access": None},
                    "agent_version": d.get("version", "0.6.0-rc1-dev.synthetic")}
            a = Agent(name=f"{d['name']}-host", url="https://127.0.0.1:9", address=d["address"], port=9, zone_id=zone_id, cert_pem=CERT,
                      status=SyncStatus.online if d.get("online", True) else SyncStatus.offline, info=info, version=d.get("version", "0.6.0-rc1-dev.synthetic"),
                      last_seen=datetime.utcnow() - timedelta(seconds=int(d.get("seen", 3))))
            if d["name"] in mgmt:
                m = mgmt[d["name"]]
                a.admin_state = {"status": {"state": m.get("state", "ready"), "listeners": m.get("listeners", [])}, "collected_at": datetime.utcnow().isoformat() + "+00:00"}
            s.add(a)
            s.commit()
            s.refresh(a)
            age = int(d.get("age", 5))
            runtime = {"checked_at": now_minus(age), "keepalived_active": True,
                       "vip": {"ipv4": {"configured": True, "owner": bool(d.get("owner", True))}, "ipv6": {"configured": True, "owner": bool(d.get("owner", True))}},
                       "eligibility": {"state": "eligible" if d.get("eligible", True) else "ineligible", "reason": d.get("reason", ""), "source": "standalone-process"},
                       "vrrp_state": "master" if d.get("owner", True) else "backup", "vrrp_state_source": "derived"}
            ka = {"state": "ready", "applied_services": d.get("services", []), "service_model": "explicit",
                  "service_verification": {"state": "verified" if d.get("verified", True) else "pending"}}
            if not d.get("no_runtime"):
                ka["runtime"] = runtime
            s.add(LoadBalancer(name=d["name"], zone_id=zone_id, agent_id=a.id, mode=LbMode.ipvs, vrrp_priority=int(d.get("priority", 150)), vip_interface="eth0",
                               keepalived_state=ka, in_sync=True, status=SyncStatus.online if d.get("online", True) else SyncStatus.offline))
        for b in spec.get("backends", []):
            info = {"capabilities": caps, "activation": [{"kind": k} for k in spec.get("activation", ["dot", "doh", "doq"])], "desired_hashes": {"admin_access": None},
                    "ipv6_addresses": [b["address6"]] if b.get("address6") else [], "agent_version": b.get("version", "0.6.0-rc1-dev.synthetic")}
            enc = {}
            if b.get("cert_days") is not None:
                enc["certificates"] = {"certificate": {"not_after": (datetime.utcnow() + timedelta(days=b["cert_days"])).isoformat() + "Z",
                                                       "fingerprint": b.get("fingerprint", "ab:cd:ef"), "names": [b.get("cert_host", host)]}}
            if b.get("gateway"):
                enc["dohgateway"] = b["gateway"]
            a = Agent(name=f"{b['name']}-host", url="https://127.0.0.1:9", address=b["address"], port=9, zone_id=zone_id, cert_pem=CERT,
                      status=SyncStatus.online if b.get("online", True) else SyncStatus.offline, info=info, encrypted_state=enc or None,
                      version=b.get("version", "0.6.0-rc1-dev.synthetic"), last_seen=datetime.utcnow() - timedelta(seconds=int(b.get("seen", 3))))
            if b["name"] in mgmt:
                m = mgmt[b["name"]]
                a.admin_state = {"status": {"state": m.get("state", "ready"), "listeners": m.get("listeners", [])}, "collected_at": datetime.utcnow().isoformat() + "+00:00"}
            s.add(a)
            s.commit()
            s.refresh(a)
            st = {"state": b.get("state", "ready"), "tls_listeners": bool(b.get("tls", True)), "doh_backend": bool(b.get("doh_backend", True))}
            if b.get("message"):
                st["message"] = b["message"]
            if b.get("retry"):
                st["retry"] = b["retry"]
            s.add(Server(name=b["name"], zone_id=zone_id, enabled=bool(b.get("enabled", True)), url=f"http://{b['address']}:3000", username="admin",
                         password_enc=encrypt_secret("pw"), agent_id=a.id, install_method=InstallMethod.docker, dns_port=53, address6=b.get("address6"),
                         agent_state=st, status=SyncStatus.online if b.get("online", True) else SyncStatus.offline))
        s.commit()


if __name__ == "__main__":
    main(int(sys.argv[1]), json.loads(sys.argv[2]))
