"""Golden files for the specs the control plane sends for zones that exist today.

A zone that does not use a newer feature must keep sending exactly the same
JSON, because the agent hashes the raw spec and a different spec means a
different hash, a re-converge and possibly a keepalived restart on a live
director. Each golden file holds the spec and its hash.

The files were recorded from the code as it stood at the start of the
encrypted-DNS work (docs/design/encrypted-dns-phase1-baseline.md). Change one
only in an explicitly approved checkpoint, in the same commit as the change:

    UPDATE_GOLDEN=1 python -m pytest tests/test_legacy_spec_golden.py
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from app import hosts
from app.models import LbMode
from app.security import encrypt_secret
from tests.test_hosts import make_agent, make_lb, make_server

GOLDEN = Path(__file__).parent / "golden"


def check(name: str, value: dict) -> None:
    text = json.dumps({"spec": value, "spec_hash": hosts.spec_hash(value)}, indent=2, sort_keys=True) + "\n"
    path = GOLDEN / name
    if os.environ.get("UPDATE_GOLDEN") == "1":
        GOLDEN.mkdir(exist_ok=True)
        path.write_text(text)
        return
    assert path.exists(), f"missing golden file {path}; record it with UPDATE_GOLDEN=1 only in an approved checkpoint"
    assert path.read_text() == text, f"{name} changed: a legacy zone would now send a different spec"


def zone_with(session, zone, *, vip=None, vip6=None):
    zone.vip, zone.vip6 = vip, vip6
    zone.vrrp_router_id = 53
    zone.vrrp_auth_enc = encrypt_secret("8charsMx")
    session.add(zone)
    session.commit()


def ipvs_lb(session, zone, *, address6=None):
    agent = make_agent(session, "host-a", "192.0.2.10", zone)
    agent.info = {"ipv6_addresses": [address6]} if address6 else {}
    session.add(agent)
    session.commit()
    make_server(session, "dns-a", zone, agent)
    lb = make_lb(session, "lb-a", zone, agent, mode=LbMode.ipvs, vrrp_priority=150, vip_interface="eth0")
    return agent, lb


def test_ipv4_only_ipvs_zone(session, zone):
    zone_with(session, zone, vip="192.0.2.53/24")
    agent, lb = ipvs_lb(session, zone)
    backends = hosts.desired_backends(session, lb)
    check("keepalived-ipvs-ipv4-only.json", hosts.keepalived_spec(lb, zone, agent, ["192.0.2.20"], backends))
    check("ipvs-backend-ipv4-only.json", hosts.ipvs_backend_spec(zone, enabled=True))


def test_ipv6_only_ipvs_zone(session, zone):
    zone_with(session, zone, vip6="2001:db8:0:1::53/64")
    agent, lb = ipvs_lb(session, zone, address6="2001:db8:0:1::11")
    backends = hosts.desired_backends(session, lb)
    check("keepalived-ipvs-ipv6-only.json", hosts.keepalived_spec(lb, zone, agent, [], backends))
    check("ipvs-backend-ipv6-only.json", hosts.ipvs_backend_spec(zone, enabled=True))


def test_dual_stack_ipvs_zone(session, zone):
    zone_with(session, zone, vip="192.0.2.53/24", vip6="2001:db8:0:1::53/64")
    agent, lb = ipvs_lb(session, zone, address6="2001:db8:0:1::11")
    backends = hosts.desired_backends(session, lb)
    check("keepalived-ipvs-dual-stack.json", hosts.keepalived_spec(lb, zone, agent, ["192.0.2.20"], backends))
    check("ipvs-backend-dual-stack.json", hosts.ipvs_backend_spec(zone, enabled=True))


def test_dnsdist_zone_vrrp_only(session, zone):
    zone_with(session, zone, vip="192.0.2.53/24", vip6="2001:db8:0:1::53/64")
    agent = make_agent(session, "host-a", "192.0.2.10", zone)
    lb = make_lb(session, "lb-a", zone, agent, vrrp_priority=120)
    check("keepalived-dnsdist-dual-stack.json", hosts.keepalived_spec(lb, zone, agent, ["192.0.2.20"]))
