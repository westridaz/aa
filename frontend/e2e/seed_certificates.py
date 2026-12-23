"""Seed for the R6.4.2 browser test: SYNTHETIC certificates and two hosts in the THROWAWAY test database.

  python3 seed_certificates.py            run from backend/, with the backend's environment

Prints one JSON line: a synthetic root, a synthetic wildcard chain and key for *.e2e.invalid (names under the reserved
.invalid TLD), a renewal, a host an operator may authorise and a host that runs an IPVS director. Nothing here is, or comes
from, a real certificate or key. The private key is printed only so the test can push it to the import endpoint (the
browser test then proves it is never shown); this script never runs in production.
"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))

from sqlmodel import Session  # noqa: E402

from app.database import engine  # noqa: E402
from app.models import Agent, LbMode, LoadBalancer, Server, Zone  # noqa: E402
from tests.synthetic_certs import bundle, make_ca  # noqa: E402

NAMES = ("*.e2e.invalid", "e2e.invalid")


def host(session, name, address, zone):
    a = Agent(name=name, url=f"https://{address}:8443", address=address, port=8443, zone_id=zone.id,
              cert_pem="-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----")
    session.add(a)
    session.commit()
    session.refresh(a)
    s = Server(name=name, url=f"http://{address}:3000", agent_id=a.id, zone_id=zone.id)
    session.add(s)
    session.commit()
    session.refresh(s)
    return a, s


def main():
    stamp = int(time.time())
    root = make_ca("E2E Synthetic Root")
    first = bundle(root, names=NAMES, days=60)
    second = bundle(root, names=NAMES, days=90)
    with Session(engine) as session:
        z = Zone(name=f"cert-e2e-{stamp}", slug=f"cert-e2e-{stamp}")
        session.add(z)
        session.commit()
        session.refresh(z)
        _, ok = host(session, f"backend-{stamp}", "10.77.0.21", z)
        d, dirs = host(session, f"director-{stamp}", "10.77.0.31", z)
        session.add(LoadBalancer(name=f"lb-{stamp}", zone_id=z.id, agent_id=d.id, mode=LbMode.ipvs))
        session.commit()
        print(json.dumps({"root": root.pem, "first": first.body(), "second": second.body(), "names": list(NAMES),
                          "ok_server": ok.id, "ok_name": ok.name, "director_name": dirs.name, "stamp": stamp}))


main()
