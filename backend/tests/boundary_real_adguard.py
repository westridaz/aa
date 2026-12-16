"""R6.2.7 boundary: the MANAGER's health-identity code against REAL AdGuard Home releases.

NOT collected by the normal test run (the file name has no ``test_`` prefix): it needs the pinned AdGuard Home binaries,
and CI forbids skipped tests. The real-AdGuard CI job runs it explicitly:

    AGH_BIN_CURRENT=... AGH_BIN_LEGACY=... python -m pytest -q -p no:warnings tests/boundary_real_adguard.py

It drives ``app.health_identity.reconcile`` through the real ``AdGuardClient`` (payload shapes, read-back, access lists,
query log) and checks the effect with real DoH queries: identified probes leave the native query log and statistics,
ordinary queries stay, operator clients are untouched, and nothing is claimed that AdGuard Home did not do.
"""
import asyncio
import base64
import json
import os
import socket
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.request

import pytest

from app import health_identity as hi
from app.adguard_client import AdGuardClient

BCRYPT = "$2b$10$tMv5dxYrHMilar/z7TNBFuZLgbHIeTPefwKzIAJbXjMS7O7SKemsu"   # password: probe-test-pw
ON = {"enabled": True, "exclude_querylog": True, "exclude_statistics": True}
VERSIONS = [("AGH_BIN_CURRENT", 35), ("AGH_BIN_LEGACY", 33)]


def _port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _msg(name, qtype):
    q = struct.pack(">HHHHHH", 0x5A5A, 0x0100, 1, 0, 0, 0)
    for label in (name.strip(".").split(".") if name != "." else []):
        q += bytes([len(label)]) + label.encode()
    return q + b"\x00" + struct.pack(">HH", qtype, 1)


class Agh:
    def __init__(self, env, schema, tmp):
        self.bin = os.environ[env]
        self.schema = schema
        self.dir = str(tmp)
        self.web, self.dns = _port(), _port()
        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        up.bind(("127.0.0.1", 0))
        self.up = up

        def serve():
            while True:
                try:
                    data, addr = up.recvfrom(4096)
                except OSError:
                    return
                r = bytearray(data)
                r[2], r[3] = 0x81, 0x80
                up.sendto(bytes(r), addr)
        threading.Thread(target=serve, daemon=True).start()
        doh = "http:\n  address: 127.0.0.1:%d\n  doh:\n    insecure_enabled: true\n" % self.web if schema >= 34 else "http:\n  address: 127.0.0.1:%d\n" % self.web
        tls = "tls:\n  port_https: 0\n" + ("" if schema >= 34 else "  allow_unencrypted_doh: true\n")
        self.yaml = os.path.join(self.dir, "AdGuardHome.yaml")
        os.makedirs(os.path.join(self.dir, "work"), exist_ok=True)
        with open(self.yaml, "w") as fh:
            fh.write(f"{doh}users:\n  - name: admin\n    password: {BCRYPT}\ndns:\n  bind_hosts:\n    - 127.0.0.1\n  port: {self.dns}\n"
                     f"  upstream_dns:\n    - 127.0.0.1:{up.getsockname()[1]}\n  bootstrap_dns:\n    - 127.0.0.1:9\n  ratelimit: 0\n"
                     f"querylog:\n  enabled: true\n  file_enabled: true\n  interval: 24h\n  size_memory: 1000\n"
                     f"statistics:\n  enabled: true\n  interval: 24h\n{tls}schema_version: {schema}\n")
        os.chmod(self.yaml, 0o600)
        self.proc = None

    def start(self):
        self.proc = subprocess.Popen([self.bin, "--no-check-update", "-c", self.yaml, "-w", os.path.join(self.dir, "work"), "--no-permcheck"],
                                     stdout=open(os.path.join(self.dir, "log"), "a"), stderr=subprocess.STDOUT)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", self.web), 1).close()
                break
            except OSError:
                time.sleep(0.2)
        time.sleep(1)

    def stop(self):
        if self.proc:
            self.proc.terminate()
            self.proc.wait(10)
            self.proc = None
        self.up.close()

    def client(self):
        return AdGuardClient(f"http://127.0.0.1:{self.web}", "admin", "probe-test-pw", timeout=10)

    def raw(self, path, body=None):
        auth = "Basic " + base64.b64encode(b"admin:probe-test-pw").decode()
        req = urllib.request.Request(f"http://127.0.0.1:{self.web}{path}", data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": auth, "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as f:
            t = f.read().decode()
        return json.loads(t) if t.strip().startswith(("{", "[")) else t

    def doh(self, path, name, qtype=1):
        req = urllib.request.Request(f"http://127.0.0.1:{self.web}{path}", data=_msg(name, qtype), headers={"Content-Type": "application/dns-message"})
        try:
            with urllib.request.urlopen(req, timeout=5) as f:
                f.read()
                return f.status
        except urllib.error.HTTPError as e:
            return e.code

    def stats(self):
        return self.raw("/control/stats")["num_dns_queries"]

    def logged_ids(self):
        return [e.get("client_id") for e in self.raw("/control/querylog?limit=500")["data"]]


@pytest.fixture(params=VERSIONS, ids=["v1.0.2", "v0.107.73"])
def agh(request, tmp_path):
    env, schema = request.param
    a = Agh(env, schema, tmp_path)
    a.start()
    yield a
    a.stop()


def reconcile(a, settings=ON, wanted=True, previous=None, identity=None, dry=False):
    async def go():
        c = a.client()
        try:
            return await hi.reconcile(c, settings, wanted, previous or {}, identity, dry_run=dry)
        finally:
            await c._client.aclose() if hasattr(c, "_client") else None
    return asyncio.run(go())


def test_the_managed_client_excludes_probes_from_the_real_log_and_statistics_and_nothing_else(agh):
    operator = {"name": "Kitchen tablet", "ids": ["192.0.2.99"], "use_global_settings": False, "use_global_blocked_services": True,
                "filtering_enabled": True, "parental_enabled": False, "safebrowsing_enabled": False, "safesearch_enabled": False,
                "tags": [], "upstreams": [], "ignore_querylog": True, "ignore_statistics": False}
    agh.raw("/control/clients/add", operator)
    # before the client exists, the identified probe is logged and counted: the baseline the exclusion must change
    agh.doh(f"/dns-query/{hi.PROBE_CLIENT_ID}", ".", 2)
    time.sleep(1.2)
    assert hi.PROBE_CLIENT_ID in agh.logged_ids()

    st = reconcile(agh)
    assert st["state"] == "provisioned" and st["exclude_querylog"] and st["exclude_statistics"] and st["access"] == "ok"
    before_ids = agh.logged_ids().count(hi.PROBE_CLIENT_ID)
    s0 = agh.stats()
    for _ in range(5):
        agh.doh(f"/dns-query/{hi.PROBE_CLIENT_ID}", ".", 2)
    agh.doh("/dns-query", "ordinary.test")
    agh.doh("/dns-query/other-client", "ordinary.test")
    time.sleep(1.5)
    assert agh.logged_ids().count(hi.PROBE_CLIENT_ID) == before_ids, "probe queries must leave the native query log"
    assert agh.stats() - s0 == 2, "only the two ordinary queries may be counted"
    assert "other-client" in agh.logged_ids()

    # idempotent: a second pass finds nothing to change, and the operator client is exactly as it was
    names = sorted(c["name"] for c in agh.raw("/control/clients")["clients"])
    st2 = reconcile(agh, previous=st)
    assert st2["state"] == "provisioned" and sorted(c["name"] for c in agh.raw("/control/clients")["clients"]) == names
    ops = [c for c in agh.raw("/control/clients")["clients"] if c["name"] == "Kitchen tablet"]
    assert len(ops) == 1 and ops[0]["ignore_querylog"] is True and ops[0]["ignore_statistics"] is False and ops[0]["use_global_settings"] is False

    # the exclusion survives an AdGuard Home restart
    agh.proc.terminate()
    agh.proc.wait(10)
    agh.start()
    assert reconcile(agh, previous=st)["state"] == "provisioned"

    # turning the statistics exclusion off through the manager restores counting
    st3 = reconcile(agh, settings={**ON, "exclude_statistics": False}, previous=st)
    assert st3["state"] == "provisioned" and st3["exclude_statistics"] is False and st3["statistics"] == "counted"
    c = [x for x in agh.raw("/control/clients")["clients"] if x["name"] == hi.PROBE_CLIENT_NAME][0]
    assert c["ignore_statistics"] is False and c["ignore_querylog"] is True

    # disabling removes exactly the managed client
    assert reconcile(agh, settings={**ON, "enabled": False})["state"] == "off"
    assert [x["name"] for x in agh.raw("/control/clients")["clients"]] == ["Kitchen tablet"]


def test_conflicts_and_access_lists_are_reported_and_never_changed(agh):
    agh.raw("/control/clients/add", {"name": "My own probe", "ids": [hi.PROBE_CLIENT_ID], "use_global_settings": True, "use_global_blocked_services": True,
                                     "filtering_enabled": True, "parental_enabled": False, "safebrowsing_enabled": False, "safesearch_enabled": False,
                                     "tags": [], "upstreams": [], "ignore_querylog": False, "ignore_statistics": False})
    st = reconcile(agh)
    assert st["state"] == "conflict" and "My own probe" in st["reason"]
    assert [c["name"] for c in agh.raw("/control/clients")["clients"]] == ["My own probe"]
    agh.raw("/control/clients/delete", {"name": "My own probe"})

    agh.raw("/control/access/set", {"allowed_clients": ["192.0.2.250"], "disallowed_clients": [], "blocked_hosts": []})
    st = reconcile(agh)
    assert st["state"] == "blocked" and st["access"] == "blocked_by_allowlist"
    assert agh.raw("/control/access/list")["allowed_clients"] == ["192.0.2.250"]           # never altered
    agh.raw("/control/access/set", {"allowed_clients": [], "disallowed_clients": [hi.PROBE_CLIENT_ID], "blocked_hosts": []})
    st = reconcile(agh)
    assert st["state"] == "blocked" and st["access"] == "blocked_by_denylist"
    assert agh.raw("/control/access/list")["disallowed_clients"] == [hi.PROBE_CLIENT_ID]
    agh.raw("/control/access/set", {"allowed_clients": [], "disallowed_clients": [], "blocked_hosts": []})
    assert reconcile(agh, previous=st)["state"] == "provisioned"


def test_the_query_log_check_reports_what_the_real_log_shows(agh):
    # the client exists but excludes nothing: logged, and the manager says so
    st = reconcile(agh, settings={**ON, "exclude_querylog": False}, identity="identified")
    assert st["state"] == "provisioned" and st["querylog"] == "logged"
    agh.doh(f"/dns-query/{hi.PROBE_CLIENT_ID}", ".", 2)
    time.sleep(1.2)
    # a probe entry newer than the moment the exclusion was verified is a leak: reported, never hidden or subtracted
    leak = reconcile(agh, settings=ON, previous={"state": "provisioned", "verified_at": "2020-01-01T00:00:00+00:00"}, identity="identified")
    assert leak["state"] == "provisioned" and leak["querylog"] == "leaking" and "probe entries" in leak["querylog_reason"]
    # verified just now: nothing after it, and the real log is not queried for a claim the agent cannot back
    fresh = reconcile(agh, settings=ON, previous={"state": "provisioned", "verified_at": "2999-01-01T00:00:00+00:00"}, identity="identified")
    assert fresh["querylog"] == "excluded"
    assert reconcile(agh, settings=ON, previous={"state": "provisioned", "verified_at": "2999-01-01T00:00:00+00:00"}, identity="refused")["querylog"] == "unknown"


def _domains(a):
    return [e.get("question", {}).get("name") for e in a.raw("/control/querylog?limit=500")["data"]]


@pytest.mark.parametrize("excl_log,excl_stats", [(True, False), (False, True), (False, False), (True, True)], ids=["log-only", "stats-only", "neither", "both"])
def test_query_log_and_statistics_exclusion_switch_independently_on_the_real_release(agh, excl_log, excl_stats):
    st = reconcile(agh, settings={"enabled": True, "exclude_querylog": excl_log, "exclude_statistics": excl_stats})
    assert st["state"] == "provisioned" and st["exclude_querylog"] is excl_log and st["exclude_statistics"] is excl_stats
    c = [x for x in agh.raw("/control/clients")["clients"] if x["name"] == hi.PROBE_CLIENT_NAME][0]
    assert c["ignore_querylog"] is excl_log and c["ignore_statistics"] is excl_stats and c["ids"] == [hi.PROBE_CLIENT_ID]
    s0 = agh.stats()
    for _ in range(4):
        agh.doh(f"/dns-query/{hi.PROBE_CLIENT_ID}", "probe-marker.test", 2)
    agh.doh("/dns-query", "plain-localhost-marker.test")                  # ordinary localhost client, no identity
    agh.doh("/dns-query/external-client", "other-client-marker.test")      # another identified client
    time.sleep(1.5)
    d = _domains(agh)
    assert ("probe-marker.test" in d) is (not excl_log), "probe queries reach the query log exactly when the log exclusion is off"
    assert agh.stats() - s0 == (2 if excl_stats else 6), "probe queries are counted exactly when the statistics exclusion is off"
    assert "plain-localhost-marker.test" in d and "other-client-marker.test" in d, "ordinary and other clients always stay visible"
