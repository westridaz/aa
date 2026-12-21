"""Every mandatory phase function, driven through the REAL phase wrapper (R.main: prerequisites, check floor, state record) against a simulated manager and guest.
The number of checks a phase records on its success path must equal MIN_CHECKS exactly, so a floor that is too high (a phase that can never pass) or too low (a check
that silently stopped running) is caught here, before any live run. No network, no sleeping."""
import io
import json
import os
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
os.environ.setdefault("C8_DIR", tempfile.mkdtemp())
import c8_lib as L  # noqa: E402
import c8_run as R  # noqa: E402
import test_c8_flows as F  # noqa: E402

INVENTORY, HISTORY_SIZE = R.inventory, R.history_size          # the real functions (they read the guest through hx), for the tests that simulate a package-level guest
WAIT = R.wait                                  # the real polling function, for the tests that run it under a fake clock
OLDV, NEWV = L.EXPECTED["old"]["agent_version"], L.EXPECTED["new"]["agent_version"]
NOW = lambda: datetime.now(timezone.utc).isoformat()  # noqa: E731
DIG_OK = "status: NOERROR\nflags: qr rd ra ad;\n;; ANSWER: 1\n"


class World:
    """A manager and a guest in one object; `flaw` names one thing that goes wrong."""
    def __init__(self, flaw=None):
        self.flaw, self.calls, self.n = flaw, [], 0
        self.flaw_set = set([flaw] if isinstance(flaw, str) else (flaw or ()))
        self.agent_version, self.phase, self.installed = OLDV, "none", False
        self.boot, self.inv_id = "boot1", "inv1"
        self.rewrites = ["c8-live.test=192.0.2.77"]; self.log = ""

    # ---- manager
    def get(self, p, **k):
        self.calls.append(("GET", p))
        if p == "/api/health": return 200, {}
        if p == "/api/zones": return 200, [{"id": 1}, {"id": 2}]
        if p == "/api/records": return 200, [{"domain": d} for d in ("c8-one.test", "c8-two.test", "c8-three.test", "c8-live.test")]
        if p == "/api/users": return 200, [{"username": "c8-editor"}, {"username": "admin"}]
        if p == "/api/agents":
            return 200, [{"id": 1, "name": R.SERVER, "port": L.AGENT_PORT, "version": self.agent_version, "status": "online", "last_seen": NOW()}]
        if p == "/api/servers": return 200, [{"id": 1, "name": R.SERVER, "status": "online"}]
        if p == "/api/encrypted-dns/operations":
            return 200, {"operations": [{"type": "unbound_install"}] if self.phase == "installing" else []}
        if p.endswith("/unbound/lifecycle"):
            if self.installed: return 200, {"available": True, "ended": True, "withdrawn": True}
            return 200, {"available": False, "refusal": "not_managed"}
        if p.endswith("/unbound/install"):
            if self.phase == "none": return 200, {"phase": "awaiting_approval", "plan": {"plan_hash": "ph"}}
            if self.phase == "installing":
                self.polls = getattr(self, "polls", 0) + 1
                if self.polls == 1: return 200, {"phase": "installing", "managed": False}
                self.phase = "ready"; self.installed = True
            return 200, {"phase": self.phase, "managed": True, "verification": {"ready": True, "checked_at": NOW()}}
        if p.endswith("/unbound"): return 200, {}
        if "/config/operations/" in p: return 200, {"outcome": "committed", "verification": "passed"}
        return 200, {}

    def put(self, p, body=None, **k): return 200, {}

    def post(self, p, body=None, **k):
        self.calls.append(("POST", p, body))
        self.n += 1
        if p == "/api/provision/tokens": return 200, {"id": 1, "token": "tok-0123456789abcdef", "command": "curl x | sudo bash", "agent_port": L.AGENT_PORT}
        if p.endswith("/install/approve"): self.phase = "installing"; return 200, {}
        if p.endswith("/config/preview"): return 200, {"preview": {"response": {"refusals": [], "preview_hash": "h"}}}
        if p.endswith("/config/apply"): return 202, {"operations": [{"id": "o1"}]}
        if p.endswith("/check-updates"): return 200, {}
        if p.startswith("/api/agents/") and p.endswith("/update"):
            self.agent_version = NEWV; self.log = (f"agent c8-guest ({OLDV}) is updating to {NEWV}: ok\n"
                                                  f'HTTP Request: POST https://127.0.0.1:{L.AGENT_PORT}/v1/self-update/confirm "HTTP/1.1 200 OK"\n'); return 200, {}
        if p == "/api/records": return 200, {"id": self.n}
        return 200, {"id": self.n, "name": "x"}

    # ---- guest
    def hx(self, cmd, **k):
        if cmd.startswith("ss -H -lnt") and "grep" not in cmd: return f"LISTEN 0 4096 0.0.0.0:{L.AGENT_PORT} 0.0.0.0:*"
        if cmd.startswith("dig") or " dig " in cmd:
            if "dnssec-failed" in cmd: return "status: SERVFAIL"
            return DIG_OK
        if "adguard-admin-agent version" in cmd: return NEWV if self.agent_version == NEWV else OLDV
        if "&& echo present || echo absent" in cmd: return "absent" if "present_unbound" not in self.flaw_set else "present"
        if "is-active" in cmd: return "active"
        if "is-enabled" in cmd: return "enabled"
        if "msg-cache-size" in cmd: return "50331648"
        if "random/boot_id" in cmd: return self.boot
        if "systemctl show unbound" in cmd: return f"InvocationID={self.inv_id}\nActiveEnterTimestampMonotonic=20000000\nMainPID=5"
        if "/proc/uptime" in cmd: return "60.5"
        return ""

    def agh(self):
        return {"upstreams": ["9.9.9.9"], "rewrites": list(self.rewrites), "resolv": "r"}


class NetGuest:
    """A fake disposable guest for the fixture's network and DNSSEC preflight. `flaws` names what is wrong with its network or resolver."""
    def __init__(self, host, flaws=()):
        self.h, self.flaws, self.cmds = host, set(flaws), []
        self.prepared, self.since_reload = False, 99

    def probe(self, cmd):
        import re as _re
        name = "dnssec-failed.org" if "dnssec-failed.org" in cmd else "cloudflare.com"
        cd = " +cd " in cmd
        addr = _re.search(r"@(\S+)", cmd).group(1)
        self.since_reload += 1
        cold = self.since_reload <= 12
        timeout = ("\n;; communications error to %s#5335: timed out\n;; no servers could be reached\nDIG_RC=9\nWALL_MS=20010\n" % addr)
        if name == "cloudflare.com":
            if "valid_timeout" in self.flaws: return timeout
            ad = "" if "valid_without_ad" in self.flaws else " ad"
            return f";; ->>HEADER<<- status: NOERROR\n;; flags: qr rd ra{ad};\n;; ANSWER: 2\nDIG_RC=0\nWALL_MS={1500 if cold else 40}\n"
        if cd:
            if "no_cd_answer" in self.flaws: return ";; ->>HEADER<<- status: SERVFAIL\n;; flags: qr rd ra;\n;; ANSWER: 0\nDIG_RC=0\nWALL_MS=900\n"
            return ";; ->>HEADER<<- status: NOERROR\n;; flags: qr rd ra;\n;; ANSWER: 1\nDIG_RC=0\nWALL_MS=700\n"
        if "bogus_timeout" in self.flaws or ("cold_bogus_timeout" in self.flaws and cold): return timeout
        if "bogus_resolves" in self.flaws: return ";; ->>HEADER<<- status: NOERROR\n;; flags: qr rd ra ad;\n;; ANSWER: 1\nDIG_RC=0\nWALL_MS=100\n"
        if "bogus_slow" in self.flaws: return ";; ->>HEADER<<- status: SERVFAIL\n;; flags: qr rd ra;\n;; ANSWER: 0\nDIG_RC=0\nWALL_MS=21000\n"
        return f";; ->>HEADER<<- status: SERVFAIL\n;; flags: qr rd ra;\n;; ANSWER: 0\nDIG_RC=0\nWALL_MS={1100 if cold else 30}\n"

    def hx(self, cmd, **k):
        self.cmds.append(cmd)
        if "accept_ra=0" in cmd and "unreachable default" in cmd:
            self.prepared = "no_effect" not in self.flaws; return ""
        if cmd.startswith("ip -6 route get"):
            return "RTNETLINK answers: Network is unreachable" if self.prepared and "v6_blackhole" not in self.flaws else "2001:503:ba3e::2:30 via fe80::1 dev eth0 src fd00::2"
        if cmd.startswith("ip -6 addr show dev lo"):
            return "" if "no_ipv6_lo" in self.flaws else "1: lo: <LOOPBACK,UP>\n    inet6 ::1/128 scope host"
        if cmd.startswith("ss -H -lntu"):
            rows = [("tcp", "LISTEN", "127.0.0.1:5335"), ("udp", "UNCONN", "127.0.0.1:5335"), ("tcp", "LISTEN", "[::1]:5335"), ("udp", "UNCONN", "[::1]:5335"), ("tcp", "LISTEN", "127.0.0.1:8535")]
            if "no_udp6_listener" in self.flaws: rows.remove(("udp", "UNCONN", "[::1]:5335"))
            if "no_tcp4_listener" in self.flaws: rows.remove(("tcp", "LISTEN", "127.0.0.1:5335"))
            return "\n".join(f"{p} {st} 0 0 {a} 0.0.0.0:*" for p, st, a in rows)
        if "@198.41.0.4" in cmd:
            return ";; communications error: timed out\n;; no servers could be reached" if "upstream_down" in self.flaws else ";; ->>HEADER<<- status: NOERROR\n;; flags: qr aa rd; ANSWER: 13"
        if "date +%s%N" in cmd:
            return self.probe(cmd)
        if cmd.startswith("systemctl reload unbound"):
            self.since_reload = 0
            return f"RELOAD_RC={1 if 'reload_fails' in self.flaws else 0}\nACTIVE={'failed' if 'unbound_inactive' in self.flaws else 'active'}"
        if "unbound-checkconf 2>&1" in cmd: return "unbound-checkconf: no errors in /etc/unbound/unbound.conf"
        if "openssl s_client" in cmd: return "serial=01"
        return self.h.hx(cmd, **k)


class Sim(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp()); self.stack = []
        self.w = World()

    def patch(self, w=None, **extra):
        w = w or self.w
        pats = [mock.patch.object(R, "D", self.d), mock.patch.object(R, "api", lambda: w), mock.patch.object(R, "hx", w.hx), mock.patch.object(R.time, "sleep", lambda s: None),
                mock.patch.object(R, "wait", lambda pred, seconds, every=5: pred() or None), mock.patch.object(R, "agh_config_facts", w.agh), mock.patch.object(R, "manager_log", lambda: w.log),
                mock.patch.object(R, "inventory", lambda: {"curl": "8"}), mock.patch.object(R, "history_size", lambda: 7),
                mock.patch.object(R, "listeners", lambda port: [f"tcp LISTEN 0 256 127.0.0.1:{port} 0.0.0.0:*"] if port in (5335, 8535) else []),
                mock.patch.object(R.L, "Api", lambda *a, **k: mock.Mock(login=lambda: None))]
        for k, v in extra.items(): pats.append(mock.patch.object(R, k, v))
        for p in pats: p.start(); self.addCleanup(p.stop)

    def run_phase(self, name, passed=()):
        st = R.state(); st["passed"] = {p: True for p in passed}; (self.d / "state.json").write_text(json.dumps(st))
        with redirect_stdout(io.StringIO()) as o:
            rc = R.main([name])
        return rc, o.getvalue(), len(R.RESULTS)

    def assert_exact(self, name, passed=()):
        rc, out, n = self.run_phase(name, passed)
        self.assertEqual(rc, 0, out)
        self.assertEqual(n, L.cfg()[0][name], f"{name}: {n} checks run, the minimum says {L.cfg()[0][name]}")
        self.assertTrue(R.state()["passed"][name])

    def pre(self, name):
        return L.cfg()[2].get(name, [])

    def test_verify_images(self):
        self.patch()
        for k in ("old", "new"):
            e = L.EXPECTED[k]
            (self.d / f"inspect-{k}.json").write_text(json.dumps([{"RepoDigests": [e["image"]]}]))
            (self.d / f"manifest-{k}.json").write_text(json.dumps({"version": e["agent_version"], "commit": e["agent_commit"], "files": {"linux/amd64": {"sha256": "b" * 64}}}))
        self.assert_exact("verify-images")

    def test_gap3_seed_and_wait_provisioned(self):
        self.patch(); self.assert_exact("gap3-seed", self.pre("gap3-seed"))
        self.assert_exact("wait-provisioned", self.pre("wait-provisioned"))
        self.assertEqual(R.state()["agent_version_before"], OLDV)

    def seeded(self):
        R.D = self.d
        (self.d / "state.json").write_text(json.dumps({"server_id": 1, "agent_id": 1, "agh_before": self.w.agh(), "apt_off_before_upgrade": 7, "token": "tok-0123456789abcdef"}))

    def test_gap3_live(self):
        self.patch(); self.seeded(); self.assert_exact("gap3-live", self.pre("gap3-live"))
        self.assertEqual(self.w.agent_version, NEWV)

    def test_gap3_live_failed_precondition_blocks_the_agent_update(self):
        self.patch(); self.seeded()
        self.w.rewrites = []                                     # the AdGuard Home configuration is not what it was before the upgrade
        rc, out, _ = self.run_phase("gap3-live", self.pre("gap3-live"))
        self.assertEqual(rc, 1)
        self.assertFalse([c for c in self.w.calls if c[0] == "POST" and c[1].endswith("/update")], "the agent update must not be attempted")
        self.assertEqual(self.w.agent_version, OLDV)

    def test_a_missing_upgrade_confirmation_or_a_second_update_fails(self):
        for extra, want in (("", "confirmation"), ("agent c8-guest (x) is updating to " + NEWV + ": ok\n", "exactly one")):
            self.setUp(); self.patch(); self.seeded()
            orig = self.w.post
            def post(p, body=None, _o=orig, _x=extra, **k):
                r = _o(p, body, **k)
                if p.endswith("/update"):
                    self.w.log = (self.w.log.split("HTTP Request")[0] + _x) if _x == "" else self.w.log + _x
                    if not _x: self.w.log = f"agent c8-guest (a) is updating to {NEWV}: ok\n"
                return r
            self.w.post = post
            rc, out, _ = self.run_phase("gap3-live", self.pre("gap3-live"))
            self.assertEqual(rc, 1, want); self.assertIn("FAIL:", out)

    def test_chain_install(self):
        self.patch(); self.seeded(); self.assert_exact("chain-install", self.pre("chain-install"))

    def test_chain_install_with_unbound_already_present_is_never_approved(self):
        self.patch(inventory=lambda: {"unbound": "1.19"}); self.seeded()
        rc, _, _ = self.run_phase("chain-install", self.pre("chain-install"))
        self.assertEqual(rc, 1); self.assertFalse([c for c in self.w.calls if "approve" in str(c)])

    def test_chain_config_and_stability(self):
        self.patch(); self.seeded(); R.save(chain_unbound={"invocation_id": self.w.inv_id})
        self.assert_exact("chain-config-and-stability", self.pre("chain-config-and-stability"))

    def test_a_refused_config_preview_is_never_applied(self):
        self.patch(); self.seeded(); R.save(chain_unbound={"invocation_id": self.w.inv_id})
        self.w.post_orig = self.w.post
        def post(p, body=None, **k):
            if p.endswith("/config/preview"): return 200, {"preview": {"response": {"refusals": ["no"], "preview_hash": "h"}}}
            return self.w.post_orig(p, body, **k)
        self.w.post = post
        rc, _, _ = self.run_phase("chain-config-and-stability", self.pre("chain-config-and-stability"))
        self.assertEqual(rc, 1); self.assertFalse([c for c in self.w.calls if c[1].endswith("/config/apply")])

    def test_mark_reboot_and_after_reboot(self):
        self.patch(); self.seeded(); self.w.phase, self.w.installed = "ready", True
        self.assert_exact("mark-reboot", self.pre("mark-reboot"))
        st = R.state(); self.assertEqual(st["pre_reboot"]["boot_id"], "boot1")
        R.save(reboot_requested_at=time.time() - 200, pre_reboot_inventory={"curl": "8"}, pre_reboot_off=7)
        self.w.boot, self.w.inv_id = "boot2", "inv2"                         # the guest rebooted: new boot, fresh activation, NO PID comparison
        self.assert_exact("chain-after-reboot", self.pre("chain-after-reboot"))

    def reboot_world(self, ready_after):
        """The rebooted guest whose services come up only after `ready_after` readiness probes (None: never). Real polling under a fake clock."""
        self.patch(); self.seeded(); self.w.phase, self.w.installed = "ready", True
        self.assert_exact("mark-reboot", self.pre("mark-reboot"))
        R.save(reboot_requested_at=time.time() - 10000, pre_reboot_inventory={"curl": "8"}, pre_reboot_off=7)
        w, probes, clock = self.w, [0], [time.time()]
        w.boot, w.inv_id = "boot2", "inv2"
        up = lambda: ready_after is not None and probes[0] >= ready_after  # noqa: E731
        orig_hx = w.hx

        def hx(cmd, **k):
            if "is-active" in cmd:
                probes[0] += 1
                return "active" if up() else "activating"
            if "/proc/uptime" in cmd:
                return "5000.0"                                       # the fake clock runs ahead of the real wall clock the simulated manager stamps with: a long uptime keeps the boot instant before them
            if "systemctl show unbound" in cmd and not up():
                return "InvocationID=\nActiveEnterTimestampMonotonic=0\nMainPID=0"
            if cmd.startswith("dig") or " dig " in cmd:
                return orig_hx(cmd) if up() else ";; connection timed out; no servers could be reached"
            return orig_hx(cmd, **k)
        for p in (mock.patch.object(R, "hx", hx), mock.patch.object(R, "wait", WAIT), mock.patch.object(R.time, "time", lambda: clock[0]),
                  mock.patch.object(R.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s)),
                  mock.patch.object(R, "listeners", lambda port: [f"tcp LISTEN 0 256 127.0.0.1:{port} 0.0.0.0:*"] if up() and port in (5335, 8535) else [])):
            p.start(); self.addCleanup(p.stop)
        return clock

    def test_delayed_service_startup_still_passes_every_reboot_assertion(self):
        clock = self.reboot_world(ready_after=9)
        t0 = clock[0]
        self.assert_exact("chain-after-reboot", self.pre("chain-after-reboot"))
        self.assertGreater(clock[0] - t0, 10); self.assertLess(clock[0] - t0, R.DNS_READY_S)

    def test_permanently_unavailable_services_fail_within_the_bounds(self):
        clock = self.reboot_world(ready_after=None)
        t0 = clock[0]
        rc, out, n = self.run_phase("chain-after-reboot", self.pre("chain-after-reboot"))
        self.assertEqual(rc, 1); self.assertFalse(R.state()["passed"].get("chain-after-reboot"))
        self.assertIn("answer real queries after the reboot", out)
        self.assertLessEqual(clock[0] - t0, R.DNS_READY_S + R.WAIT_AGENT_FRESH_S + R.WAIT_INSTALL_READY_S + 60)   # bounded, never an endless wait

    def test_an_unrebooted_guest_fails_the_reboot_phase(self):
        self.patch(); self.seeded(); self.assert_exact("mark-reboot", self.pre("mark-reboot"))
        R.save(reboot_requested_at=time.time() - 200, pre_reboot_inventory={"curl": "8"}, pre_reboot_off=7)
        rc, _, _ = self.run_phase("chain-after-reboot", self.pre("chain-after-reboot")); self.assertEqual(rc, 1)

    def test_chain_uninstall_through_the_wrapper(self):
        g = F.Guest(); u = F.UninstallGate(); R.RESULTS.clear()
        applied = []

        class A:
            def get(s, p, **k):
                if "/operations/" in p: return 200, {"outcome": "done", "detail": "Kept installed: libevent-2.1-7t64 libhiredis1.1.0", "backup_dir": "/var/lib/adguard-admin-agent/unbound/backups/op1"}
                return 200, {"withdrawn": True, "ended": True}

            def post(s, p, body=None, **k):
                if p.endswith("/preview"):
                    return 200, {"preview": {"response": {"allowed": True, "remove": u.EXP_REMOVE, "retained_packages": [{"name": n, "version": g.START[n]} for n in u.EXP_KEEP], "hash": "h", "refusals": []}}}
                if p.endswith("/apply"): applied.append(1); g.applied(u.EXP_REMOVE); return 202, {"open_operation": {"id": "op1"}}
                return 200, {}
        self.patch(); self.seeded()
        R.save(chain_off=0, agh_before={"upstreams": []})
        with mock.patch.object(R, "api", lambda: A()), mock.patch.object(R, "hx", g.hx), mock.patch.object(R, "dns_ok", lambda *a, **k: True), \
                mock.patch.object(R, "inventory", INVENTORY), mock.patch.object(R, "history_size", HISTORY_SIZE), \
                mock.patch.object(R, "listeners", lambda port: [] if g.removed else [f"tcp LISTEN 0 256 127.0.0.1:{port} 0.0.0.0:*"]), \
                mock.patch.object(R, "agh_config_facts", lambda: {"upstreams": [], "rewrites": [], "resolv": "r"}):
            self.assert_exact("chain-uninstall", self.pre("chain-uninstall"))
        self.assertEqual(len(applied), 1)

    def test_gap2_fixture_and_gap2_through_the_wrapper(self):
        h = F.Host(); api = F.FakeApi(h); g = NetGuest(h)
        self.patch(); self.seeded()
        with mock.patch.object(R, "hx", g.hx), mock.patch.object(R, "asnap", h.asnap):
            self.assert_exact("gap2-fixture", self.pre("gap2-fixture"))
        with mock.patch.object(R, "api", lambda: api), mock.patch.object(R, "hx", h.hx), mock.patch.object(R, "asnap", h.asnap), mock.patch.object(R, "dns_ok", lambda *a, **k: True), \
                mock.patch.object(R, "server_db_state", lambda: ("adopted_fragment", 0)):
            self.assert_exact("gap2", self.pre("gap2"))

    def test_a_failed_lifecycle_refusal_stops_before_any_apply(self):
        h = F.Host(("lifecycle_accepts",)); api = F.FakeApi(h, ("lifecycle_accepts",))
        self.patch(); self.seeded()
        with mock.patch.object(R, "api", lambda: api), mock.patch.object(R, "hx", h.hx), mock.patch.object(R, "asnap", h.asnap), mock.patch.object(R, "dns_ok", lambda *a, **k: True), \
                mock.patch.object(R, "server_db_state", lambda: ("adopted_fragment", 0)):
            rc, _, _ = self.run_phase("gap2", self.pre("gap2"))
        self.assertEqual(rc, 1); self.assertFalse([c for c in api.calls if c[0] == "POST" and c[1].endswith(("/lifecycle/apply", "/lifecycle/withdraw", "/lifecycle/check-updates"))])

    def test_a_failed_gap2_preview_is_never_adopted(self):
        h = F.Host(); api = F.FakeApi(h)
        orig = api.post
        def post(p, body=None, **k):
            if p.endswith("/adopt/preview") and (body or {}).get("override") == {"prefetch": True}: return 200, {"preview": {"response": {"refusals": ["x"], "preview_hash": "h"}}}
            return orig(p, body, **k)
        api.post = post
        self.patch(); self.seeded()
        with mock.patch.object(R, "api", lambda: api), mock.patch.object(R, "hx", h.hx), mock.patch.object(R, "asnap", h.asnap), mock.patch.object(R, "dns_ok", lambda *a, **k: True):
            rc, _, _ = self.run_phase("gap2", self.pre("gap2"))
        self.assertEqual(rc, 1); self.assertFalse([c for c in api.calls if c[1].endswith("/adopt/apply")])

    # ---- the focused GAP-2 profile (C8_MODE=gap2-clean): a fresh guest, the candidate image alone
    def clean(self, w=None):
        w = w or self.w
        w.agent_version = L.EXPECTED["gap2"]["agent_version"]
        p = mock.patch.dict(os.environ, {"C8_MODE": "gap2-clean"}); p.start(); self.addCleanup(p.stop)
        return w

    def test_clean_profile_phases_through_the_real_wrapper(self):
        self.clean(); self.patch()
        for k in ("new",):
            e = L.EXPECTED["gap2"]                                   # the corrected candidate: files are named "new", the expectation is the gap2 identity
            (self.d / f"inspect-{k}.json").write_text(json.dumps([{"RepoDigests": [e["image"]]}]))
            (self.d / f"manifest-{k}.json").write_text(json.dumps({"version": e["agent_version"], "commit": e["agent_commit"], "files": {"linux/amd64": {"sha256": "b" * 64}}}))
        self.assert_exact("verify-images")                         # the candidate only: the earlier image is not needed (and not required to be present)
        self.assert_exact("gap2-seed", self.pre("gap2-seed"))
        self.assert_exact("gap2-provision", self.pre("gap2-provision"))
        self.assertEqual(R.state()["server_id"], 1)

    def test_clean_profile_pins_the_corrected_candidate_and_rejects_the_earlier_one(self):
        g, n = L.EXPECTED["gap2"], L.EXPECTED["new"]
        self.assertEqual(g["image"], "ghcr.io/westridaz/aa@sha256:1cc655038db6983f5ea8216776b90fba4d3a033761ac7e4ac12a07ce7d40f2a7")
        self.assertEqual((g["agent_version"], g["agent_commit"]), ("0.6.0-rc1-dev.ef5c1b606bfb", "4ddd2995ff9dff68e5bd0414b42c382a7d3de44b"))
        self.assertNotEqual(g["image"], n["image"]); self.assertNotEqual(g["agent_version"], n["agent_version"])
        with mock.patch.dict(os.environ, {"C8_MODE": "gap2-clean"}):
            self.assertIs(L.candidate(), g)
        with mock.patch.dict(os.environ, {"C8_MODE": "combined"}):
            self.assertIs(L.candidate(), n)
        self.clean(); self.patch()
        (self.d / "inspect-new.json").write_text(json.dumps([{"RepoDigests": [n["image"]]}]))           # the image of run 50682861431 is refused as the GAP-2 candidate
        (self.d / "manifest-new.json").write_text(json.dumps({"version": n["agent_version"], "commit": n["agent_commit"], "files": {"linux/amd64": {"sha256": "b" * 64}}}))
        rc, out, _ = self.run_phase("verify-images")
        self.assertEqual(rc, 1)

    def test_clean_profile_does_not_repeat_gap1_or_gap3(self):
        self.assertEqual(L.MANDATORY_G2, ["verify-images", "gap2-seed", "gap2-provision", "gap2-fixture", "gap2"])
        with mock.patch.dict(os.environ, {"C8_MODE": "gap2-clean"}):
            self.assertTrue(L.judge_run({p: True for p in L.MANDATORY_G2})[0])                   # nothing else is required
            self.assertFalse(L.judge_run({p: True for p in L.MANDATORY_G2 if p != "gap2"})[0])
            self.assertEqual(L.prereq_missing("gap2-fixture", {"verify-images": True}), ["gap2-provision"])
            self.assertEqual(L.prereq_missing("gap2", {}), ["gap2-fixture"])
        self.assertFalse(L.judge_run({p: True for p in L.MANDATORY_G2})[0])                      # the combined profile still demands all 13

    def test_a_guest_that_hosted_unbound_is_not_a_fresh_guest(self):
        w = self.clean(World("present_unbound")); self.patch(w)
        rc, out, _ = self.run_phase("gap2-provision", self.pre("gap2-provision"))
        self.assertEqual(rc, 1); self.assertIn("never installed here", out)
        self.setUp(); w = self.clean(); self.patch(w, inventory=lambda: {"unbound": "1.19"})
        rc, out, _ = self.run_phase("gap2-provision", self.pre("gap2-provision"))
        self.assertEqual(rc, 1); self.assertIn("no Unbound package is installed on the fresh guest", out)

    def test_a_failed_adoption_records_the_http_error_and_blocks_the_lifecycle_and_release_checks(self):
        h = F.Host(); api = F.FakeApi(h)
        orig = api.post

        def post(p, body=None, **k):
            if p.endswith("/adopt/apply"):
                api.calls.append(("POST", p, body)); return 409, {"detail": "adoption refused by the agent: example failure detail"}
            return orig(p, body, **k)
        api.post = post
        w = self.clean(); self.patch(w); self.seeded(); R.save(gap2_before=dict(F.SNAP))
        with mock.patch.object(R, "api", lambda: api), mock.patch.object(R, "hx", h.hx), mock.patch.object(R, "asnap", h.asnap), mock.patch.object(R, "dns_ok", lambda *a, **k: True), \
                mock.patch.object(R, "server_db_state", lambda: ("discovered_unmanaged", 0)):
            rc, out, _ = self.run_phase("gap2", self.pre("gap2"))
        self.assertEqual(rc, 1)
        self.assertIn("EVIDENCE adoption_apply_http", out); self.assertIn("example failure detail", out); self.assertIn('"status": 409', out)
        self.assertIn("EVIDENCE adoption_view", out); self.assertIn("EVIDENCE unbound_journal", out); self.assertIn("EVIDENCE agent_journal_unbound_and_adoption", out)
        self.assertFalse([c for c in api.calls if "/lifecycle/" in c[1] or c[1].endswith("/adopt/release")], "no refusal check and no release after a failed adoption")

    def test_a_failing_override_preview_is_recorded_in_full_before_the_gate_stops_the_phase(self):
        h = F.Host(); api = F.FakeApi(h); orig = api.post
        seen = []

        def post(p, body=None, **k):
            c, j = orig(p, body, **k)
            if p.endswith("/adopt/preview") and (body or {}).get("override"):          # the second preview comes back with an unexpected refusal and no fragment
                seen.append(1); j = {"state": "discovered_unmanaged", "preview": {"request": body, "response": {"refusals": ["example: unexpected refusal"], "fragment": "", "preview_hash": "c" * 64, "options": []}}}
            return c, j
        api.post = post
        w = self.clean(); self.patch(w); self.seeded(); R.save(gap2_before=dict(F.SNAP))
        with mock.patch.object(R, "api", lambda: api), mock.patch.object(R, "hx", h.hx), mock.patch.object(R, "asnap", h.asnap), mock.patch.object(R, "dns_ok", lambda *a, **k: True):
            rc, out, _ = self.run_phase("gap2", self.pre("gap2"))
        self.assertTrue(seen); self.assertEqual(rc, 1)
        for needle in ("EVIDENCE preview_conflict_request", "EVIDENCE preview_conflict_response", "EVIDENCE preview_override_request", "EVIDENCE preview_override_response",
                       "example: unexpected refusal", '"refusals_equal_empty_list": false', '"fragment_contains_msg_cache_size_64m": false', "EVIDENCE preview_gate_failed", "EVIDENCE adoption_view_after_previews"):
            self.assertIn(needle, out)
        self.assertLess(out.index("EVIDENCE preview_override_response"), out.index("FAIL: the exact fragment is shown"))     # recorded BEFORE it is judged
        self.assertFalse([c for c in api.calls if c[1].endswith("/adopt/apply")], "the gate still stops the adoption")

    # ---- the fixture's network preparation and blocking DNSSEC preflight (run 50695859508 omitted the qualified C3 preparation)
    def run_fixture(self, flaws=()):
        h = F.Host(); g = NetGuest(h, flaws)
        self.clean(); self.patch(); self.seeded()
        with mock.patch.object(R, "hx", g.hx), mock.patch.object(R, "asnap", h.asnap):
            rc, out, n = self.run_phase("gap2-fixture", self.pre("gap2-fixture"))
        return rc, out, n, g

    def test_the_c8_harness_applies_the_qualified_c3_network_preparation_inside_the_guest_only(self):
        cmd = L.c3_hermetic_v6_command()
        self.assertIn("accept_ra=0", cmd); self.assertIn("ip -6 route replace unreachable default", cmd)
        for forbidden in ("iptables", "ip6tables", "nft", "ufw", "ip -4", "dev lo", "ip link", "ip addr", "ip -6 addr", "systemctl"):
            self.assertNotIn(forbidden, cmd, forbidden)                  # no firewall, no IPv4 route, no loopback, no address change
        src = (HERE.parent / "reconcile" / "recon_live.py").read_text()
        self.assertIn(cmd[:80], src.replace('"\n       "', ""))                  # it IS the qualified command, read from its source
        h = F.Host(); g = NetGuest(h)
        self.clean(); self.patch(); self.seeded()
        with mock.patch.object(R, "hx", g.hx), mock.patch.object(R, "asnap", h.asnap), \
                mock.patch.object(R.subprocess, "run", side_effect=AssertionError("the preparation must go through the guest shell only")):
            R.prepare_network()
        self.assertTrue(g.prepared); self.assertIn(cmd, g.cmds)

    def test_the_preparation_runs_before_unbound_is_installed_and_before_any_probe(self):
        rc, out, n, g = self.run_fixture()
        self.assertEqual(rc, 0, out); self.assertEqual(n, L.cfg()[0]["gap2-fixture"])
        prep = next(i for i, c in enumerate(g.cmds) if "unreachable default" in c)
        inst = next(i for i, c in enumerate(g.cmds) if "apt-get install" in c)
        first_probe = next(i for i, c in enumerate(g.cmds) if "date +%s%N" in c)
        self.assertLess(prep, inst); self.assertLess(inst, first_probe)

    def test_the_preflight_covers_both_loopbacks_both_transports_both_names_cold_and_warm(self):
        rc, out, n, g = self.run_fixture()
        probes = [c for c in g.cmds if "date +%s%N" in c]
        self.assertEqual(len(probes), 24)                                    # 2 addresses x 2 transports x 3 queries x (cold + warm)
        for addr in ("@127.0.0.1", "@::1"):
            for tr in (" +tcp ", None):
                for name in ("cloudflare.com", "dnssec-failed.org"):
                    self.assertTrue([c for c in probes[:12] if addr + " " in c and name in c and ((" +tcp " in c) == (tr is not None))], (addr, tr, name))
        self.assertEqual(len([c for c in probes if " +cd " in c]), 8)
        self.assertTrue(any(c.startswith("systemctl reload unbound") for c in g.cmds))
        reload_at = next(i for i, c in enumerate(g.cmds) if c.startswith("systemctl reload unbound")); self.assertLess(reload_at, g.cmds.index(probes[0]))
        for k in ("EVIDENCE preflight_ip4_routes", "EVIDENCE preflight_ip6_routes", "EVIDENCE upstream_probe", "EVIDENCE dns_probe", "EVIDENCE cache_reload", "EVIDENCE network_preparation_before"):
            self.assertIn(k, out, k)

    def test_every_network_or_dnssec_defect_blocks_the_fixture_and_the_adoption(self):
        for flaw in ("no_effect", "v6_blackhole", "no_ipv6_lo", "no_udp6_listener", "no_tcp4_listener", "upstream_down", "valid_timeout", "valid_without_ad",
                     "bogus_timeout", "cold_bogus_timeout", "bogus_resolves", "bogus_slow", "no_cd_answer"):
            with self.subTest(flaw=flaw):
                self.d = Path(tempfile.mkdtemp())
                rc, out, n, g = self.run_fixture((flaw,))
                self.assertEqual(rc, 1, flaw)
                self.assertFalse(R.state()["passed"].get("gap2-fixture"), flaw)
                self.assertNotIn("gap2_before", R.state(), flaw)             # nothing downstream may start from a failed fixture
                self.assertIn("prerequisite: the fixture network and DNSSEC preflight passed", out)

    def test_a_failed_reload_or_an_inactive_unbound_blocks_before_any_cold_probe(self):
        for flaw in ("reload_fails", "unbound_inactive"):
            with self.subTest(flaw=flaw):
                self.d = Path(tempfile.mkdtemp())
                rc, out, n, g = self.run_fixture((flaw,))
                self.assertEqual(rc, 1, flaw)
                self.assertFalse([c for c in g.cmds if "date +%s%N" in c], "no probe may run after a failed reload")
                self.assertIn("prerequisite: the fixture's Unbound reload succeeded and the service is still active", out)
                self.assertIn("EVIDENCE preflight_unbound_journal", out); self.assertNotIn("gap2_before", R.state())
        self.assertFalse(L.judge_reload("")[0]); self.assertFalse(L.judge_reload("RELOAD_RC=0")[0]); self.assertTrue(L.judge_reload("RELOAD_RC=0\nACTIVE=active")[0])

    def test_the_kernels_real_answers_for_an_unreachable_route_are_accepted_and_a_live_route_is_not(self):
        for ok_text in ("RTNETLINK answers: No route to host", "RTNETLINK answers: Network is unreachable", "unreachable 2001:503:ba3e::2:30 dev lo table main src ::1 metric 1"):
            self.assertTrue(L.judge_v6_unreachable(ok_text)[0], ok_text)
        for bad in ("", "2001:503:ba3e::2:30 from :: via fe80::1 dev ens3 src fec0::5054:ff:fe12:3456 metric 100", "2001:503:ba3e::2:30 dev ens3 metric 100"):
            self.assertFalse(L.judge_v6_unreachable(bad)[0], bad)

    def test_a_timeout_is_never_a_dnssec_rejection(self):
        timeout = ";; communications error to 127.0.0.1#5335: timed out\n;; no servers could be reached\nDIG_RC=9\nWALL_MS=20010"
        for kind in ("valid", "bogus", "bogus_cd"):
            good, why = L.judge_dns_probe(kind, timeout)
            self.assertFalse(good, kind); self.assertIn("never counted", why)
        self.assertFalse(L.judge_dns_probe("bogus", "")[0])
        self.assertFalse(L.judge_dns_probe("bogus", "status: SERVFAIL\nflags: qr rd ra;\nANSWER: 0")[0])           # no wall time: not measured, not a pass
        self.assertFalse(L.judge_dns_probe("bogus", "status: SERVFAIL\nflags: qr rd ra;\nANSWER: 0\nWALL_MS=20001")[0])
        self.assertTrue(L.judge_dns_probe("bogus", "status: SERVFAIL\nflags: qr rd ra;\nANSWER: 0\nWALL_MS=20000")[0])
        self.assertFalse(L.judge_dns_probe("bogus", "status: SERVFAIL\nflags: qr rd ra ad;\nANSWER: 0\nWALL_MS=5")[0])   # AD on a SERVFAIL is not a genuine rejection
        self.assertFalse(L.judge_dns_probe("bogus", "status: REFUSED\nflags: qr rd;\nANSWER: 0\nWALL_MS=5")[0])
        self.assertFalse(L.judge_dns_probe("valid", "status: NOERROR\nflags: qr rd ra;\nANSWER: 1\nWALL_MS=5")[0])       # no AD

    def test_the_fixture_failure_keeps_the_gap2_phase_from_running(self):
        rc, out, n, g = self.run_fixture(("bogus_timeout",))
        self.assertEqual(rc, 1)
        self.assertEqual(L.prereq_missing("gap2", R.state()["passed"]), ["gap2-fixture"])

    def test_the_fixture_commands_touch_no_firewall_and_no_operator_file_beyond_the_fixture(self):
        rc, out, n, g = self.run_fixture()
        for c in g.cmds:
            for forbidden in ("iptables", "ip6tables", "nft ", "ufw", "unbound-control", "ip route add", "ip route del", "ip route replace default"):
                self.assertNotIn(forbidden, c, forbidden)


    def test_every_mandatory_phase_is_simulated_here(self):
        src = Path(__file__).read_text()
        for name in L.MANDATORY:
            if name in ("gap3-backup", "gap3-verify"):
                continue                                    # driven for real against two real backends in test_c8_phases_real.py
            self.assertIn(f'"{name}"', src, name)


if __name__ == "__main__":
    unittest.main()
