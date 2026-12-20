"""Scripted-host simulation of the harness steps that failed in the two live attempts (3, 4) and of the asynchronous parts of 11 and 13, with a fake clock.
It imports c6_live.py itself and replaces only the functions that touch the host, the agent and the clock, so the step logic, its wiring and its
ordering run exactly as written. Needs the backend environment (the harness imports the manager):
    cd backend && RECON_DIR=<dir holding keys.json> python3 -m unittest -v ../docs/design/live-test/c6-dot/test_c6_steps_sim.py
Hazards reproduced: a stale 'error' status that looks like the answer before the attempt happens; the agent's log line arriving 5-30 s after the trigger;
Unbound passing through failed/deactivating/activating while the rollback restarts it; refusals logged late; a manager request during the autonomous window."""
import io
import os
import sys
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.argv = ["c6_live.py", "sim"]


def load():
    """The harness as a real module (runpy would hand back a COPY of its namespace, and patches would not reach the functions)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("c6_live_sim", HERE / "c6_live.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["c6_live_sim"] = mod
    spec.loader.exec_module(mod)
    return mod.__dict__


class Sim(unittest.TestCase):
    def setUp(self):
        self.g = load()
        self.t = 2_000_000.0
        self.real = (time.time, time.sleep)
        time.time = lambda: self.t
        time.sleep = self.sleep
        self.journal = []                 # (epoch, message)
        self.fs = set()
        self.events = []                  # (due, fn)
        self.unbound = "active"
        self.src = None
        self.status = {"state": "error", "message": "there is no valid certificate generation in the store; enable the certificates role", "rolled_back": None}
        self.sent = 0
        self.out = io.StringIO()
        g = self.g
        g.update(
            agent_journal=lambda: "\n".join(f"{t:.6f} host adguard-admin-agent[1]: {m}" for t, m in self.journal if t <= self.t),
            source=self.source, fp_of=self.fp_of, exists=lambda p: p in self.fs, agent_dot=lambda: dict(self.status), trig=self.trig,
            closed=lambda *a: True, plain_ok=lambda: True, unbound_pid=lambda: "100", occupy_8535=self.occupy, port_held=lambda: self.held,
            hx=self.hx, sh=self.sh, certs_spec=lambda e=True: {"hash": "h"}, call=lambda *a, **k: (200, {}), listeners=lambda: "",
            agent=lambda f: {"capabilities": []}, E=lambda *a, **k: None,
        )
        g["R"].out = lambda s: self.out.write(s + "\n")
        self.held = False
        self.parent_entries = None
        self.g["ud"].CAP_DOT = "x"

    def tearDown(self):
        time.time, time.sleep = self.real

    def sleep(self, s):
        self.t += max(s, 0.001)
        for ev in sorted([e for e in self.events if e[0] <= self.t], key=lambda e: e[0]):
            self.events.remove(ev)
            ev[1]()

    # ---- fake host
    def later(self, dt, fn):
        self.events.append((self.t + dt, fn))

    def source(self, label):
        self.src = label
        reason = {"wrongname": "name_mismatch", "untrusted": "untrusted_chain", "mismatch": "key_mismatch", "short30m": "expiring_too_soon"}.get(label)
        if reason:
            self.later(27, lambda: self.journal.append((self.t, f"a certificate candidate was refused ({reason}); the last known good keeps serving")))
        elif label == "good30d":
            self.later(31, lambda: (self.journal.append((self.t, "a renewed certificate was validated and is now the last known good")), self.fs.add(f"{self.g['STORE']}/live")))

    def fp_of(self, path):
        p = str(path)
        if p.startswith(self.g["SRC"]):
            return "fp-" + str(self.src)
        for label in ("wrongname", "untrusted", "mismatch", "short30m", "good30d"):
            if f"/{label}/" in p:
                return "fp-" + label
        return "fp-good30d" if p.startswith(self.g["STORE"]) else "fp-?"

    def occupy(self):
        self.held = True

        sim = self

        class P:
            def kill(s):
                sim.held = False

            def wait(s):
                pass
        return P()

    def hx(self, cmd, **k):
        return "ok"

    def sh(self, cmd, **k):
        if "is-active" in cmd:
            return (0 if self.unbound == "active" else 3), self.unbound
        if "if [ -d" in cmd:
            return 0, ("present\n" + "\n".join(self.parent_entries)) if self.parent_entries is not None else "absent\n"
        if "tls-service-pem" in cmd:
            return 0, ""
        if "tls-port" in cmd:
            return 0, "853"
        return 0, ""

    def trig(self):
        self.step_trigger()

    def step_trigger(self):
        pass

    # ---- step 3
    def test_step3_candidates_are_judged_by_their_own_fresh_journal_lines(self):
        def trig():
            self.later(6, lambda: self.journal.append((self.t, "unbound_dot: converge failed (prerequisite_blocked, held): there is no valid certificate generation")))
        self.g["trig"] = trig
        self.journal.append((self.t - 500, "a certificate candidate was refused (name_mismatch); the last known good keeps serving"))  # a stale line from before
        with redirect_stdout(io.StringIO()):
            self.g["step3"]()
        out = self.out.getvalue()
        self.assertEqual(out.count("PASS: step 3: the agent refused"), 4, out)
        self.assertIn("EVIDENCE 30_minute_leaf", out)
        self.assertEqual(self.g["R"].failures, [], out)

    def test_step3_a_missing_refusal_fails_and_the_claim_is_not_printed(self):
        self.g["trig"] = lambda: None
        orig = self.source

        def silent(label):
            orig(label)
            if label == "short30m":
                self.events[:] = []          # the agent never logs the refusal of the short leaf
        self.g["source"] = silent
        t0 = self.t
        with redirect_stdout(io.StringIO()):
            self.g["step3"]()
        out = self.out.getvalue()
        self.assertIn("FAIL: step 3: the agent refused 'short30m'", out)
        self.assertIn("NOT DEMONSTRATED 30_minute_leaf", out)
        self.assertNotIn("EVIDENCE 30_minute_leaf", out)
        self.assertLess(self.t - t0, 4 * 180 + 400, "bounded")

    # ---- step 4
    def test_step4_waits_for_the_rollback_and_never_accepts_the_stale_error(self):
        self.fs.add(f"{self.g['STORE']}/live")
        states = {"unbound": [(0, "active"), (6, "failed"), (9, "deactivating"), (12, "activating"), (16, "active")]}

        def trig():
            t_start = self.t

            def tick():
                self.unbound = [s for d, s in states["unbound"] if self.t - t_start >= d][-1]
            for d, _ in states["unbound"]:
                self.later(d + 0.01, tick)
            self.later(18, lambda: (self.journal.append((self.t, "unbound_dot: converge failed (persistent_rejection, held): the new DoT configuration failed (systemctl restart unbound: exit status 1); the previous state was restored and verified")),
                                    self.status.update(rolled_back=True, message="the new DoT configuration failed (...); the previous state was restored and verified")))
        self.g["trig"] = trig
        with redirect_stdout(io.StringIO()):
            self.g["step4"]()
        out = self.out.getvalue()
        self.assertEqual(self.g["R"].failures, [], out)
        self.assertIn("PASS: step 4: the agent logged the failed change and reports a VERIFIED rollback", out)
        self.assertIn("PASS: step 4: Unbound is active again", out)
        self.assertEqual(self.unbound, "active")

    def _rollback_sim(self):
        def trig():
            self.later(5, lambda: (self.journal.append((self.t, "unbound_dot: converge failed (persistent_rejection, held): the new DoT configuration failed; the previous state was restored and verified")),
                                   self.status.update(rolled_back=True, message="the new DoT configuration failed; the previous state was restored and verified")))
        self.g["trig"] = trig
        self.fs.add(f"{self.g['STORE']}/live")
        with redirect_stdout(io.StringIO()):
            self.g["step4"]()
        return self.out.getvalue()

    def test_step4_measures_the_filesystem_independently_of_the_agents_read_back(self):
        """REAL: attempt 3 failed this check because the empty parent directory remained. Empty parent = pass; a leftover drop-in, copy or content = fail."""
        out = self._rollback_sim()
        self.assertIn("PASS: step 4: measured on disk after the rollback", out)
        self.assertEqual(self.g["R"].failures, [], out)

    def test_step4_parent_directory_that_exists_but_is_empty_passes(self):
        self.parent_entries = []
        out = self._rollback_sim()
        self.assertIn("PASS: step 4: measured on disk after the rollback", out)

    def test_step4_a_leftover_in_the_parent_directory_fails(self):
        self.parent_entries = ["gen-deadbeef0000"]
        self.assertIn("FAIL: step 4: measured on disk after the rollback", self._rollback_sim())

    def test_step4_a_leftover_dropin_fails(self):
        self.fs.add(self.g["DROPIN"])
        self.assertIn("FAIL: step 4: measured on disk after the rollback", self._rollback_sim())

    def test_step14_certificate_expiry_with_a_valid_grant_is_observed_when_it_happens(self):
        g = self.g

        class FakeSub:
            @staticmethod
            def run(*a, **k):
                return None
        g["subprocess"] = FakeSub
        self.fs.add(f"{g['STORE']}/live")
        t_issue = self.t
        expire_at = t_issue + 65 * 60
        withdraw_at = expire_at + 25
        self.journal.append((withdraw_at, "unbound_dot: converge failed (certificate, held): the stored certificate is not acceptable for unbound.c6.test: expired"))
        g["fp_of"] = lambda p: "fp-long65"
        g["served_fp"] = lambda: ("fp-long65", True)
        g["converge"] = lambda until, seconds=240: {"state": "critical", "certificate": {"fingerprint": "fp-long65"}, "listening": True}
        g["agent_dot"] = lambda: {"authorized": True, "state": "withdrawn" if self.t >= withdraw_at else "critical", "message": "m", "listener_closed": self.t >= withdraw_at}
        g["closed"] = lambda *a: self.t >= withdraw_at
        g["SENT"] = {"n": 3}
        g["call"] = lambda *a, **k: (409, {})
        with redirect_stdout(io.StringIO()):
            g["step14"]()
        out = self.out.getvalue()
        self.assertEqual(self.g["R"].failures, [], out)
        self.assertIn("its own journal line is 25.0 s after the leaf's end", out)
        self.assertNotIn("240", out.split("the AGENT withdrew DoT by itself")[1][:80])

    def test_step4_without_a_rollback_is_a_bounded_fail(self):
        self.fs.add(f"{self.g['STORE']}/live")
        self.g["trig"] = lambda: None
        t0 = self.t
        with redirect_stdout(io.StringIO()):
            self.g["step4"]()
        out = self.out.getvalue()
        self.assertIn("FAIL: step 4: the agent logged the failed change and reports a VERIFIED rollback", out)
        self.assertLess(self.t - t0, 300 + 180 + 200)

    def test_step4_an_unbound_that_stays_failed_is_a_fail_not_an_abort(self):
        self.fs.add(f"{self.g['STORE']}/live")
        self.unbound = "failed"
        self.g["trig"] = lambda: self.later(5, lambda: (self.journal.append((self.t, "unbound_dot: converge failed: the new DoT configuration failed")), self.status.update(rolled_back=True, message="restored and verified")))
        with redirect_stdout(io.StringIO()):
            self.g["step4"]()
        out = self.out.getvalue()
        self.assertIn("FAIL: step 4: Unbound is active again", out)

    # ---- step 13: the agent must act by itself
    def test_step13_autonomous_window_sends_nothing(self):
        g = self.g
        sent = {"n": 0}
        g["SENT"] = sent
        grant = {"expires": self.t + 150 + 5}

        def status():
            return {"authorized": self.t < grant["expires"], "state": "withdrawn" if self.t >= grant["expires"] + 25 else "ready", "enabled": True}
        g["agent_dot"] = status
        g["closed"] = lambda *a: self.t >= grant["expires"] + 25
        g["call"] = lambda *a, **k: (200, {"desired": {"enabled": True}, "authorization": {"active": False}})
        res = g["ch"].autonomous_withdrawal(status, lambda: g["closed"]() and g["agent_dot"]().get("state") == "withdrawn" and status()["authorized"] is False, lambda: sent["n"], self.t + 150, 180)
        self.assertTrue(res["withdrawn"] and res["quiet"])
        self.assertGreaterEqual(res["seconds_after_expiry"], 25)
        self.assertLess(res["seconds_after_expiry"], 60)


if __name__ == "__main__":
    unittest.main()
