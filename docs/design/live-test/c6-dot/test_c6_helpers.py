"""Local self-tests of the C6 live harness helpers and of the asynchronous state transitions they judge. Run before every live attempt:
    python3 -m unittest -v test_c6_helpers        (from this directory; stdlib only, no host, no sudo, no network)
The fixtures marked REAL are lines and shapes taken verbatim from the two unsuccessful live attempts (runs 50551120392 and 50552426223)."""
import os
import subprocess
import unittest

import c6_helpers as h


class FakeClock(h.Clock):
    def __init__(self, t=1_000_000.0):
        self.t = t
        self.sleeps = 0

    def now(self):
        return self.t

    def sleep(self, s):
        assert s >= 0
        self.sleeps += 1
        self.t += max(s, 0.001)


def jl(t, msg):
    return f"{t:.6f} runnervm adguard-admin-agent[20282]: {msg}"


# REAL: the messages the agent logged in run 50552426223
L_NAME = "2026/12/19 23:18:00 a certificate candidate was refused (name_mismatch); the last known good keeps serving"
L_CHAIN = "2026/12/19 23:18:30 a certificate candidate was refused (untrusted_chain); the last known good keeps serving"
L_KEY = "2026/12/19 23:19:00 a certificate candidate was refused (key_mismatch); the last known good keeps serving"
L_GOOD = "2026/12/19 23:19:30 a renewed certificate was validated and is now the last known good"
L_ROLLBACK = ("2026/12/19 23:19:33 unbound_dot: converge failed (persistent_rejection, held): the new DoT configuration failed (systemctl restart unbound: exit "
              "status 1: ...); the previous state was restored and verified; it will not run again until the desired state ...")


class Poll(unittest.TestCase):
    def test_returns_first_truthy_value(self):
        c, n = FakeClock(), {"i": 0}

        def f():
            n["i"] += 1
            return "ok" if n["i"] == 3 else None
        self.assertEqual(h.poll(f, 60, 2, c), "ok")
        self.assertEqual(n["i"], 3)

    def test_is_bounded_and_returns_none(self):
        c = FakeClock()
        t0 = c.now()
        self.assertIsNone(h.poll(lambda: None, 30, 2, c))
        self.assertLessEqual(c.now() - t0, 30.5)
        self.assertGreaterEqual(c.now() - t0, 30)

    def test_calls_once_even_with_zero_timeout(self):
        c, n = FakeClock(), {"i": 0}
        h.poll(lambda: n.__setitem__("i", n["i"] + 1), 0, 2, c)
        self.assertEqual(n["i"], 1)

    def test_exceptions_are_a_not_yet_not_a_crash(self):
        c, n, notes = FakeClock(), {"i": 0}, []

        def f():
            n["i"] += 1
            if n["i"] < 3:
                raise ConnectionError("agent restarting")
            return True
        self.assertTrue(h.poll(f, 60, 2, c, notes.append))
        self.assertEqual(len(notes), 2)


class Journal(unittest.TestCase):
    def test_parse_ignores_banners_and_reads_epoch(self):
        text = "-- Journal begins at X --\n" + jl(100.5, L_NAME) + "\n" + jl(130.25, L_CHAIN) + "\n"
        e = h.parse_journal(text)
        self.assertEqual([t for t, _ in e], [100.5, 130.25])
        self.assertIn("name_mismatch", e[0][1])

    def test_lines_before_the_trigger_never_match(self):
        e = h.parse_journal(jl(100, L_ROLLBACK))
        self.assertEqual(h.lines_after(e, 101, "persistent_rejection"), [])
        self.assertEqual(len(h.lines_after(e, 100, "persistent_rejection")), 1)

    def test_reasons_after_t0_in_order(self):
        e = h.parse_journal("\n".join([jl(100, L_NAME), jl(130, L_CHAIN), jl(160, L_KEY), jl(190, L_GOOD)]))
        self.assertEqual(h.refusal_reasons(e, 0), ["name_mismatch", "untrusted_chain", "key_mismatch"])
        self.assertEqual(h.refusal_reasons(e, 131), ["key_mismatch"])


class CandidateRefusal(unittest.TestCase):
    def grow(self, c, schedule):
        """A journal that gains lines as the (fake) clock reaches their time."""
        return lambda: "\n".join(jl(t, m) for t, m in schedule if t <= c.now())

    def test_refusal_arrives_late_and_is_found(self):
        c = FakeClock(1000)
        r = h.candidate_refused(self.grow(c, [(1031, L_NAME)]), 1000, "name_mismatch", lambda: True, 120, c)
        self.assertTrue(r["ok"])
        self.assertEqual(r["reasons_seen"], ["name_mismatch"])

    def test_a_refusal_of_an_EARLIER_candidate_is_not_this_candidates(self):
        # untrusted candidate installed at t=1100; the journal only has the name_mismatch line from t=1031
        c = FakeClock(1100)
        r = h.candidate_refused(self.grow(c, [(1031, L_NAME)]), 1100, "untrusted_chain", lambda: True, 90, c)
        self.assertFalse(r["ok"])
        self.assertEqual(r["reasons_seen"], [])
        self.assertLessEqual(c.now() - 1100, 91)

    def test_wrong_reason_is_not_accepted_and_is_shown(self):
        c = FakeClock(1000)
        r = h.candidate_refused(self.grow(c, [(1010, L_KEY)]), 1000, "name_mismatch", lambda: True, 60, c)
        self.assertFalse(r["ok"])
        self.assertEqual(r["reasons_seen"], ["key_mismatch"])

    def test_half_written_pair_shows_key_mismatch_then_the_real_reason(self):
        c = FakeClock(1000)
        r = h.candidate_refused(self.grow(c, [(1005, L_KEY), (1040, L_NAME)]), 1000, "name_mismatch", lambda: True, 120, c)
        self.assertTrue(r["ok"])
        self.assertEqual(r["reasons_seen"], ["key_mismatch", "name_mismatch"])

    def test_files_replaced_by_a_later_candidate_before_the_line_is_seen(self):
        c = FakeClock(1000)
        r = h.candidate_refused(self.grow(c, [(1020, L_NAME)]), 1000, "name_mismatch", lambda: False, 60, c)
        self.assertFalse(r["ok"])

    def test_the_short_leaf_reason_is_looked_for_by_name(self):
        c = FakeClock(1000)
        line = "2026/12/20 00:00:00 a certificate candidate was refused (expiring_too_soon); the last known good keeps serving"
        r = h.candidate_refused(self.grow(c, [(1015, line)]), 1000, "expiring_too_soon", lambda: True, 60, c)
        self.assertTrue(r["ok"])


class Attempt(unittest.TestCase):
    def test_a_stale_error_state_before_the_trigger_is_not_the_result(self):
        """REAL defect of attempt 2: the status already said 'error' (from step 3) so the old harness read it as the rollback's answer."""
        c = FakeClock(1000)
        status = {"state": "error", "rolled_back": None, "message": "there is no valid certificate generation in the store"}
        schedule = [(1040, L_ROLLBACK)]
        triggered = []

        def trigger():
            triggered.append(c.now())

        def journal():
            return "\n".join(jl(t, m) for t, m in schedule if t <= c.now())

        def read_status():
            if c.now() >= 1040:
                status.update(rolled_back=True, message="the new DoT configuration failed (...); the previous state was restored and verified")
            return dict(status)
        r = h.attempt_result(trigger, journal, read_status, "persistent_rejection", 150,
                             lambda s: s.get("rolled_back") is True and s.get("state") == "error", c)
        self.assertTrue(r["logged"] and r["accepted"])
        self.assertTrue(r["status"]["rolled_back"])
        self.assertEqual(len(triggered), 1, "exactly one attempt was triggered")

    def test_no_log_means_no_result_even_if_the_status_looks_right(self):
        c = FakeClock(1000)
        r = h.attempt_result(lambda: None, lambda: "", lambda: {"state": "error", "rolled_back": True}, "persistent_rejection", 90,
                             lambda s: True, c)
        self.assertFalse(r["logged"] or r["accepted"])
        self.assertLessEqual(c.now() - 1000, 91)

    def test_logged_but_status_not_rolled_back_is_not_accepted(self):
        c = FakeClock(1000)
        r = h.attempt_result(lambda: None, lambda: jl(1001, L_ROLLBACK), lambda: {"state": "error", "rolled_back": None}, "persistent_rejection", 30,
                             lambda s: s.get("rolled_back") is True, c)
        self.assertTrue(r["logged"])
        self.assertFalse(r["accepted"])


class Drive(unittest.TestCase):
    def test_transitions_error_then_ready_and_retrigger_is_paced(self):
        c = FakeClock(0)
        triggers = []

        def status():
            return {"state": "ready", "listening": True} if c.now() >= 100 else {"state": "error", "listening": False}
        st = h.drive(lambda s: s["state"] == "ready" and s["listening"], status, lambda: triggers.append(c.now()), 240, 60, c)
        self.assertEqual(st["state"], "ready")
        self.assertLessEqual(len(triggers), 3, "the trigger is paced, not repeated on every poll")
        self.assertGreaterEqual(len(triggers), 2)

    def test_times_out_with_none(self):
        c = FakeClock(0)
        self.assertIsNone(h.drive(lambda s: False, lambda: {"state": "error"}, lambda: None, 50, 60, c))
        self.assertLessEqual(c.now(), 51)

    def test_status_errors_while_the_agent_restarts_are_tolerated(self):
        c, n = FakeClock(0), {"i": 0}

        def status():
            n["i"] += 1
            if n["i"] < 4:
                raise ConnectionError("agent down")
            return {"state": "ready"}
        self.assertEqual(h.drive(lambda s: s["state"] == "ready", status, lambda: None, 120, 60, c)["state"], "ready")


class Autonomous(unittest.TestCase):
    def test_agent_withdraws_by_itself_and_the_manager_stays_quiet(self):
        c = FakeClock(1000)
        r = h.autonomous_withdrawal(lambda: {"state": "withdrawn"}, lambda: c.now() >= 1156, lambda: 7, 1150, 150, c)
        self.assertTrue(r["withdrawn"] and r["quiet"])
        self.assertGreaterEqual(r["seconds_after_expiry"], 5)

    def test_a_manager_message_during_the_window_is_detected(self):
        c = FakeClock(1000)
        sent = {"n": 0}

        def counter():
            sent["n"] += 1
            return sent["n"]
        r = h.autonomous_withdrawal(lambda: {}, lambda: True, counter, 1000, 60, c)
        self.assertFalse(r["quiet"], "a counter that moved between the start and the end is not quiet")

    def test_closed_before_expiry_does_not_count_as_withdrawal(self):
        c = FakeClock(1000)
        r = h.autonomous_withdrawal(lambda: {}, lambda: True, lambda: 1, 1100, 30, c)
        self.assertTrue(r["withdrawn"] and r["seconds_after_expiry"] >= 0)
        self.assertGreaterEqual(c.now(), 1100, "nothing is concluded before the grant could have expired")

    def test_never_withdrawing_is_a_bounded_failure(self):
        c = FakeClock(1000)
        r = h.autonomous_withdrawal(lambda: {}, lambda: False, lambda: 1, 1100, 120, c)
        self.assertFalse(r["withdrawn"])
        self.assertLessEqual(c.now(), 1221)

    def test_certificate_expiry_has_no_authorization_condition(self):
        """REAL defect of attempt 3, step 14: the helper required authorized == false, which never happens for a certificate expiry (the grant is
        still valid), so it ran its whole window and a fallback passed the step. The predicate is now the caller's and a withdrawn state with a valid
        grant is observed at once."""
        c = FakeClock(1000)
        status = lambda: {"authorized": True, "state": "withdrawn" if c.now() >= 1130 else "critical"}  # noqa: E731
        r = h.autonomous_withdrawal(status, lambda: status()["state"] == "withdrawn", lambda: 1, 1100, 240, c)
        self.assertTrue(r["withdrawn"])
        self.assertLess(r["seconds_after_expiry"], 40, "observed when it happened, not at the end of the window")

    def test_latency_comes_from_the_agents_own_journal_clock(self):
        """REAL: the leaf ended 00:57:12 and the agent logged at 00:57:37 (25 s)."""
        j = "\n".join([jl(100, "service certificate expiry: critical"), jl(5000, "x"), jl(5037, "unbound_dot: converge failed (certificate, held): expired")])
        self.assertEqual(h.log_latency(lambda: j, 5012, "unbound_dot: converge failed")[0], 25.0)
        self.assertEqual(h.log_latency(lambda: j, 5007, "unbound_dot: converge failed", reference=5012)[0], 25.0, "search may start before the instant")
        self.assertIsNone(h.log_latency(lambda: j, 5100, "unbound_dot: converge failed"))
        self.assertIsNone(h.log_latency(lambda: "", 0, "x"))


class UnitState(unittest.TestCase):
    def test_non_active_states_are_answers_not_errors(self):
        """REAL defect of attempt 2: `systemctl is-active unbound` printed 'deactivating' and exited non-zero; the old harness aborted."""
        self.assertEqual(h.unit_state(lambda cmd: (3, "deactivating\n"), "unbound"), "deactivating")
        self.assertEqual(h.unit_state(lambda cmd: (3, "failed\n"), "unbound"), "failed")
        self.assertEqual(h.unit_state(lambda cmd: (0, "active\n"), "unbound"), "active")

    def test_an_empty_answer_is_a_probe_failure(self):
        with self.assertRaises(RuntimeError):
            h.unit_state(lambda cmd: (1, ""), "unbound")

    def test_wait_active_follows_the_restart(self):
        c = FakeClock(0)
        seq = lambda cmd: (3, "deactivating\n") if c.now() < 5 else ((3, "activating\n") if c.now() < 9 else (0, "active\n"))  # noqa: E731
        self.assertEqual(h.wait_active(seq, "unbound", 60, c), "active")

    def test_wait_active_gives_up_and_reports_the_last_state(self):
        c = FakeClock(0)
        self.assertEqual(h.wait_active(lambda cmd: (3, "failed\n"), "unbound", 20, c), "failed")
        self.assertLessEqual(c.now(), 21)


class Exists(unittest.TestCase):
    @staticmethod
    def local(argv):
        r = subprocess.run(argv, capture_output=True, text=True)
        return r.returncode, r.stdout, r.stderr

    def test_existing_missing_and_directory(self):
        d = os.path.join(os.environ.get("TMPDIR", "/tmp"), "c6exists")
        os.makedirs(d, exist_ok=True)
        f = os.path.join(d, "a file")
        open(f, "w").write("x")
        self.assertTrue(h.exists_probe(self.local, f))
        self.assertTrue(h.exists_probe(self.local, d))
        self.assertFalse(h.exists_probe(self.local, os.path.join(d, "missing")))
        self.assertFalse(h.exists_probe(self.local, "/nonexistent-dir/x"))

    def test_an_unexpected_failure_raises_instead_of_meaning_absent(self):
        for rc, out in ((1, ""), (127, ""), (0, "weird"), (1, "absent")):
            with self.assertRaises(RuntimeError):
                h.exists_probe(lambda argv, rc=rc, out=out: (rc, out, "sudo: boom"), "/x")


class SocketsAndForwarding(unittest.TestCase):
    SS = ("ESTAB     0  0  127.0.0.1:41522  127.0.0.1:8535\n"
          "TIME-WAIT 0  0  127.0.0.1:41410  127.0.0.1:8535\n")

    def test_new_connection_detected(self):
        self.assertTrue(h.new_connection_seen(set(), self.SS))
        self.assertTrue(h.new_connection_seen({"127.0.0.1:41522", "127.0.0.1:41410"}, self.SS), "an established connection counts on its own")

    def test_only_old_closed_sockets_are_not_evidence(self):
        old = "TIME-WAIT 0  0  127.0.0.1:41410  127.0.0.1:8535\n"
        self.assertFalse(h.new_connection_seen({"127.0.0.1:41410"}, old))
        self.assertFalse(h.new_connection_seen(set(), ""))

    def test_forwarding_is_read_from_the_query_log_row_of_this_name(self):
        rows = [{"question": {"name": "c6-s7-aa.example.com"}, "upstream": "9.9.9.9"},
                {"question": {"name": "c6-s7-bb.example.com."}, "upstream": "tls://unbound.c6.test:8535", "reason": "NotFilteredNotFound"}]
        self.assertTrue(h.forwarded_via(rows, "c6-s7-bb.example.com", "tls://unbound.c6.test:8535")["ok"])
        self.assertFalse(h.forwarded_via(rows, "c6-s7-aa.example.com", "tls://unbound.c6.test:8535")["ok"], "another upstream answered")
        self.assertFalse(h.forwarded_via(rows, "c6-s7-zz.example.com", "tls://unbound.c6.test:8535")["found"], "no row for the name is no evidence")
        self.assertFalse(h.forwarded_via([], "x", "y")["ok"])


class Listeners(unittest.TestCase):
    # REAL: `ss -H -lntp | grep ':8535 '` of run 50555111744, step 5 (two Unbound threads, both loopback families)
    REAL = ('LISTEN 0      256        127.0.0.1:8535 0.0.0.0:* users:(("unbound",pid=21600,fd=16))       \n'
            'LISTEN 0      256        127.0.0.1:8535 0.0.0.0:* users:(("unbound",pid=21600,fd=8))        \n'
            'LISTEN 0      256            [::1]:8535    [::]:* users:(("unbound",pid=21600,fd=10))       \n'
            'LISTEN 0      256            [::1]:8535    [::]:* users:(("unbound",pid=21600,fd=18))')

    def test_the_real_dual_loopback_listing_is_accepted(self):
        """This is the listing the attempt-3 assertion wrongly refused (it expected IPv4 only and one line)."""
        self.assertTrue(h.loopback_listeners_only(h.parse_listeners(self.REAL), 8535))

    def test_anything_else_is_refused(self):
        for extra in ("0.0.0.0:8535", "[::]:8535", "*:8535", "10.0.0.5:8535", "192.168.1.2:8535"):
            text = self.REAL + f"\nLISTEN 0 256 {extra} 0.0.0.0:*"
            self.assertFalse(h.loopback_listeners_only(h.parse_listeners(text), 8535), extra)
        self.assertFalse(h.loopback_listeners_only(h.parse_listeners(""), 8535), "no listener is not a pass")
        v4 = "LISTEN 0 256 127.0.0.1:8535 0.0.0.0:*"
        self.assertFalse(h.loopback_listeners_only(h.parse_listeners(v4), 8535), "the drop-in names both families; one missing is a failure")
        self.assertFalse(h.loopback_listeners_only(h.parse_listeners(self.REAL.replace("8535", "8536")), 8535))


class DirEntries(unittest.TestCase):
    def test_absent_empty_and_populated(self):
        self.assertIsNone(h.dir_entries(lambda c: (0, "absent\n"), "/x"))
        self.assertEqual(h.dir_entries(lambda c: (0, "present\n"), "/x"), [])
        self.assertEqual(h.dir_entries(lambda c: (0, "present\nb\na\n"), "/x"), ["a", "b"])

    def test_a_failed_probe_is_not_absence(self):
        for rc, out in ((1, ""), (126, "sudo: boom"), (0, "weird")):
            with self.assertRaises(RuntimeError):
                h.dir_entries(lambda c, rc=rc, out=out: (rc, out), "/x")

    def test_real_local_directory(self):
        import tempfile
        d = tempfile.mkdtemp()
        run = lambda cmd: (lambda r: (r.returncode, r.stdout))(subprocess.run(["bash", "-c", cmd], capture_output=True, text=True))  # noqa: E731
        self.assertEqual(h.dir_entries(run, d), [])
        open(os.path.join(d, ".hidden"), "w").write("x")
        self.assertEqual(h.dir_entries(run, d), [".hidden"])
        self.assertIsNone(h.dir_entries(run, d + "/nope"))


class ReportHonesty(unittest.TestCase):
    def test_a_claim_is_printed_only_when_it_passed(self):
        out = []
        r = h.Report(out.append)
        r.claim(True, "30_minute_leaf", "refused by the one-hour minimum")
        r.claim(False, "30_minute_leaf", "refused by the one-hour minimum")
        self.assertIn("EVIDENCE 30_minute_leaf", out[0])
        self.assertTrue(out[1].startswith("NOT DEMONSTRATED 30_minute_leaf"))
        self.assertNotIn("refused by the one-hour minimum", out[1])

    def test_ok_counts_and_prefixes(self):
        out = []
        r = h.Report(out.append)
        self.assertTrue(r.ok(1, "a"))
        self.assertFalse(r.ok(0, "b"))
        self.assertEqual((r.passes, r.failures, out), (1, ["b"], ["PASS: a", "FAIL: b"]))


class ScriptedRollback(unittest.TestCase):
    """The whole step-4 sequence against a scripted host, with the real ordering hazards: a stale error before the trigger, Unbound passing through
    'deactivating' while the rollback restarts it, and the status becoming final only after the log line."""

    def test_sequence(self):
        c = FakeClock(5000)
        host = {"unbound": "active", "rolled_back": None, "state": "error"}

        def at():
            t = c.now() - 5000
            if t < 2:
                host["unbound"] = "active"
            elif t < 6:
                host["unbound"] = "failed"          # restart failed against the held port
            elif t < 9:
                host["unbound"] = "deactivating"    # the rollback restarts it
            elif t < 12:
                host["unbound"] = "activating"
            else:
                host["unbound"] = "active"
            if t >= 12:
                host["rolled_back"] = True

        def journal():
            at()
            return jl(5012.5, L_ROLLBACK) if c.now() >= 5012.5 else ""

        def status():
            at()
            return dict(state=host["state"], rolled_back=host["rolled_back"], message="the previous state was restored and verified" if host["rolled_back"] else "stale")

        def run(cmd):
            at()
            return (0 if host["unbound"] == "active" else 3), host["unbound"] + "\n"
        r = h.attempt_result(lambda: None, journal, status, "persistent_rejection", 150, lambda s: s["rolled_back"] is True, c)
        self.assertTrue(r["accepted"])
        self.assertEqual(h.wait_active(run, "unbound", 60, c), "active")


if __name__ == "__main__":
    unittest.main()
