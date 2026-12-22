"""Self-tests of the R6.3 targeted-acceptance corrections (C8_MODE=r63t): audit parsing and positive control, operator-owned OR-1 contract, harness dependency ordering, B2 topology and
fault injections. Stdlib only; the live phases themselves cannot run here."""
import inspect
import os
import re
import unittest

os.environ["C8_MODE"] = "r63t"
import c8_lib as L  # noqa: E402
import c8_run as R  # noqa: E402

RAW_WITH_SEP = """----
type=SYSCALL msg=audit(1766329513.101:900): arch=c000003e syscall=59 success=yes exit=0 a0=55 items=2 ppid=1 pid=4000 auid=4294967295 uid=0 comm="unbound-control" exe="/usr/sbin/unbound-control" key="or1"
type=EXECVE msg=audit(1766329513.101:900): argc=2 a0="unbound-control" a1="list_forwards"
type=PATH msg=audit(1766329513.101:900): item=0 name="/usr/sbin/unbound-control"
----
type=SYSCALL msg=audit(1766329514.200:901): arch=c000003e syscall=59 success=yes exit=0 items=2 ppid=1 pid=4001 auid=1000 uid=0 comm="unbound-control" exe="/usr/sbin/unbound-control" key="or1"
type=EXECVE msg=audit(1766329514.200:901): argc=2 a0="unbound-control" a1=737461747573
"""


class Audit(unittest.TestCase):
    def test_events_are_grouped_by_id_with_or_without_separators(self):
        for raw in (RAW_WITH_SEP, RAW_WITH_SEP.replace("----\n", "")):
            calls = R.parse_ctl_calls(raw)
            self.assertEqual(calls, [("4294967295", ["unbound-control", "list_forwards"]), ("1000", ["unbound-control", "status"])])

    def test_the_agent_calls_are_those_with_the_unset_uid_and_a_login_call_is_not(self):
        calls = R.parse_ctl_calls(RAW_WITH_SEP)
        agent = [a for auid, a in calls if auid == "4294967295" and a and a[0].endswith("unbound-control")]
        self.assertEqual(agent, [["unbound-control", "list_forwards"]])

    def test_empty_or_unrelated_output_is_no_call(self):
        self.assertEqual(R.parse_ctl_calls(""), [])
        self.assertEqual(R.parse_ctl_calls("<no matches>\n"), [])

    def test_the_collector_is_read_only_through_a_fence_and_a_positive_control_is_required(self):
        src = inspect.getsource(R.ctl_calls)
        self.assertIn("audit_fence()", src)        # an unfenced read can never be an empty answer
        self.assertIn("raise HostError", src)
        pc = inspect.getsource(R.audit_positive_control)
        self.assertIn("prereq(bool(seen)", pc)     # no later audit assertion without it
        self.assertIn("unbound-control status", pc)
        for fn in (R._or1, R.or1):
            self.assertIn("audit_positive_control()", inspect.getsource(fn))


class OperatorOwned(unittest.TestCase):
    def test_the_operator_phase_asserts_the_managed_only_contract_and_never_a_support_claim(self):
        src = inspect.getsource(R.or1)
        for w in ("HTTP 409", "no ready managed Unbound installation", "Nothing was changed", "byte-identical", "control-enable"):
            self.assertIn(w, src)
        self.assertNotIn("fetch_proof(s, srv))\n    reasons", src)
        self.assertIn("U.Invalid", R.PROOF_REFUSAL_PY)

    def test_the_floor_matches_the_phase(self):
        n = len(re.findall(r"\b(?:ok|prereq)\(", inspect.getsource(R.or1))) + 3   # +3: the positive control's three
        self.assertGreaterEqual(n, L.MIN_CHECKS_T["or1"])


class Ordering(unittest.TestCase):
    def test_harness_dependencies_are_installed_before_the_package_history_baseline(self):
        for fn in (R.a_provision, R.b_provision):
            self.assertIn("harness_deps()", inspect.getsource(fn))
        self.assertIn("apt-get install", inspect.getsource(R.harness_deps))
        for fn in (R._or1, R.or1):                       # nothing is installed inside the OR-1 phases any more
            self.assertNotIn("apt-get install", inspect.getsource(fn))
        self.assertIn("chain_off=history_size()", inspect.getsource(R.chain_install).replace(" ", ""))
        mins, mand, pre = L.cfg()
        self.assertIn("a-provision", pre["chain-install"])   # the baseline is taken after provisioning
        self.assertEqual(mins["chain-uninstall"], L.MIN_CHECKS["chain-uninstall"])   # the strict check keeps its floor

    def test_the_strict_unexpected_transaction_judgement_is_unchanged(self):
        ok_, bad = L.judge_c8_history("Start-Date: 2026-12-21  15:00:00\nCommandline: apt-get install -y -q --no-install-recommends auditd\n")
        self.assertFalse(ok_)
        self.assertEqual(len(bad), 1)


class B2(unittest.TestCase):
    def test_the_real_server_is_a_separate_host_and_the_backend_counter_parses(self):
        self.assertIn("ip netns exec c8be", R.B2_TOPOLOGY_SH.replace("\n", " "))
        self.assertIn("arp_ignore=1", R.B2_TOPOLOGY_SH)
        self.assertIn("arp_announce=2", R.B2_TOPOLOGY_SH)
        self.assertIn("/32 dev lo", R.B2_TOPOLOGY_SH)
        self.assertIn("Before=keepalived.service", R.B2_TOPOLOGY_UNIT)
        stats = "UDP  192.168.77.200:53        2    2    0   140     0\n  -> 192.168.77.10:53     2    2    0   140    0\nTCP  192.168.77.200:53   1  3  0  1 0\n  -> 192.168.77.10:53   1  3  0  1 0\n"
        self.assertEqual(R.b2_backend_conns(stats), 3)
        self.assertEqual(R.b2_backend_conns("  -> 127.0.0.1:53   9 9 0 0 0\n"), 0)

    def test_the_two_faults_are_distinguished(self):
        src = inspect.getsource(R.b2_rollback)
        self.assertIn("lvs_sched rr", R.B2_FAULT_ONE_ALGO)                 # fault A fails only the candidate, so the rollback succeeds
        self.assertIn("mask --runtime keepalived", src)                    # fault B fails the apply and the rollback
        self.assertIn("rolled back to the last known good", src)           # A: a successful rollback is reported as such
        self.assertIn("also failed", src)                                  # B: a genuine recovery failure
        self.assertIn("rollback_failed", src)                              # B keeps its journal
        self.assertIn("never a successful rollback", src)
        self.assertNotIn("127.0.0.1", src.split("def ")[0])                # the director's real server is not the loopback
        self.assertIn("agent_failures(", src)
        self.assertEqual(R.b2_answers.__name__, "b2_answers")

    def test_the_reboot_phase_follows_the_final_algorithm_and_the_topology_comes_back(self):
        src = inspect.getsource(R.b2_reboot)
        self.assertIn('st.get("b2_algo"', src)
        self.assertIn("recreated", src)

    def test_floor(self):
        src = inspect.getsource(R.b2_rollback)
        n = len(re.findall(r"^\s+(?:ok|prereq)\(|;\s+ok\(|\bprereq\(", src, re.M))
        self.assertGreaterEqual(n, L.MIN_CHECKS_T["b2-rollback"] - 2)


class RetestCorrectionsTest(unittest.TestCase):
    def test_scheduling_proof_needs_client_vip_and_real_server(self):
        good = "IPVS connection entries\npro expire state       source             virtual            destination\nUDP 04:55  UDP         192.168.77.50:41000 192.168.77.200:53  192.168.77.10:53\n"
        self.assertTrue(R.b2_scheduled_to_backend(good))
        self.assertFalse(R.b2_scheduled_to_backend("IPVS connection entries\npro expire state source virtual destination\n"))
        self.assertFalse(R.b2_scheduled_to_backend(good.replace("192.168.77.10:53", "127.0.0.1:53")))
        self.assertFalse(R.b2_scheduled_to_backend(good.replace("192.168.77.50:", "192.168.77.99:")))

    def test_audit_fence_starts_the_daemon_and_prints_the_state_on_failure(self):
        src = inspect.getsource(R.audit_fence) + inspect.getsource(R.audit_daemon_up)
        self.assertIn("or1_fence_failure", src)
        self.assertIn("systemctl enable --now auditd", src)
        self.assertNotIn("restart auditd", src)
        self.assertEqual(inspect.getsource(R._or1).count("audit_daemon_up()"), 1)
        self.assertEqual(inspect.getsource(R.or1).count("audit_daemon_up()"), 1)


class AusearchInputTest(unittest.TestCase):
    def test_every_ausearch_names_its_input_file(self):
        src = inspect.getsource(R)
        self.assertGreaterEqual(src.count("ausearch -if {AUDIT_LOG}"), 3)
        self.assertNotIn('"ausearch -r', src.replace('hx("ausearch -r </dev/null', ""))
        self.assertNotIn('"ausearch -k', src)
        self.assertNotIn('f"ausearch -r', src)
        self.assertIn('AUDIT_LOG = "/var/log/audit/audit.log"', src)


class RebootInstantTest(unittest.TestCase):
    def test_b2_reboot_does_not_read_the_instant_from_a_state_snapshot_taken_before_it_was_saved(self):
        src = inspect.getsource(R.b2_reboot)
        self.assertNotIn('st["b2_reboot_at"]', src)
        self.assertIn("rebooted_at", src)


class ReadOnlyWindowTest(unittest.TestCase):
    def win(self, *calls):
        return R.agent_words([("4294967295", list(c)) for c in calls])

    def test_the_three_words_and_a_catalogue_readback_pass(self):
        w = self.win(("unbound-control", "status"), ("unbound-control", "get_option", "verbosity"), ("unbound-control", "list_forwards"), ("unbound-control", "list_stubs"))
        self.assertTrue(R.audit_window_is_read_only(w))

    def test_anything_else_fails(self):
        base = [("unbound-control", "list_forwards"), ("unbound-control", "list_stubs")]
        for bad in (("unbound-control", "forward_add", "x.", "1.2.3.4"), ("unbound-control", "reload"), ("unbound-control", "-c", "x", "status"),
                    ("unbound-control", "get_option", "interface"), ("unbound-control", "set_option", "verbosity:", "3"), ("unbound-control", "get_option", "verbosity", "x")):
            self.assertFalse(R.audit_window_is_read_only(self.win(*base, bad)), bad)

    def test_both_list_commands_must_have_run(self):
        self.assertFalse(R.audit_window_is_read_only(self.win(("unbound-control", "status"), ("unbound-control", "list_forwards"))))

    def test_the_catalogue_tuple_equals_the_go_source(self):
        import pathlib
        src = (pathlib.Path(__file__).resolve().parents[4] / "agent/internal/unboundadopt/cfgcatalog.go").read_text()
        block = src[src.index("var catalog = []CatalogEntry{"):src.index("func init()")]
        self.assertEqual(tuple(re.findall(r'\{Name: "([a-z-]+)"', block)), R.C4_READBACK_OPTIONS)

    def test_replay_of_the_recorded_managed_window_of_run_51149870630(self):
        import json, pathlib
        calls = json.loads((pathlib.Path(__file__).parent / "fixtures/run-51149870630-or1-managed-agent-calls.json").read_text())
        self.assertEqual(len(calls), 57)
        w = R.agent_words([("4294967295", c) for c in calls])
        self.assertEqual(w["words"], {"status": 4, "get_option": 51, "list_forwards": 1, "list_stubs": 1})
        self.assertTrue(R.audit_window_is_read_only(w))
        # the exact structure: three readback cycles (status? + 17 catalogued options, in catalogue order), then the three proof commands
        names = [c[2] for c in calls if c[1] == "get_option"]
        self.assertEqual(names, list(R.C4_READBACK_OPTIONS) * 3)
        self.assertEqual([c[1] for c in calls[-3:]], ["status", "list_forwards", "list_stubs"])
        self.assertTrue(all(len(c) == 2 for c in calls if c[1] != "get_option"))
        self.assertTrue(all(c[0] == "unbound-control" for c in calls))
        # the original assertion (only the three words) is still what it was: the recorded window fails it
        self.assertFalse(all(len(c) == 2 and c[1] in ("status", "list_forwards", "list_stubs") for c in calls))

    def test_replay_of_the_recorded_operator_window(self):
        raw_records = [("1000", ["/usr/local/sbin/or1fence1797968250077"])]   # or1_operator_audit_records of run 51149870630, part B
        kept = [(a, g) for a, g in raw_records if g and g[0].endswith("unbound-control")]
        self.assertEqual(kept, [])

    def test_the_harness_fence_key_cannot_match_the_measurement_key(self):
        self.assertIn("c8fence", inspect.getsource(R.audit_fence))
        self.assertNotIn("-k or1fence", inspect.getsource(R.audit_fence))


if __name__ == "__main__":
    unittest.main()
