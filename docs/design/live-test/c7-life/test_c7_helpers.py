"""Self-tests of the C7 harness helpers. Standard library only (plus the C6 helpers they import). They must pass before anything touches a VM:
    cd docs/design/live-test/c7-life && python3 -m unittest -v test_c7_helpers
"""
import unittest

import c7_helpers as h

REAL = "c7cap-fail\t1.0\tiF \nc7cap-held\t1.0\thi \nc7cap-ok\t1.0\tii \nc7cap-unp\t1.0\tiU \n"
INV_A = "unbound\t1.19.2-1ubuntu3.3\tii \nunbound-anchor\t1.19.2-1ubuntu3.3\tii \nlibc6\t2.39-0ubuntu8.3\tii \nleftover\t1.0\trc \n"


class Inventory(unittest.TestCase):
    def test_real_dpkg_states(self):
        """Output captured from the real dpkg (agent/internal/unboundlife/testdata/dpkg_states_captured.txt has the same lines)."""
        inv = h.parse_inventory(REAL)
        self.assertEqual(inv, {"c7cap-fail": "1.0 [iF]", "c7cap-held": "1.0", "c7cap-ok": "1.0", "c7cap-unp": "1.0 [iU]"})
        self.assertEqual(set(h.unclean(inv)), {"c7cap-fail", "c7cap-unp"})
        with self.assertRaises(ValueError):
            h.parse_inventory("unbound\t1.0\tzzzz\n")

    def test_multiarch_names_and_family(self):
        inv = h.native({"libunbound8:amd64": "1", "libfoo:i386": "2", "unbound": "3"}, "amd64")
        self.assertEqual(inv, {"libunbound8": "1", "libfoo:i386": "2", "unbound": "3"})
        self.assertTrue(h.is_family("libunbound8:amd64") and h.is_family("unbound-anchor") and not h.is_family("libc6"))

    def test_simulation_and_dns_helpers(self):
        self.assertEqual(h.simulation_installs("Inst unbound [1] (2 localhost [amd64])\nConf unbound (2)\nInst c7-extra-package (1.0 localhost [all])\n"),
                         ["unbound", "c7-extra-package"])
        self.assertTrue(h.dns_answer_ok(0, 1))
        for rc, n in ((None, 0), (0, 0), (2, 0), (3, 0)):
            self.assertFalse(h.dns_answer_ok(rc, n))

    def test_only_installed_packages_count(self):
        inv = h.parse_inventory(INV_A)
        self.assertEqual(set(inv), {"unbound", "unbound-anchor", "libc6"})

    def test_a_diff_lists_installs_removals_and_version_changes(self):
        a = h.parse_inventory(INV_A)
        b = dict(a, unbound="9", newpkg="1")
        del b["libc6"]
        self.assertEqual({c["name"] for c in h.diff_inventory(a, b)}, {"unbound", "newpkg", "libc6"})

    def test_an_update_is_judged_by_the_whole_inventory(self):
        a = h.parse_inventory(INV_A)
        want = {"unbound": (a["unbound"], "N"), "unbound-anchor": (a["unbound-anchor"], "N")}
        ok, _ = h.judge_update(a, dict(a, unbound="N", **{"unbound-anchor": "N"}), want)
        self.assertTrue(ok)
        bad, why = h.judge_update(a, dict(a, unbound="N", **{"unbound-anchor": "N"}, extra="1"), want)
        self.assertFalse(bad)
        self.assertIn("extra", why)
        bad, why = h.judge_update(a, dict(a, unbound="N"), want)
        self.assertFalse(bad)
        self.assertIn("missing", why)
        gone = dict(a, unbound="N", **{"unbound-anchor": "N"})
        del gone["libc6"]
        self.assertFalse(h.judge_update(a, gone, want)[0])

    def test_a_wrong_target_version_is_not_the_expected_change(self):
        a = h.parse_inventory(INV_A)
        self.assertFalse(h.judge_update(a, dict(a, unbound="OTHER", **{"unbound-anchor": "N"}), {"unbound": (a["unbound"], "N"), "unbound-anchor": (a["unbound-anchor"], "N")})[0])


class Rollback(unittest.TestCase):
    def test_a_missing_or_unknown_outcome_is_never_a_pass(self):
        a = h.parse_inventory(INV_A)
        for o in ("", None, "done", "stale", "refused", "unknown"):
            self.assertFalse(h.judge_not_rolled_back(o or "", False, a, dict(a))[0], o)
        self.assertFalse(h.judge_rolled_back(a, dict(a), "")[0])

    def test_a_partially_installed_package_is_not_an_absent_one(self):
        a = h.parse_inventory("unbound\t1.0\tii \n")
        b = h.parse_inventory("unbound\t2.0\tiF \n")
        self.assertEqual(h.diff_inventory(a, b), [{"name": "unbound", "from": "1.0", "to": "2.0 [iF]"}])
        self.assertTrue(h.judge_not_absent(h.diff_inventory(a, b), "unbound")[0])
        self.assertFalse(h.judge_not_absent([{"name": "unbound", "from": "1.0", "to": ""}], "unbound")[0])
        self.assertFalse(h.judge_not_absent([], "unbound")[0])

    def test_the_family_is_clean_only_at_baseline_and_without_a_state(self):
        base = {"unbound": "1.0", "libunbound8": "1.0"}
        self.assertTrue(h.clean_family(dict(base), base)[0])
        self.assertFalse(h.clean_family({"unbound": "1.0 [iF]", "libunbound8": "1.0"}, base)[0])
        self.assertFalse(h.clean_family({"unbound": "1.0"}, base)[0])
        self.assertFalse(h.clean_family({"unbound": "1.0+c7.1", "libunbound8": "1.0"}, base)[0])

    def test_rolled_back_needs_an_identical_inventory(self):
        a = h.parse_inventory(INV_A)
        self.assertTrue(h.judge_rolled_back(a, dict(a), "rolled_back")[0])
        self.assertFalse(h.judge_rolled_back(a, dict(a, unbound="N"), "rolled_back")[0])
        self.assertFalse(h.judge_rolled_back(a, dict(a), "failed")[0])

    def test_no_rollback_available_must_not_be_reported_as_one(self):
        a = h.parse_inventory(INV_A)
        self.assertFalse(h.judge_not_rolled_back("rolled_back", True, a, dict(a, unbound="N"))[0])
        self.assertFalse(h.judge_not_rolled_back("failed", True, a, dict(a, unbound="N"))[0])
        self.assertTrue(h.judge_not_rolled_back("config_restored_package_kept", False, a, dict(a, unbound="N"))[0])
        self.assertTrue(h.judge_not_rolled_back("failed", False, a, dict(a, unbound="N"))[0])


HIST = """Start-Date: 2026-12-20  12:00:00
Commandline: apt-get -o DPkg::Lock::Timeout=120 -o Dpkg::Options::=--force-confold install -y --only-upgrade --no-remove --no-install-recommends unbound=1 unbound-anchor=1
End-Date: 2026-12-20  12:00:05

Start-Date: 2026-12-20  12:10:00
Commandline: apt-get -o DPkg::Lock::Timeout=120 install -y --allow-downgrades --no-remove --no-install-recommends /x/unbound_0_amd64.deb
End-Date: 2026-12-20  12:10:05

Start-Date: 2026-12-20  12:20:00
Commandline: apt-get -o DPkg::Lock::Timeout=120 remove -y --no-install-recommends unbound unbound-anchor
End-Date: 2026-12-20  12:20:05
"""


class History(unittest.TestCase):
    def test_the_products_transactions_pass(self):
        self.assertEqual(h.judge_history(HIST, []), (True, []))

    def test_verbs_are_read_past_options(self):
        self.assertEqual(h.verb_of("apt-get -o A=b -o C=d install -y x"), "install")
        self.assertEqual(h.verb_of("apt-get -qq remove x"), "remove")

    def test_forbidden_transactions_are_found(self):
        for c in ("apt-get upgrade -y", "apt-get dist-upgrade", "apt-get autoremove -y", "apt-get purge unbound", "apt-get remove --purge unbound",
                  "apt-get install -y unbound", "apt-get install -y --only-upgrade unbound"):
            ok, bad = h.judge_history("Commandline: " + c + "\n", [])
            self.assertFalse(ok, c)

    def test_a_fixture_is_recognised_by_its_marker_only(self):
        self.assertTrue(h.judge_history("Commandline: apt-get install -y dpkg-dev\n", ["install -y dpkg-dev"])[0])
        self.assertFalse(h.judge_history("Commandline: apt-get install -y something-else\n", ["install -y dpkg-dev"])[0])


CONTROL = """Package: unbound
Version: 1.19.2-1ubuntu3.3
Depends: libc6 (>= 2.38), libunbound8 (= 1.19.2-1ubuntu3.3),
 unbound-anchor (= 1.19.2-1ubuntu3.3), adduser
Description: validating DNS resolver
 Version: is not a field here (1.19.2-1ubuntu3.3)
"""


class Repo(unittest.TestCase):
    def test_version_and_exact_dependencies_follow(self):
        new = h.tagged("1.19.2-1ubuntu3.3", "1")
        out = h.rewrite_control(CONTROL, {"1.19.2-1ubuntu3.3": new}, new, "unbound")
        self.assertIn("Version: " + new, out)
        self.assertEqual(out.count(f"(= {new})"), 2)
        self.assertNotIn("(= 1.19.2-1ubuntu3.3)", out)
        self.assertIn(" Version: is not a field here (1.19.2-1ubuntu3.3)", out)   # prose in a description is left alone
        self.assertIn("(>= 2.38)", out)

    def test_an_extra_dependency_is_added_once(self):
        out = h.rewrite_control(CONTROL, {}, "9", "unbound", ["c7-extra-package"])
        self.assertEqual(out.count("c7-extra-package"), 1)
        self.assertIn("Depends: c7-extra-package, libc6 (>= 2.38), libunbound8", out)
        self.assertNotIn(",,", out)

    def test_the_tag_sorts_after_the_real_version(self):
        self.assertTrue(h.tagged("1.19.2-1ubuntu3.3", "1").startswith("1.19.2-1ubuntu3.3+"))

    def test_the_injected_scripts_are_the_real_failure_modes(self):
        self.assertIn("exit 1", h.injected_script("fail"))
        self.assertIn("sleep", h.injected_script("slow"))
        with self.assertRaises(ValueError):
            h.injected_script("nothing")


class Waiting(unittest.TestCase):
    class FakeClock(h.Clock):
        def __init__(self):
            self.t = 0.0

        def now(self):
            return self.t

        def sleep(self, s):
            self.t += s

    def test_an_operation_without_outcome_times_out_with_none(self):
        c = self.FakeClock()
        self.assertIsNone(h.wait_outcome(lambda: {"outcome": ""}, 30, c))

    def test_an_outcome_that_arrives_late_is_found(self):
        c = self.FakeClock()
        self.assertEqual(h.wait_outcome(lambda: {"outcome": "done"} if c.t > 10 else {"outcome": ""}, 60, c)["outcome"], "done")

    def test_an_unreadable_record_is_not_an_outcome(self):
        c = self.FakeClock()
        self.assertIsNone(h.wait_outcome(lambda: None, 10, c))

    def test_policy_differences(self):
        self.assertEqual(h.never_touched({"a": "1", "b": "2"}, {"a": "1", "b": "3", "c": "4"}), ["b", "c"])

    def test_a_claim_is_printed_only_when_it_passed(self):
        out = []
        r = h.Report(out.append)
        h.claim(r, False, "x", "it worked")
        h.claim(r, True, "y", "it did work")
        self.assertTrue(out[0].startswith("NOT DEMONSTRATED x"))
        self.assertTrue(out[1].startswith("EVIDENCE y"))


if __name__ == "__main__":
    unittest.main()
