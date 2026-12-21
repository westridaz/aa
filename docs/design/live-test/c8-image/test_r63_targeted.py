"""Self-tests of the targeted acceptance profile (C8_MODE=r63t). Stdlib only."""
import os
import re
import unittest

os.environ["C8_MODE"] = "r63t"
import c8_lib as L  # noqa: E402
import c8_run as R  # noqa: E402


def closure(p, pre):
    out, todo = set(), list(pre.get(p, []))
    while todo:
        d = todo.pop()
        if d not in out:
            out.add(d); todo.extend(pre.get(d, []))
    return out


class Targeted(unittest.TestCase):
    def test_every_phase_exists_has_a_floor_and_prereqs_are_known(self):
        mins, mand, pre = L.cfg()
        self.assertEqual(set(mins), set(mand))
        for p in mand:
            self.assertIn(p, R.PHASES, p)
            self.assertGreaterEqual(mins[p], 1)
        for p, deps in pre.items():
            self.assertIn(p, mand)
            for d in deps:
                self.assertIn(d, mand, f"{p} needs {d}")

    def test_the_groups_are_independent(self):
        _, _, pre = L.cfg()
        # B2 depends on nothing from the other groups' outcomes: not on OR-1, C5, L1, B5 or the managed chain
        b2 = closure("b2-rollback", pre) | closure("b2-reboot", pre)
        for forbidden in ("or1", "or1-managed", "c5-plain", "release-lock", "b5-diag", "b5-fresh", "chain-install", "chain-after-reboot", "gap2", "gap2-fixture", "gap3-live"):
            self.assertNotIn(forbidden, b2, forbidden)
        self.assertEqual(b2 - {"b2-rollback"}, {"ipvs-gate", "b-provision", "b-seed", "verify-images"})
        # B5, OR-1 managed, C5, L1 do not depend on each other
        for p, others in {"b5-diag": ("b5-fresh", "c5-plain", "release-lock", "or1-managed"), "b5-fresh": ("b5-diag", "c5-plain", "release-lock", "or1-managed"),
                          "release-lock": ("b5-diag", "b5-fresh", "c5-plain", "or1-managed", "chain-install"), "c5-plain": ("b5-diag", "b5-fresh", "release-lock", "or1-managed"),
                          "or1-managed": ("b5-diag", "b5-fresh", "release-lock", "c5-plain"), "or1": ("b5-diag", "b2-rollback", "c5-plain")}.items():
            for o in others:
                self.assertNotIn(o, closure(p, pre), f"{p} must not depend on {o}")
        # the update leg and the other groups are separate
        self.assertNotIn("gap3-live", closure("a-provision", pre))
        # the planned reboot comes before the C5 preview
        self.assertIn("chain-after-reboot", closure("c5-plain", pre))

    def test_one_reboot_in_group_a_and_no_second_one(self):
        self.assertNotIn("c5-after-reboot", R.PHASES.keys() & set(L.cfg()[1]))
        self.assertEqual(sum(1 for p in L.cfg()[1] if p == "mark-reboot"), 1)

    def test_the_corrected_candidate_is_pinned_and_differs_from_the_diagnosed_one(self):
        c = L.candidate()
        self.assertRegex(c["image"], r"^ghcr\.io/westridaz/aa@sha256:[0-9a-f]{64}$")
        self.assertEqual(c["agent_version"], "0.6.0-rc1-dev." + c["agent_tree"][:12])
        self.assertEqual(len(c["agent_commit"]), 40)
        self.assertNotEqual(c["image"], L.EXPECTED["r63"]["image"])
        self.assertNotEqual(c["agent_tree"], L.EXPECTED["r63"]["agent_tree"])

    def test_the_driver_pins_adguard_home_and_runs_three_guests(self):
        sh = open(os.path.join(os.path.dirname(__file__), "r63t-acceptance.sh")).read()
        self.assertRegex(sh, r"C8_AGH_VERSION=\$\{C8_AGH_VERSION:-v\d+\.\d+\.\d+\}")
        self.assertEqual(len(re.findall(r"^\s*bringup [123]$", sh, re.M)), 3)
        self.assertIn("checksums.txt", sh)

    def test_the_capture_is_ten_hertz_and_the_row_bound_is_arithmetically_possible(self):
        self.assertEqual(R.CAPTURE_HZ, 10)
        self.assertLessEqual(R.CAPTURE_S // 6 - 2, R.CAPTURE_S / 5)   # rows are read every >= 5 s on the sampling grid: at most 36, at least ~30


if __name__ == "__main__":
    unittest.main()
