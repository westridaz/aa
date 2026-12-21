"""Self-tests of the R6.3 combined acceptance profile (C8_MODE=r63). They run before anything is touched. Stdlib only."""
import os
import unittest

os.environ["C8_MODE"] = "r63"
import c8_lib as L  # noqa: E402
import c8_run as R  # noqa: E402


class Profile(unittest.TestCase):
    def test_every_mandatory_phase_exists_and_has_a_floor(self):
        mins, mand, pre = L.cfg()
        self.assertEqual(L.cfg()[0], L.MIN_CHECKS_R)
        for p in mand:
            self.assertIn(p, R.PHASES, p)
            self.assertIn(p, mins, p)
            self.assertGreaterEqual(mins[p], 1)
        self.assertEqual(set(mand), set(mins))

    def test_prerequisites_are_mandatory_phases_and_order_is_acyclic(self):
        _, mand, pre = L.cfg()
        for p, deps in pre.items():
            self.assertIn(p, mand)
            for d in deps:
                self.assertIn(d, mand, f"{p} needs {d}")
        order, seen = [], set()

        def visit(p, stack=()):
            self.assertNotIn(p, stack, "cycle")
            if p in seen:
                return
            for d in pre.get(p, []):
                visit(d, stack + (p,))
            seen.add(p); order.append(p)
        for p in mand:
            visit(p)
        self.assertEqual(set(order), set(mand))

    def test_the_issue_every_requested_item_is_covered(self):
        mand = L.cfg()[1]
        for need in ("gap3-live", "c5-plain", "c5-after-reboot", "release-lock", "b5-fresh", "or1", "ipvs-gate", "b2-rollback", "b2-reboot", "chain-after-reboot", "gap3-verify"):
            self.assertIn(need, mand)
        # B2 can never run before the IPVS gate and nothing runs before the images are verified
        self.assertIn("ipvs-gate", L.PREREQ_R["gap2-provision"])
        self.assertEqual(L.PREREQ_R["gap3-seed"], ["verify-images"])

    def test_the_candidate_is_the_pinned_one(self):
        c = L.candidate()
        self.assertEqual(c["image"], "ghcr.io/westridaz/aa@sha256:54ce96ce31ec3e14095dccd7a74fdf7a630d52289dfc0e5634d9c16f31bcb2f8")
        self.assertEqual(c["agent_version"], "0.6.0-rc1-dev." + c["agent_tree"][:12])
        self.assertEqual(len(c["agent_commit"]), 40)
        self.assertNotEqual(c["image"], L.EXPECTED["old"]["image"])

    def test_default_profile_is_unchanged(self):
        os.environ.pop("C8_MODE")
        try:
            self.assertEqual(L.cfg()[0], L.MIN_CHECKS)
            self.assertEqual(L.candidate(), L.EXPECTED["new"])
        finally:
            os.environ["C8_MODE"] = "r63"

    def test_audit_parser_separates_the_agent_from_the_operator(self):
        raw = ('type=SYSCALL msg=audit(1.1:10): arch=c000003e syscall=59 success=yes auid=4294967295 uid=0 comm="unbound-control" exe="/usr/sbin/unbound-control" key="or1"\n'
               'type=EXECVE msg=audit(1.1:10): argc=2 a0="unbound-control" a1="list_forwards"\n----\n'
               'type=SYSCALL msg=audit(2.2:11): arch=c000003e syscall=59 success=yes auid=1000 uid=0 key="or1"\n'
               'type=EXECVE msg=audit(2.2:11): argc=4 a0="unbound-control" a1="forward_add" a2="runtime.example.test." a3="203.0.113.9"\n----\n'
               'type=SYSCALL msg=audit(3.3:12): arch=c000003e syscall=59 success=yes auid=4294967295 uid=0 key="or1"\n'
               'type=EXECVE msg=audit(3.3:12): argc=2 a0=756E626F756E642D636F6E74726F6C a1=737461747573\n')
        calls = R.parse_ctl_calls(raw)
        self.assertEqual(calls, [("4294967295", ["unbound-control", "list_forwards"]), ("1000", ["unbound-control", "forward_add", "runtime.example.test.", "203.0.113.9"]),
                                 ("4294967295", ["unbound-control", "status"])])
        self.assertEqual(R.parse_ctl_calls("<no matches>"), [])


if __name__ == "__main__":
    unittest.main()
