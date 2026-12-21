"""Self-tests of the B5 diagnostic profile (C8_MODE=r63diag) and of the pure timeline analysis. Stdlib only."""
import os
import unittest

os.environ["C8_MODE"] = "r63diag"
import c8_lib as L  # noqa: E402
import c8_run as R  # noqa: E402


def series(pattern):
    """pattern: a string with one char per second: R = ready, C = configuring."""
    role, proxy, guest = [], [], []
    for i, ch in enumerate(pattern):
        t = 1000.0 + i
        st = "ready" if ch == "R" else "configuring"
        role.append({"t": t, "state": st, "message": "" if ch == "R" else "explicit binds note", "desired_hash": "d", "applied_hash": "d"})
        proxy.append({"t": t, "code": 401 if ch == "R" else 503})
        guest.append({"t": t, "direct": "200", "inv": "i1", "nrestarts": "0", "yaml": "y1", "ports": "p"})
    return role, proxy, guest


class Diag(unittest.TestCase):
    def test_profile_is_consistent(self):
        mins, mand, pre = L.cfg()
        self.assertEqual(set(mins), set(mand))
        for p in mand:
            self.assertIn(p, R.PHASES)
        for p, deps in pre.items():
            for d in deps:
                self.assertIn(d, mand)
        self.assertEqual(L.candidate()["image"], L.EXPECTED["r63"]["image"])

    def test_periodic_windows_are_found_and_503_sits_inside_them(self):
        role, proxy, guest = series(("R" * 28 + "CC") * 4)
        f = L.summarize_b5(role, proxy, guest, [])
        self.assertEqual(f["not_ready_windows"], 4)
        self.assertEqual(f["window_starts_gap_seconds"], [30.0, 30.0, 30.0])
        self.assertEqual(f["proxy_503_total"], 8)
        self.assertEqual(f["proxy_503_inside_windows"], 8)
        self.assertEqual(f["role_messages_outside_ready"], ["explicit binds note"])
        self.assertEqual((f["distinct_desired_hashes"], f["distinct_applied_hashes"], f["distinct_invocation_ids"], f["distinct_yaml_hashes"]), (1, 1, 1, 1))
        self.assertFalse(f["retry_ever_present"])

    def test_a_constant_non_ready_state_is_one_long_window(self):
        role, proxy, guest = series("R" * 5 + "C" * 60)
        f = L.summarize_b5(role, proxy, guest, [])
        self.assertEqual((f["not_ready_windows"], f["window_seconds"]), (1, [59.0]))

    def test_errors_and_retry_are_reported_not_hidden(self):
        role, proxy, guest = series("RRRR")
        role[2] = {"t": 1002.0, "err": "GET /v1/adguard failed"}
        role[3]["retry"] = {"blocked": True}
        f = L.summarize_b5(role, proxy, guest, [])
        self.assertEqual(f["role_states"].get("unreachable"), 1)
        self.assertTrue(f["retry_ever_present"])


if __name__ == "__main__":
    unittest.main()
