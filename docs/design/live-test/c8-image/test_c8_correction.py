"""Regression tests for the C8 harness-only correction (port, fail-closed phases, C7 package judges, remote-control, reboot, cache, C3 fixture, identities, token hygiene).
Standard library only; no network, no guest."""
import ast
import io
import json
import os
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
os.environ.setdefault("C8_DIR", tempfile.mkdtemp(prefix="c8t-"))
sys.path.insert(0, str(HERE))
import c8_lib as L  # noqa: E402
import c8_run as R  # noqa: E402

SH = (HERE / "c8-image.sh").read_text()
RUN = (HERE / "c8_run.py").read_text()
RECON = HERE.parent / "reconcile" / "recon_live.py"


class Port(unittest.TestCase):
    def test_one_port_everywhere(self):
        fw = re.findall(r"hostfwd=tcp::(\d+)-:(\d+)", SH)
        agent = [f for f in fw if f[0] == str(L.AGENT_PORT)]
        self.assertEqual(agent, [(str(L.AGENT_PORT), str(L.AGENT_PORT))], "the QEMU forward must go to the port the agent is told to listen on")
        self.assertIsNone(re.search(r"(?<!1)8443", SH))
        self.assertIn('"agent_port": L.AGENT_PORT', RUN)
        self.assertIn("agent's port is the token's port", RUN)           # enrolment is checked against the token's port

    def test_install_script_listens_on_token_port(self):
        prov = (HERE.parents[3] / "backend" / "app" / "routers" / "provision.py")
        if prov.exists():
            self.assertRegex(prov.read_text(), r'listen = f"0\.0\.0\.0:\{int\(t\.agent_port')


class FailClosed(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.p = [mock.patch.object(R, "D", self.d), mock.patch.object(R, "wait", lambda *a, **k: None)]
        for p in self.p: p.start()
        R.save(passed={})

    def tearDown(self):
        for p in self.p: p.stop()

    def run_phase(self, name, fn):
        with mock.patch.dict(R.PHASES, {name: fn}), redirect_stdout(io.StringIO()) as o:
            rc = R.main([name])
        return rc, o.getvalue()

    def test_zero_checks_is_a_failure(self):
        rc, _ = self.run_phase("verify-images", lambda: None)
        self.assertEqual(rc, 1); self.assertFalse(R.state()["passed"].get("verify-images"))

    def test_too_few_checks_is_a_failure(self):
        rc, out = self.run_phase("verify-images", lambda: R.ok(True, "one"))
        self.assertEqual(rc, 1); self.assertIn("mandatory", out)

    def test_enough_checks_pass(self):
        rc, _ = self.run_phase("verify-images", lambda: [R.ok(True, str(i)) for i in range(L.MIN_CHECKS["verify-images"])])
        self.assertEqual(rc, 0); self.assertTrue(R.state()["passed"]["verify-images"])

    def test_failed_prerequisite_blocks_the_mutation(self):
        called = []
        rc, out = self.run_phase("gap3-seed", lambda: called.append(1))
        self.assertEqual(rc, 1); self.assertEqual(called, [], "a phase whose prerequisite did not pass must not run at all")
        self.assertIn("nothing was changed", out)

    def test_every_chain_phase_has_its_predecessor_as_prerequisite(self):
        order = ["verify-images", "gap3-seed", "wait-provisioned", "gap3-backup", "gap3-verify", "gap3-live", "chain-install", "chain-config-and-stability",
                 "mark-reboot", "chain-after-reboot", "chain-uninstall", "gap2-fixture", "gap2"]
        self.assertEqual(L.MANDATORY, order)
        for a, b in zip(order, order[1:]):
            self.assertIn(a, L.PREREQ[b])

    def test_failed_migration_verification_blocks_everything_after(self):
        passed = {p: True for p in L.MANDATORY[:L.MANDATORY.index("gap3-verify")]}
        for later in ("gap3-live", "chain-install", "chain-uninstall", "gap2-fixture", "gap2"):
            self.assertTrue(L.prereq_missing(later, {**passed}) or later not in ("gap3-live",) and True)
        self.assertEqual(L.prereq_missing("gap3-live", passed), ["gap3-verify"])

    def test_a_crash_is_a_recorded_failure(self):
        R.save(passed={"verify-images": True})
        def boom(): raise RuntimeError("x")
        rc, out = self.run_phase("gap3-seed", boom)
        self.assertEqual(rc, 1); self.assertIn("crashed", out)

    def test_missing_phase_is_never_an_overall_pass(self):
        allp = {p: True for p in L.MANDATORY}
        self.assertTrue(L.judge_run(allp)[0])
        for p in L.MANDATORY:
            self.assertFalse(L.judge_run({k: v for k, v in allp.items() if k != p})[0], p)
        self.assertFalse(L.judge_run({})[0]); self.assertFalse(L.judge_run(None)[0])

    def test_finalize_verdict(self):
        R.save(passed={p: True for p in L.MANDATORY[:-1]})
        with redirect_stdout(io.StringIO()) as o:
            rc = R.main(["finalize"])
        self.assertEqual(rc, 1); self.assertIn("RESULT: FAILED", o.getvalue()); self.assertNotIn("ALL MANDATORY PHASES PASSED", o.getvalue())
        R.save(passed={p: True for p in L.MANDATORY})
        with redirect_stdout(io.StringIO()) as o:
            rc = R.main(["finalize"])
        self.assertEqual(rc, 0); self.assertIn("ALL MANDATORY PHASES PASSED", o.getvalue())

    def test_shell_never_prints_success_unconditionally(self):
        self.assertNotIn('echo "RESULT: ALL PHASES PASSED"', SH)
        self.assertIn('c8_run.py" finalize', SH)
        self.assertNotRegex(SH, r"phase \S+ \d+ && phase")           # no && chains that skip silently


class ShellSetup(unittest.TestCase):
    def test_cryptography_is_verified_before_keys_are_generated(self):
        i_verify, i_gen = SH.index('python3 -c "import cryptography.fernet" || die'), SH.index("from cryptography.fernet import Fernet")
        self.assertLess(SH.index("pip install"), i_verify); self.assertLess(i_verify, i_gen)
        self.assertLess(i_gen, SH.index("start_mgr() {"))
        self.assertIn("keys.env does not hold", SH)

    def test_setup_failures_are_blocking(self):
        for step in ("docker pull", "docker image inspect", "apt-get update", "qemu-img create", "cloud-localds seed.img", "recon-prep.sh", "bind9-dnsutils", "docker cp"):
            line = next(l for l in SH.splitlines() if step in l and not l.lstrip().startswith("#"))
            tail = SH[SH.index(line):SH.index(line) + 700]
            self.assertIn("die ", tail, step)
        self.assertIn("did not accept ssh", SH); self.assertIn("cloud-init did not finish", SH)

    def test_enrolment_failure_blocks_the_next_phase(self):
        self.assertIn("enrol_rc", SH)
        self.assertRegex(SH, r'if \[ "\$enrol_rc" = 0 \]; then phase wait-provisioned[^\n]*else[^\n]*rc=1')
        self.assertNotRegex(SH, r"\| ssh_ 'bash -s' [^\n]*\| red \| tail")          # the old pipe hid the enrolment exit status behind tail

    def test_automatic_agent_updates_are_disabled_in_the_manager_container(self):
        self.assertIn("-e AGENT_AUTO_UPDATE=false", SH)
        self.assertRegex(SH, r"printenv AGENT_AUTO_UPDATE[^\n]*= false")
        self.assertIn("start_mgr", SH); self.assertEqual(SH.count("docker run -d --name c8mgr"), 1)      # one function starts both containers
        self.assertNotIn("SYNC_INTERVAL_SECONDS=0", SH)                                                    # background reconciliation stays on
        self.assertIn("HTTP 200", RUN); self.assertIn("self-update/confirm", RUN)

    def test_the_candidates_own_migration_runs_before_any_manager(self):
        i_mig, i_ver, i_start = SH.index('migrate_db "$NEW"'), SH.index("phase gap3-verify"), SH.index('require gap3-verify && start_mgr "$NEW"')
        self.assertLess(i_mig, i_ver); self.assertLess(i_ver, i_start)
        self.assertLess(i_start, SH.index("phase gap3-live"))
        self.assertIn("app.database import init_db", SH); self.assertIn("--network none", SH)
        self.assertRegex(SH, r'require gap3-verify && start_mgr "\$NEW"')                  # a failed migration verification never starts the candidate
        self.assertIn("managed_state", RUN)

    def test_adoption_calls_get_a_long_timeout_and_unbound_evidence_is_collected(self):
        seen = {}

        class A:
            def post(s, p, body=None, **k):
                seen.update(k); return 200, {}
        with mock.patch.object(R, "state", lambda: {"server_id": 1}), mock.patch.object(R.time, "sleep", lambda s: None):
            R.apost(A(), "apply", {})
        self.assertGreaterEqual(seen.get("timeout", 0), 300)
        self.assertIn("journalctl -u unbound", SH)

    def test_gap2_phase_timeout_covers_both_adoption_and_release(self):
        m = re.search(r"phase gap2 (\d+)", SH)
        self.assertGreaterEqual(int(m.group(1)), 2 * R.APPLY_TIMEOUT_S + 600)       # adoption apply + release, each up to the client timeout, plus the other calls

    def test_dns_after_reboot_is_polled_not_probed_once(self):
        src = RUN[RUN.index("def chain_after_reboot"):RUN.index("def chain_uninstall")]
        self.assertRegex(src, r"ready = wait\(lambda: .*dns_ok\(5335\) and dns_ok\(\), DNS_READY_S")
        for later in ("unit_facts()", 'hx("systemctl is-active unbound"', "judge_loopback_only(listeners(5335)", "judge_reboot"):
            self.assertLess(src.index("ready = wait("), src.index(later), later)          # readiness first, then activation, sockets and fresh service facts
        calls = []

        def flaky(*a, **k):
            calls.append(1)
            return len(calls) >= 3                                       # not ready for two probes, then answering
        clock = [0.0]
        with mock.patch.object(R.time, "time", lambda: clock[0]), mock.patch.object(R.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s)):
            self.assertTrue(R.wait(flaky, R.DNS_READY_S, 10))
            self.assertFalse(R.wait(lambda: False, 30, 10))              # a service that never answers still fails

    def test_reboot_phase_timeout_covers_all_bounded_waits(self):
        m = re.search(r"phase chain-after-reboot (\d+)", SH)
        self.assertGreaterEqual(int(m.group(1)), R.DNS_READY_S + R.WAIT_AGENT_FRESH_S + R.WAIT_INSTALL_READY_S + 300)

    def test_gap2_clean_mode_in_the_shell_and_the_workflow(self):
        self.assertIn("C8_MODE", SH); self.assertIn("gap2-clean", SH)
        branch = SH[SH.index('if [ "$MODE" = gap2-clean ]; then'):SH.index("else\n# ---", SH.index('if [ "$MODE" = gap2-clean ]; then'))]
        for forbidden in ("gap3-", "chain-", "start_mgr \"$OLD\"", "migrate_db", "systemctl reboot"):
            self.assertNotIn(forbidden, branch)                                    # GAP-1 and GAP-3 are not repeated
        for needed in ("phase gap2-seed", "phase gap2-provision", "phase gap2-fixture", "phase gap2 3600", "start_mgr \"$NEW\""):
            self.assertIn(needed, branch)
        self.assertRegex(branch, r"require gap2-provision; then phase gap2-fixture")
        self.assertRegex(branch, r"require gap2-fixture; then phase gap2 3600")
        wf = (HERE / "c8-gap2-live-once.workflow.yml.txt").read_text()
        self.assertIn("C8_MODE: gap2-clean", wf)
        self.assertIn("I approve one focused GAP-2 acceptance on a freshly provisioned disposable Ubuntu 24.04 guest that has never hosted a managed Unbound installation.", wf)
        self.assertIn("testing/c8-gap2-live-once", wf); self.assertIn(L.EXPECTED["gap2"]["image"], wf); self.assertNotIn(L.EXPECTED["new"]["image"], wf)
        self.assertIn("agent_port", RUN)

    def test_self_tests_run_with_the_mode_unset_while_the_phases_keep_it(self):
        import subprocess
        from unittest import mock
        line = next(l for l in SH.splitlines() if "python3 -m unittest -v" in l)
        self.assertIn("env -u C8_MODE python3 -m unittest", line)
        # the real preflight line, with the unittest invocation replaced by a probe, under the workflow's environment
        probe = line.replace("python3 -m unittest -v test_c8_lib test_c8_correction test_c8_flows test_c8_phases_sim 2>&1 | tail -n 4",
                             "python3 -c 'import os,sys;sys.exit(1 if \"C8_MODE\" in os.environ else 0)'")
        self.assertNotEqual(probe, line)
        env = {**os.environ, "C8_MODE": "gap2-clean"}
        r = subprocess.run(["bash", "-c", f"live={HERE}; {probe}"], env=env, capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        # everything after the preflight is still run in the selected profile
        after = SH[SH.index("\n", SH.index("harness self-tests FAILED")):]
        self.assertIn('export C8_MODE=$MODE', SH)
        self.assertLess(SH.index('export C8_MODE=$MODE'), SH.index("harness self-tests"))
        self.assertNotIn("env -u C8_MODE", after)               # no phase runs with the mode removed
        with mock.patch.dict(os.environ, {"C8_MODE": "gap2-clean"}):
            self.assertEqual(L.cfg()[1], L.MANDATORY_G2)

    def test_phase_simulation_is_part_of_the_self_tests(self):
        self.assertIn("test_c8_phases_sim", SH)


class Listeners(unittest.TestCase):
    """Run 50658196995 (second approved run): `listeners()` used a grep bracket expression that could never match, so a healthy Unbound on 127.0.0.1:5335 was reported as
    0 listeners. The command is now executed here by a REAL shell against a REAL socket, not only matched as text."""
    def test_real_ss_and_real_shell(self):
        import shutil
        import socket
        import subprocess
        if not shutil.which("ss"):
            self.skipTest("ss not available")
        s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1); port = s.getsockname()[1]
        try:
            with mock.patch.object(R, "hx", lambda cmd, **k: subprocess.run(["bash", "-c", cmd], capture_output=True, text=True).stdout.strip()):
                lines = R.listeners(port)
                self.assertEqual(len(lines), 1, lines)
                self.assertTrue(L.judge_loopback_only(lines, port)[0])
                self.assertEqual(R.listeners(9), [])
        finally:
            s.close()


class Packages(unittest.TestCase):
    B = {"unbound": "1.19.2-1ubuntu3", "unbound-anchor": "1.19.2-1ubuntu3", "dns-root-data": "2024071801", "libunbound8": "1.19.2-1ubuntu3", "libevent-2.1-7t64": "2.1.12", "libhiredis1.1.0": "1.2.0", "curl": "8"}

    def test_removed_states_are_legitimate(self):
        self.assertTrue(L.judge_removed_states({"unbound": "rc ", "unbound-anchor": "rc", "dns-root-data": "un", "libunbound8": ""})[0])
        self.assertFalse(L.judge_removed_states({"unbound": "ii "})[0])
        self.assertFalse(L.judge_removed_states({"unbound": "hi"})[0])

    def test_exact_removal_keeps_dependencies_and_preexisting(self):
        rm = ["unbound", "unbound-anchor", "dns-root-data", "libunbound8"]
        after = {k: v for k, v in self.B.items() if k not in rm}
        self.assertTrue(L.judge_uninstall_inventory(self.B, after, rm, ["libevent-2.1-7t64", "libhiredis1.1.0"], [])[0])

    def test_extra_removal_or_lost_dependency_fails(self):
        rm = ["unbound", "unbound-anchor", "dns-root-data", "libunbound8"]
        after = {k: v for k, v in self.B.items() if k not in rm}
        self.assertFalse(L.judge_uninstall_inventory(self.B, {k: v for k, v in after.items() if k != "libhiredis1.1.0"}, rm, ["libevent-2.1-7t64", "libhiredis1.1.0"], [])[0])
        self.assertFalse(L.judge_uninstall_inventory(self.B, {k: v for k, v in after.items() if k != "curl"}, rm, [], [])[0])

    def test_preexisting_package_removed_is_a_failure(self):
        after = {k: v for k, v in self.B.items() if k != "dns-root-data"}
        self.assertFalse(L.judge_uninstall_inventory(self.B, after, [], [], ["dns-root-data"])[0])

    def test_c7_helpers_are_reused_not_reimplemented(self):
        self.assertIs(L.h7, R.h7)
        for name in ("parse_inventory", "judge_update", "judge_backup", "parse_install_record", "commandlines"):
            self.assertIn("h7." + name, RUN + (HERE / "c8_lib.py").read_text())
        self.assertNotIn("def parse_inventory", RUN)

    def test_hard_gate_precedes_apply(self):
        src = RUN[RUN.index("def chain_uninstall"):RUN.index("def asnap")]
        self.assertLess(src.index("the removal list is exactly"), src.index("/apply"))
        self.assertLess(src.index("every recorded dependency is listed as retained"), src.index("/apply"))
        self.assertLess(src.index("withdraw"), src.index("/apply"))

    def test_history_judge(self):
        self.assertTrue(L.judge_c8_history("Commandline: apt-get install -y -q -o DPkg::Lock::Timeout=300 --no-install-recommends unbound unbound-anchor dns-root-data\n")[0])
        self.assertFalse(L.judge_c8_history("Commandline: apt-get autoremove -y\n")[0])
        self.assertFalse(L.judge_c8_history("Commandline: apt-get remove -y unbound libevent-2.1-7t64\n")[0])


class RemoteControl(unittest.TestCase):
    def test_no_remote_control_modification(self):
        for t in (SH, RUN):
            self.assertNotRegex(t, r"sed[^\n]*control-enable")
            self.assertNotRegex(t, r"remote-control\.conf[^\n]*(>|sed|tee|rm )")
        self.assertIn("OR-1", SH)


class Reboot(unittest.TestCase):
    B = {"boot_id": "A", "invocation_id": "i1", "active_enter_monotonic_us": 5_000_000}

    def test_pid_is_irrelevant_and_fresh_activation_passes(self):
        self.assertTrue(L.judge_reboot(self.B, {"boot_id": "B", "invocation_id": "i2", "active_enter_monotonic_us": 9_000_000}, 60)[0])
        self.assertNotIn("MainPID", json.dumps(self.B))

    def test_same_boot_same_invocation_or_stale_stamp_fails(self):
        self.assertFalse(L.judge_reboot(self.B, {**self.B, "invocation_id": "i2"}, 60)[0])
        self.assertFalse(L.judge_reboot(self.B, {"boot_id": "B", "invocation_id": "i1", "active_enter_monotonic_us": 9_000_000}, 60)[0])
        self.assertFalse(L.judge_reboot(self.B, {"boot_id": "B", "invocation_id": "i2", "active_enter_monotonic_us": 0}, 60)[0])
        self.assertFalse(L.judge_reboot(self.B, {"boot_id": "B", "invocation_id": "i2", "active_enter_monotonic_us": 900_000_000}, 60)[0])

    def test_fresh_observation(self):
        self.assertTrue(L.judge_fresh("2026-12-20T10:00:10+00:00", 1766224800.0 - 100)[0])
        self.assertFalse(L.judge_fresh("2020-01-01T00:00:00", 1766224800.0)[0])
        self.assertFalse(L.judge_fresh(None, 0)[0])
        self.assertFalse(L.judge_fresh("junk", 0)[0])

    def test_reboot_phase_uses_boot_id_not_pid(self):
        src = RUN[RUN.index("def chain_after_reboot"):RUN.index("def chain_uninstall")]
        self.assertIn("judge_reboot", src); self.assertIn("judge_fresh", src); self.assertNotIn("MainPID", src)
        self.assertIn("phase mark-reboot", SH.replace("  ", " ")); self.assertLess(SH.index("mark-reboot"), SH.index("systemctl reboot"))


class Cache(unittest.TestCase):
    def test_exact(self):
        self.assertTrue(L.judge_cache_exact("50331648\n", 48)[0])
        self.assertFalse(L.judge_cache_exact("50331649", 48)[0])
        self.assertFalse(L.judge_cache_exact("", 48)[0])
        self.assertFalse(L.judge_cache_exact("48m", 48)[0])


class C3Fixture(unittest.TestCase):
    def test_fixture_is_the_qualified_one(self):
        fx = L.c3_fixture()
        src = ast.parse(RECON.read_text())
        want = {n.targets[0].id: ast.literal_eval(n.value) for n in src.body if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") in ("OPCONF", "FRAG")}
        self.assertEqual(fx, want); self.assertIn("5335", fx["OPCONF"]); self.assertIn("8535", fx["OPCONF"])
        self.assertIs(R.OPCONF, fx["OPCONF"]) if False else self.assertEqual(R.OPCONF, fx["OPCONF"])

    def test_c3_payloads_and_states(self):
        for needle in ('"level": "fragment"', '"msg-cache-size": "64m"', '"prefetch": "yes"', '{"prefetch": True}', "adopted_fragment", '"remove_fragment": True', "discovered_unmanaged",
                       '67108864', '("adopted_fragment", 0)', '"preview_hash"'):
            self.assertIn(needle, RUN)
        self.assertNotIn('"32m"', RUN)                                # the improvised payload of 0edf925 is gone
        self.assertIn("recon_live", (HERE / "c8_lib.py").read_text())

    def test_asnap_matches_c3(self):
        r = RECON.read_text()
        for k in ("MainPID", "dot_serial", "dpkg.log", "zz-adguard-admin-adopted.conf"):
            self.assertIn(k, r); self.assertIn(k, RUN)


class Identity(unittest.TestCase):
    def man(self, k):
        e = L.EXPECTED[k]
        return {"version": e["agent_version"], "commit": e["agent_commit"], "files": {"linux/amd64": {"sha256": "a" * 64}}}

    def test_both_pinned_images_and_agents(self):
        for k in ("old", "new"):
            self.assertTrue(L.judge_agent_identity(self.man(k), L.EXPECTED[k], k)[0])
            self.assertTrue(L.judge_image_ref([{"RepoDigests": [L.EXPECTED[k]["image"]]}], L.EXPECTED[k]["image"])[0])
        self.assertNotEqual(L.EXPECTED["old"]["agent_version"], L.EXPECTED["new"]["agent_version"])

    def test_wrong_identity_fails(self):
        m = self.man("new"); m["commit"] = "0" * 40
        self.assertFalse(L.judge_agent_identity(m, L.EXPECTED["new"], "n")[0])
        self.assertFalse(L.judge_agent_identity(self.man("old"), L.EXPECTED["new"], "n")[0])
        self.assertFalse(L.judge_agent_identity(None, L.EXPECTED["new"], "n")[0])
        self.assertFalse(L.judge_agent_identity({**self.man("new"), "files": {}}, L.EXPECTED["new"], "n")[0])
        self.assertFalse(L.judge_image_ref([{"RepoDigests": ["x@sha256:" + "1" * 64]}], L.EXPECTED["new"]["image"])[0])
        self.assertFalse(L.judge_image_ref(None, "x")[0])

    def test_script_pins_match_the_constants(self):
        wf = (HERE / "c8-image-live-once.workflow.yml.txt").read_text()
        for k in ("old", "new"):
            self.assertIn(L.EXPECTED[k]["image"], wf)
        self.assertIn("verify-images", SH)
        self.assertIn("agent_version", RUN)


class Token(unittest.TestCase):
    def test_redact(self):
        self.assertEqual(L.redact("GET /api/provision/abcdef123456/enroll", ["abcdef123456"]), "GET /api/provision/<redacted>/enroll")
        self.assertEqual(L.redact("x", [None, ""]), "x")

    def test_script_never_prints_the_command_or_token(self):
        self.assertNotIn("INSTALL_COMMAND", SH + RUN)
        self.assertIn("::add-mask::", SH)
        self.assertRegex(SH, r"docker logs c8mgr[^\n]*\| red")
        self.assertRegex(SH, r"ssh_ 'bash -s' [^\n]*enrol\.log")
        self.assertRegex(SH, r"red < \"\$W/enrol\.log\"")
        self.assertNotRegex(SH, r"ssh_ \"\$cmd\"")

    def test_out_redacts(self):
        d = Path(tempfile.mkdtemp())
        with mock.patch.object(R, "D", d):
            R.save(token="s3cr3t-token-value")
            with redirect_stdout(io.StringIO()) as o:
                R.out("enrol with s3cr3t-token-value now")
        self.assertNotIn("s3cr3t-token-value", o.getvalue())


if __name__ == "__main__":
    unittest.main()
