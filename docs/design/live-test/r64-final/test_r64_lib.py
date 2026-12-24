#!/usr/bin/env python3
"""Self-tests of the R6.4 acceptance harness: standard library only, no lab, no network but loopback. They run in CI and before every real run."""
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import r64_lib as lib  # noqa: E402

RUN, LAB, NET = ((HERE / n).read_text() for n in ("r64_run.py", "lab.sh", "labnet.py"))
FLOW, PLAN = ((HERE / n).read_text() for n in ("r64-acceptance-once.workflow.yml.txt", "ACCEPTANCE-PLAN.md"))


def ledger():
    return lib.Ledger(Path(tempfile.mkdtemp()) / "l.json")


def make_cert(d, name, ca=None):
    """A CA or a leaf made with the openssl program, so that the harness needs no Python package here."""
    ext = d / f"{name}.ext"
    ext.write_text("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\nsubjectKeyIdentifier=hash\n" if ca is None else f"subjectAltName=DNS:{name}\nbasicConstraints=critical,CA:FALSE\nauthorityKeyIdentifier=keyid\n")
    run = lambda *a: subprocess.run(["openssl", *a], cwd=d, check=True, capture_output=True)  # noqa: E731
    run("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={name}")
    run("x509", "-req", "-in", f"{name}.csr", "-days", "2", "-extfile", str(ext), "-out", f"{name}.pem", *(["-signkey", f"{name}.key"] if ca is None else ["-CA", f"{ca}.pem", "-CAkey", f"{ca}.key", "-CAcreateserial"]))


class Results(unittest.TestCase):
    def test_a_requirement_nobody_checked_is_never_a_pass(self):
        led = ledger()
        self.assertEqual(led.verdict(True)[0][:10], "INCOMPLETE")
        for r in lib.REQUIREMENTS:
            led.check(r, True, "x")
        self.assertEqual(led.verdict(True)[0], "PASSED")
        self.assertEqual(led.verdict(False)[0], "FAILED")          # a phase did not end
        led.check("reboot", False, "x")
        led.check("reboot", True, "again")                         # a later success does not repair a failure
        self.assertEqual((led.state("reboot"), led.verdict(True)[0]), ("FAIL", "FAILED"))

    def test_without_ipv6_the_run_is_incomplete_and_names_what_is_missing(self):
        led = ledger()
        for r in lib.REQUIREMENTS:
            if r not in lib.IPV6_ONLY:
                led.check(r, True, "x")
        v = led.verdict(True)[0]
        self.assertTrue(v.startswith("INCOMPLETE") and "client-dot-ipv6" in v and "unbound-dot-ipv6" in v)

    def test_an_unknown_requirement_is_an_error_and_results_survive_a_restart(self):
        led = ledger()
        with self.assertRaises(KeyError):
            led.check("typo", True, "x")
        led.check("rollback", False, "x")
        self.assertEqual(lib.Ledger(led.path).state("rollback"), "FAIL")

    def test_every_requirement_is_checked_somewhere_and_every_check_names_one(self):
        used = set(re.findall(r'L\.check\(f?"([a-z0-9-]+)', RUN)) | set(re.findall(r'also="([a-z-]+)"', RUN))
        used |= {f"{p}{f}" for p in ("client-dot-", "unbound-dot-") for f in ("ipv4", "ipv6") if f'L.check(f"{p}{{f}}"' in RUN}
        used -= {"client-dot-", "unbound-dot-"}
        self.assertEqual(used, set(lib.REQUIREMENTS))
        for r in lib.REQUIREMENTS:
            self.assertIn(f"`{r}`", PLAN)


class Dns(unittest.TestCase):
    def test_answers_are_read(self):
        q = lib.query("signed.lab")
        m = struct.pack(">HHHHHH", 0x1234, 0x8180 | 0x20, 1, 2, 0, 0) + q[12:] + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 80]) \
            + b"\xc0\x0c" + struct.pack(">HHIH", 28, 1, 60, 16) + socket.inet_pton(socket.AF_INET6, "2001:db8::1")
        self.assertEqual(lib.answer(m), {"id": 0x1234, "rcode": 0, "ad": True, "answers": ["192.0.2.80", "2001:db8::1"]})
        self.assertEqual(lib.answer(struct.pack(">HHHHHH", 1, 0x8182, 1, 0, 0, 0) + q[12:])["rcode"], 2)

    def test_the_client_verifies_the_chain_and_the_name(self):
        d = Path(tempfile.mkdtemp())
        make_cert(d, "ca")
        make_cert(d, "other")
        make_cert(d, "dns.lab.invalid", "ca")
        srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv.load_cert_chain(d / "dns.lab.invalid.pem", d / "dns.lab.invalid.key")
        s = socket.create_server(("127.0.0.1", 0))

        def serve():
            for _ in range(3):
                c, _a = s.accept()
                try:
                    with srv.wrap_socket(c, server_side=True) as t:
                        n = struct.unpack(">H", t.recv(2))[0]
                        q = t.recv(n)
                        r = q[:2] + b"\x81\x80" + q[4:6] + b"\0\1\0\0\0\0" + q[12:] + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 80])
                        t.sendall(struct.pack(">H", len(r)) + r)
                except OSError:
                    pass
        threading.Thread(target=serve, daemon=True).start()
        port = s.getsockname()[1]
        r = lib.dot("127.0.0.1", "dns.lab.invalid", str(d / "ca.pem"), "signed.lab", port)
        self.assertEqual((r["leaf"], r["answers"], r["family"]), (lib.fingerprint((d / "dns.lab.invalid.pem").read_text()), ["192.0.2.80"], "ipv4"))
        for name, ca in (("dns.elsewhere.invalid", "ca.pem"), ("dns.lab.invalid", "other.pem")):
            with self.assertRaises(ssl.SSLCertVerificationError):
                lib.dot("127.0.0.1", name, str(d / ca), "signed.lab", port)
        s.close()


class SecretScan(unittest.TestCase):
    def test_secrets_are_found_named_and_never_printed(self):
        s = lib.Secrets(Path(tempfile.mkdtemp()) / "s.json")
        body = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg" + "x" * 16
        pem = f"-----BEGIN PRIVATE KEY-----\n{body}\nshort\n-----END PRIVATE KEY-----\n"
        s.add("import token", "tok-" + "a" * 40)
        s.add("certificate key", pem)
        self.assertEqual(s.find("a log", "x " + body), ["certificate key in a log"])
        self.assertEqual(s.find("a log", b"tok-" + b"a" * 40), ["import token in a log"])
        self.assertEqual(s.find("a log", pem), ["a private key block in a log", "certificate key in a log"])
        self.assertEqual(s.find("a log", "-----BEGIN CERTIFICATE-----"), [])
        for text in (pem, "Bearer tok-" + "a" * 40, "-----BEGIN EC PRIVATE KEY-----\ncut"):
            r = s.redact(text)
            self.assertFalse(body in r or "a" * 40 in r or "BEGIN PRIVATE" in r or "cut" in r)
        self.assertEqual(oct(s.path.stat().st_mode & 0o777), "0o600")


class Safety(unittest.TestCase):
    def test_nothing_runs_without_saying_that_the_host_is_thrown_away(self):
        env = {k: v for k, v in os.environ.items() if k != "AA_THROWAWAY"}
        with tempfile.TemporaryDirectory() as d:
            r = subprocess.run([sys.executable, str(HERE / "r64_run.py")], env={**env, "AA_LAB": d, "PYTHONDONTWRITEBYTECODE": "1"}, capture_output=True, text=True)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn("REFUSED", r.stdout)
            r = subprocess.run(["bash", str(HERE / "lab.sh"), "up"], env={**env, "AA_LAB": d}, capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)

    def test_no_firewall_command_and_no_real_name_or_address(self):
        for name, text in (("lab.sh", LAB), ("r64_run.py", RUN), ("labnet.py", NET), ("the workflow", FLOW)):
            self.assertFalse(re.search(r"(?<!nf-call-)\b(iptables|ip6tables|nft|ufw|firewall-cmd|ebtables)\b", text), name)
            self.assertFalse(re.search(r"fournine\.(cloud|ltd)|10\.4\.\d|192\.168\.\d", text), name)
            self.assertFalse(re.search(r"verify=False|CERT_NONE|check_hostname *= *False|curl [^\n]*(-k\b|--insecure)", text), name)

    def test_the_lab_name_and_address_agree_with_the_lab_zone(self):
        names = re.search(r"GOOD = \((.*?)\)", NET).group(1).replace('"', "").split(", ")
        mark, a = re.search(r'MARK, MARK_A = "([^"]+)", \["([^"]+)"\]', RUN).groups()
        self.assertEqual(a, f"192.0.2.{77 + names.index(mark + '.')}")

    def test_images_are_named_by_digest(self):
        good = "ghcr.io/westridaz/aa@sha256:" + "a" * 64
        self.assertTrue(lib.pinned(good))
        for bad in ("ghcr.io/westridaz/aa:latest", good[:-1], "", good + " ", "x@sha256:" + "G" * 64):
            self.assertFalse(lib.pinned(bad))

    def test_the_workflow_is_not_active_and_asks_for_the_approval_sentence(self):
        root = HERE.parents[3]
        self.assertFalse(list((root / ".github/workflows").glob("*r64*")))
        self.assertIn("workflow_dispatch:", FLOW)
        self.assertNotRegex(FLOW, r"(?m)^  (push|schedule|pull_request|workflow_run):")
        sentence = re.search(r'APPROVAL: "([^"]+)"', FLOW).group(1)
        self.assertIn(sentence, PLAN)
        self.assertIn('[ "$GIVEN" = "$APPROVAL" ]', FLOW)
        self.assertNotIn("${{ inputs.", FLOW.split("run: |", 1)[1])        # inputs reach a script only through the environment

    def test_the_phases_in_the_plan_are_the_phases_that_run(self):
        phases = re.search(r"PHASES = \[(.*?)\]", RUN).group(1).split(", ")
        self.assertEqual(phases, re.findall(r"(?m)^\| \d+ \| `(\w+)`", PLAN))
        self.assertTrue(json.dumps(phases))


if __name__ == "__main__":
    unittest.main()
