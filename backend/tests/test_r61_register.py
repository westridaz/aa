"""R6.1 (F-2): the finding register is explicit, per package, reviewed, and never a blanket waiver."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
REGISTER = ROOT / "docs" / "release" / "finding-register.json"
SCRIPT = ROOT / ".github" / "scripts" / "trivy_register.py"


def entries():
    return json.loads(REGISTER.read_text())["findings"]


def test_every_entry_is_specific_reviewed_and_never_a_blanket():
    seen = set()
    for e in entries():
        assert e["id"].startswith(("CVE-", "GHSA-")) and e["package"] and "*" not in e["id"] + e["package"]
        assert (e["id"], e["package"]) not in seen, "one entry per finding and package"
        seen.add((e["id"], e["package"]))
        assert e["applicability"] in ("limited", "not_applicable"), "anything else is a release blocker and has no entry"
        for k in ("rationale", "mitigation", "evidence", "reviewed", "installed", "fix_status"):
            assert e[k], f"{e['id']} {e['package']} lacks {k}"
        assert e["fix_status"].startswith("affected, no ") or "deferred" in e["fix_status"], "a fixable finding can never be registered"


def run(vulns, tmp_path):
    rep = tmp_path / "r.json"
    rep.write_text(json.dumps({"Results": [{"Target": "t", "Vulnerabilities": vulns}]}))
    return subprocess.run([sys.executable, str(SCRIPT), str(rep), str(REGISTER)], capture_output=True, text=True)


def finding(id_, pkg, **kw):
    return {"VulnerabilityID": id_, "PkgName": pkg, "InstalledVersion": "1", "Severity": "HIGH", "Title": "t", **kw}


def test_a_registered_unfixed_finding_passes_for_test_but_is_listed(tmp_path):
    e = entries()[0]
    r = run([finding(e["id"], e["package"])], tmp_path)
    assert r.returncode == 0 and "ACCEPTED FOR TEST ONLY: 1" in r.stdout and e["id"] in r.stdout


def test_an_unregistered_or_fixable_finding_fails(tmp_path):
    assert run([finding("CVE-2099-1", "libnew")], tmp_path).returncode == 1
    e = entries()[0]
    r = run([finding(e["id"], e["package"], FixedVersion="9")], tmp_path)
    assert r.returncode == 1 and "FIXABLE (fail): 1" in r.stdout, "a registered entry never excuses a finding that has a fix"
    assert run([finding(e["id"], "some-other-package")], tmp_path).returncode == 1, "no package-wide or id-wide waiver"
