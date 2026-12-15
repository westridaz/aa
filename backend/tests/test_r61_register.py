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


# ---- R6.2.4: CVE-2026-91094 (dpkg), conditional acceptance for isolated TEST qualification only ----------------

def _dpkg_entry():
    found = [e for e in entries() if e["id"] == "CVE-2026-91094" and e["package"] == "dpkg"]
    assert len(found) == 1, "exactly one reviewed entry for this finding"
    return found[0]


def test_cve_2026_91094_is_accepted_for_isolated_test_only_and_expires():
    import datetime

    e = _dpkg_entry()
    assert e["applicability"] == "limited" and e["installed"] == "1.22.22"
    assert "ISOLATED TEST" in e["reviewed"] and "NOT approved for production" in e["reviewed"]
    datetime.date.fromisoformat(e["expires"])                      # a real date
    assert e["expires"] > "2026-12-15", "the review must not already be expired"
    for word in ("fixed dpkg", "base image digest", "expiry"):
        assert word in e["reassess_when"], f"the reassessment trigger names: {word}"


def test_the_dpkg_finding_passes_for_test_but_a_fix_or_another_package_never_does(tmp_path):
    assert "ACCEPTED FOR TEST ONLY: 1" in run([finding("CVE-2026-91094", "dpkg")], tmp_path).stdout
    assert run([finding("CVE-2026-91094", "dpkg")], tmp_path).returncode == 0
    r = run([finding("CVE-2026-91094", "dpkg", FixedVersion="1.22.23")], tmp_path)
    assert r.returncode == 1 and "FIXABLE (fail): 1" in r.stdout, "once a fix exists the entry excuses nothing"
    assert run([finding("CVE-2026-91094", "dpkg-dev")], tmp_path).returncode == 1, "no package-wide waiver"


def test_an_entry_with_an_expiry_stops_accepting_the_finding_once_it_has_passed(tmp_path):
    import copy

    reg = json.loads(REGISTER.read_text())
    for e in reg["findings"]:
        if e["id"] == "CVE-2026-91094":
            e["expires"] = "2020-01-01"
    old = tmp_path / "register.json"
    old.write_text(json.dumps(reg))
    rep = tmp_path / "r.json"
    rep.write_text(json.dumps({"Results": [{"Target": "t", "Vulnerabilities": [finding("CVE-2026-91094", "dpkg")]}]}))
    r = subprocess.run([sys.executable, str(SCRIPT), str(rep), str(old)], capture_output=True, text=True)
    assert r.returncode == 1 and "UNREVIEWED (fail): 1" in r.stdout and "expired on 2020-01-01" in r.stdout
    # the same entry without an expiry behaves exactly as before (no entry from R6.1 has one)
    reg2 = copy.deepcopy(reg)
    for e in reg2["findings"]:
        e.pop("expires", None)
    old.write_text(json.dumps(reg2))
    assert subprocess.run([sys.executable, str(SCRIPT), str(rep), str(old)], capture_output=True, text=True).returncode == 0
