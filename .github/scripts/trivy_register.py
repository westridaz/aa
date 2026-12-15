#!/usr/bin/env python3
"""Policy check over a complete Trivy JSON report (R6 final).

The unfiltered report is always printed in full for HIGH and CRITICAL findings; nothing is hidden.

* A HIGH or CRITICAL finding that has a fix available fails the check. No register entry can excuse it.
* A HIGH or CRITICAL finding without a fix must have an entry in the finding register
  (docs/release/finding-register.json), one entry per (id, package), each with the package's
  applicability in this image, the reasoning, the mitigation and a reviewer. An unreviewed finding
  fails the check. A reviewed finding whose applicability is not "not_applicable" or "limited" is a
  RELEASE BLOCKER and fails the check. A "not_applicable" or "limited" entry is accepted for TEST
  qualification only, and is printed as such.
* An entry may carry an "expires" date (ISO); after it the finding counts as unreviewed again.
* A register entry that no longer matches a finding is reported as stale (informational).

There is no wildcard, no package-wide entry and no severity threshold to raise.
"""
import datetime
import json
import sys

report, register_path = sys.argv[1], sys.argv[2]
data = json.load(open(report))
try:
    register = {(e["id"], e["package"]): e for e in json.load(open(register_path)).get("findings", [])}
except FileNotFoundError:
    register = {}

counts = {}
high = []
for res in data.get("Results", []):
    for v in res.get("Vulnerabilities") or []:
        sev = v.get("Severity", "UNKNOWN")
        counts[sev] = counts.get(sev, 0) + 1
        if sev in ("HIGH", "CRITICAL"):
            high.append((res.get("Target"), v))

print("ALL FINDINGS BY SEVERITY:", ", ".join(f"{k}: {counts[k]}" for k in sorted(counts)))
print(f"HIGH/CRITICAL FINDINGS ({len(high)}), unfiltered:")
fixable, unreviewed, blockers, accepted = [], [], [], []
seen = set()
for target, v in sorted(high, key=lambda t: (t[1]["PkgName"], t[1]["VulnerabilityID"])):
    key = (v["VulnerabilityID"], v["PkgName"])
    seen.add(key)
    fixed = v.get("FixedVersion") or ""
    status = v.get("Status", "")
    line = (f"  {v['Severity']:8} {v['VulnerabilityID']} {v['PkgName']} {v['InstalledVersion']} "
            f"status={status} fixed={fixed or '-'} :: {(v.get('Title') or '')[:110]}")
    print(line)
    if fixed:
        fixable.append(line)
        continue
    entry = register.get(key)
    if entry is None:
        unreviewed.append(line)
    elif entry.get("expires") and str(entry["expires"]) < datetime.datetime.now(datetime.timezone.utc).date().isoformat():
        # R6.2.4: an entry with an expiry date stops accepting the finding once that date has passed
        unreviewed.append(f"{line} [register entry expired on {entry['expires']}: review it again]")
    elif entry.get("applicability") in ("not_applicable", "limited") and entry.get("rationale") and entry.get("mitigation") and entry.get("reviewed"):
        accepted.append(line)
    else:
        blockers.append(line)

stale = sorted(set(register) - seen)
print(f"\nFIXABLE (fail): {len(fixable)}\nUNREVIEWED (fail): {len(unreviewed)}\nRELEASE BLOCKERS (fail): {len(blockers)}\nACCEPTED FOR TEST ONLY: {len(accepted)}")
if stale:
    print("STALE REGISTER ENTRIES (informational):", *[f"{a} {b}" for a, b in stale], sep="\n  ")
for title, group in (("FIXABLE", fixable), ("UNREVIEWED", unreviewed), ("BLOCKER", blockers)):
    for line in group:
        print(f"::error::{title}{line}")
sys.exit(1 if fixable or unreviewed or blockers else 0)
