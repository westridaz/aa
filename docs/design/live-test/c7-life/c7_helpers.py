"""Pure helpers of the C7 live harness. No manager import and no host access of their own: everything that touches a host or a clock is passed in, so
test_c7_helpers.py can exercise every decision before the harness is allowed near a runner VM.

Rules enforced here (they come from the C7 corrective findings):
  * a package change nobody approved is a failure, whatever else succeeded: the verdict compares a full inventory taken before with one taken after;
  * a "rolled back" outcome is accepted only if the inventory afterwards equals the one before the operation;
  * the product may run only the apt-get verbs it is allowed to run; the verdict reads /var/log/apt/history.log, which the package manager wrote itself;
  * a statement is printed as EVIDENCE only when the check behind it passed.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any, Callable

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "c6-dot"))
from c6_helpers import Clock, Report, poll  # noqa: E402,F401  (the same accounting as the C6 harness)

FAMILY = re.compile(r"^(unbound|unbound-anchor|dns-root-data|libunbound.*)$")


# ---------------------------------------------------------------------------------------------------------------- package inventory
def parse_abbrev(raw: str):
    """dpkg's three-letter ${db:Status-Abbrev}: (want, status, flag) or None. The trailing blank of a healthy package is part of the field."""
    raw = raw.rstrip("\n")
    raw = raw + " " * (3 - len(raw)) if len(raw) < 3 else raw
    if len(raw) != 3 or raw[0] == " " or raw[1] == " ":
        return None
    return raw[0], raw[1], raw[2]


def present(st) -> bool:
    """Any part of the package is on the system: half-configured (F), unpacked (U), half-installed (H) and triggers (W, t) count as PRESENT."""
    return st[1] not in ("n", "c")


def clean(st) -> bool:
    return st[1] == "i" and st[2] == " "


def parse_inventory(text: str) -> dict[str, str]:
    """`dpkg-query -W -f '${binary:Package}\\t${Version}\\t${db:Status-Abbrev}\\n'`. A present package that is not cleanly installed is recorded as
    `version [abbrev]`, so becoming half-configured is a difference, never an absence; a hold ("hi") is not damage. An unreadable line is an error."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split("\t")
        st = parse_abbrev(parts[2]) if len(parts) == 3 else None
        if st is None:
            raise ValueError(f"unreadable package inventory line: {line!r}")
        if present(st):
            out[parts[0].strip()] = parts[1].strip() if clean(st) else f"{parts[1].strip()} [{''.join(st).rstrip()}]"
    return out


def unclean(inv: dict[str, str]) -> dict[str, str]:
    return {n: v for n, v in inv.items() if v.endswith("]") and " [" in v}


def version_of(value: str) -> str:
    return value.split(" [", 1)[0]


def diff_inventory(before: dict[str, str], after: dict[str, str]) -> list[dict]:
    names = sorted(set(before) | set(after))
    return [{"name": n, "from": before.get(n, ""), "to": after.get(n, "")} for n in names if before.get(n) != after.get(n)]


def only_changes(changes: list[dict], allowed: dict[str, tuple[str, str]]) -> list[dict]:
    """The changes that are NOT exactly an allowed (name -> (from, to)) change. Empty means: nothing else happened."""
    return [c for c in changes if allowed.get(c["name"]) != (c["from"], c["to"])]


def judge_update(before: dict, after: dict, name_from_to: dict[str, tuple[str, str]]) -> tuple[bool, str]:
    ch = diff_inventory(before, after)
    extra = only_changes(ch, name_from_to)
    missing = [n for n, ft in name_from_to.items() if not any(c["name"] == n and (c["from"], c["to"]) == ft for c in ch)]
    if extra or missing:
        return False, f"unexpected changes {extra}; expected changes missing {missing}"
    return True, "exactly the expected package versions changed: " + ", ".join(f"{n} {a} -> {b}" for n, (a, b) in sorted(name_from_to.items()))


def judge_rolled_back(before: dict, after: dict, outcome: str) -> tuple[bool, str]:
    if outcome != "rolled_back":
        return False, f"the outcome was {outcome!r}, not rolled_back"
    ch = diff_inventory(before, after)
    return (not ch), ("the package inventory after the rollback equals the one before the operation" if not ch else f"inventory differs: {ch}")


NOT_ROLLED_BACK_OUTCOMES = ("failed", "config_restored_package_kept")


def judge_not_rolled_back(outcome: str, claims_inventory_identical: bool, before: dict, after: dict) -> tuple[bool, str]:
    """The agent said it could not put the previous versions back. It must have said SOMETHING (a missing outcome is never a pass), it must not say
    rolled_back (or done), and it must not claim an identical inventory that the host does not have."""
    differs = bool(diff_inventory(before, after))
    if outcome not in NOT_ROLLED_BACK_OUTCOMES:
        return False, f"the outcome was {outcome!r}; expected one of {NOT_ROLLED_BACK_OUTCOMES} (a missing outcome counts as a failure)"
    if claims_inventory_identical and differs:
        return False, "the agent claimed an identical inventory but the host differs"
    return True, f"outcome {outcome!r}, host {'differs' if differs else 'equals'} the earlier inventory"


def judge_not_absent(changes: list[dict], name: str) -> tuple[bool, str]:
    """A package that is present but not cleanly installed must show as a change TO a version with its dpkg state, never as a removal."""
    for c in changes:
        if c["name"] == name:
            if not c["to"]:
                return False, f"{name} is reported as removed"
            return True, f"{name}: {c['from']} -> {c['to']}"
    return False, f"{name} is not in the reported changes at all"


def clean_family(inv: dict[str, str], baseline: dict[str, str]) -> tuple[bool, str]:
    """Every family package of the baseline is present, cleanly installed (no `[state]` suffix) and at its baseline version."""
    bad = {n: (baseline[n], inv.get(n, "")) for n in baseline if inv.get(n) != baseline[n]}
    return (not bad), ("the family is at its baseline versions, all cleanly installed" if not bad else f"differs from the baseline: {bad}")


# ---------------------------------------------------------------------------------------------------------------- what the package manager logged
_CMD = re.compile(r"^Commandline: (.*)$", re.M)
ALLOWED_VERBS = ("install", "remove", "download")
FORBIDDEN_WORDS = ("upgrade", "dist-upgrade", "full-upgrade", "autoremove", "purge", "--purge", "--auto-remove")


def commandlines(history: str) -> list[str]:
    return [m.group(1).strip() for m in _CMD.finditer(history)]


def verb_of(cmdline: str) -> str:
    """The apt-get verb of a logged command line (options, including -o key=value pairs, are skipped)."""
    toks = cmdline.split()
    i = 0
    while i < len(toks):
        t = toks[i]
        if t in ("apt-get", "apt") or t.endswith("/apt-get"):
            i += 1
        elif t == "-o":
            i += 2
        elif t.startswith("-"):
            i += 1
        else:
            return t
    return ""


def judge_history(history: str, fixture_markers: list[str]) -> tuple[bool, list[str]]:
    """Every logged command is either a harness fixture (known by its text) or one of the product's allowed transactions."""
    bad = []
    for c in commandlines(history):
        if any(m in c for m in fixture_markers):
            continue
        v = verb_of(c)
        words = c.split()
        if v not in ALLOWED_VERBS or any(w in FORBIDDEN_WORDS for w in words):
            bad.append(c)
        elif v == "install" and "--only-upgrade" not in words and "--allow-downgrades" not in words:
            bad.append(c)          # an install that is neither an exact update nor a downgrade was not asked for
        elif v == "install" and "--no-remove" not in words:
            bad.append(c)
    return (not bad), bad


# ---------------------------------------------------------------------------------------------------------------- the local repository
_DEP_FIELDS = ("Depends", "Pre-Depends", "Recommends", "Suggests", "Breaks", "Replaces", "Conflicts", "Provides")


def rewrite_control(text: str, old_new: dict[str, str], new_version: str, own_name: str, add_depends: list[str] | None = None) -> str:
    """The control file of a repackaged package: Version replaced, and every `(= old)` that names one of the repackaged family versions follows."""
    out, in_deps = [], False
    for line in text.splitlines():
        if line.startswith("Version:"):
            line, in_deps = f"Version: {new_version}", False
        elif re.match(r"^([A-Za-z-]+):", line):
            field = line.split(":", 1)[0]
            in_deps = field in _DEP_FIELDS
            if in_deps:
                for o, n in old_new.items():
                    line = line.replace(f"(= {o})", f"(= {n})")
        elif in_deps and line.startswith(" "):
            for o, n in old_new.items():
                line = line.replace(f"(= {o})", f"(= {n})")
        out.append(line)
    body = "\n".join(out) + "\n"
    if add_depends:
        # prepended to the first line of Depends: appending would corrupt a Depends field that continues on the following lines
        extra = ", ".join(add_depends)
        body = re.sub(r"^Depends: ", lambda m: "Depends: " + extra + ", ", body, count=1, flags=re.M) if re.search(r"^Depends:", body, re.M) \
            else body + "Depends: " + extra + "\n"
    return body


def tagged(version: str, tag: str) -> str:
    """A version that sorts after `version` and before the next real one: `1.19.2-1ubuntu3.3+c7.1`."""
    return f"{version}+c7.{tag}"


def injected_script(kind: str) -> str:
    """The maintainer script a repackaged package carries: the REAL failure mode the harness needs, run by the real dpkg."""
    if kind == "fail":
        return "#!/bin/sh\necho 'c7 harness: postinst fails on purpose' >&2\nexit 1\n"
    if kind == "slow":
        return "#!/bin/sh\necho 'c7 harness: postinst waits' >&2\nsleep 90\nexit 0\n"
    raise ValueError(kind)


# ---------------------------------------------------------------------------------------------------------------- waiting for an operation
def wait_outcome(read_op: Callable[[], dict | None], timeout: float, clock: Clock | None = None, every: float = 3.0, log: Callable[[str], None] | None = None):
    """Polls the manager's record of one operation until it has an outcome. Returns the record, or None at the deadline (never an assumption)."""
    return poll(lambda: (lambda o: o if o and o.get("outcome") else None)(read_op()), timeout, every, clock, log)


def claim(r: Report, passed: bool, label: str, statement: str) -> bool:
    r.claim(bool(passed), label, statement)
    return bool(passed)


def never_touched(policy_before: dict[str, str], policy_after: dict[str, str]) -> list[str]:
    """Files of the operating-system update policy (path -> sha256) that differ between two readings."""
    return sorted(p for p in set(policy_before) | set(policy_after) if policy_before.get(p) != policy_after.get(p))


def holds(text: str) -> list[str]:
    return sorted(x for x in text.split() if x)


def is_family(name: str) -> bool:
    return bool(FAMILY.match(name.split(':')[0]))


def as_dict(o: Any) -> dict:
    return o if isinstance(o, dict) else {}


def family_of(inv: dict[str, str]) -> dict[str, str]:
    return {n: v for n, v in inv.items() if is_family(n)}


def native(inv: dict[str, str], arch: str) -> dict[str, str]:
    """dpkg prints multi-arch packages qualified (`libunbound8:amd64`); apt, the plans and this harness name them without the native architecture."""
    return {(n[:-len(arch) - 1] if n.endswith(":" + arch) else n): v for n, v in inv.items()}


def simulation_installs(text: str) -> list[str]:
    """Package names an `apt-get -s` run would install (`Inst name ...`)."""
    return [m.group(1) for m in re.finditer(r"^Inst (\S+)", text, re.M)]


def dns_answer_ok(rcode: int | None, answers: int) -> bool:
    """A real DNS answer: NOERROR with at least one record. No answer at all (None) is not an answer."""
    return rcode == 0 and answers > 0


# ---------------------------------------------------------------------------------------------------------------- the agent's state directory
# Source of truth: agent/internal/server/unboundlife.go (`StateDir: filepath.Join(s.Dirs.State, "unbound")`), agent/internal/config (DefaultStateDir),
# agent/internal/roles/unbound/install.go (`install.json`), agent/internal/unboundlife/{ops,run}.go (`lifeops/<id>.json`, `backups/<id>/<absolute path>`,
# `archive/install-<time>-<reason>.json`). test_c7_paths.py compares these constants with the Go source.
AGENT_STATE_ROOT = "/var/lib/adguard-admin-agent"
UNBOUND_STATE_SUBDIR = "unbound"
INSTALL_RECORD = "install.json"
OPS_SUBDIR = "lifeops"
BACKUPS_SUBDIR = "backups"
ARCHIVE_SUBDIR = "archive"
CONFIG_MAIN = "/etc/unbound/unbound.conf"


def unbound_state(root: str = AGENT_STATE_ROOT) -> str:
    return f"{root.rstrip('/')}/{UNBOUND_STATE_SUBDIR}"


def install_record_path(root: str = AGENT_STATE_ROOT) -> str:
    return f"{unbound_state(root)}/{INSTALL_RECORD}"


class RecordError(Exception):
    """The installation record is missing or unusable: nothing may be concluded from it."""


def parse_install_record(text: str, path: str) -> dict:
    if not text.strip():
        raise RecordError(f"the installation record {path} is empty or missing")
    try:
        d = json.loads(text)
    except ValueError as exc:
        raise RecordError(f"the installation record {path} is not JSON: {exc}") from exc
    inst = d.get("installed") if isinstance(d, dict) else None
    if not isinstance(inst, list) or not inst or not all(isinstance(n, str) for n in inst):
        raise RecordError(f"the installation record {path} has no list of installed packages")
    pre = d.get("preexisting") or []
    if not isinstance(pre, list) or not all(isinstance(n, str) for n in pre):
        raise RecordError(f"the installation record {path} has a malformed preexisting list")
    return {"installed": list(inst), "preexisting": list(pre)}


def parse_sha256sum(text: str) -> dict[str, str]:
    """`sha256sum` output (hash, two characters, path) -> {path: hash}. An unreadable line is an error."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        m = re.match(r"^([0-9a-f]{64})[ *]{1,2}(.+)$", line)
        if not m:
            raise ValueError(f"not a sha256sum line: {line!r}")
        out[m.group(2)] = m.group(1)
    return out


def judge_backup(backup_dir: str, op_id: str, before: dict[str, str], sha_of: Callable[[str], str], root: str = AGENT_STATE_ROOT) -> tuple[bool, str]:
    """The configuration backup of THIS operation: the directory the operation's own record names, which must be `<state>/unbound/backups/<operation id>`,
    holding every configuration file (by its absolute path) with the checksum the file had before the operation. A search that could find an older
    backup is not accepted: only that directory counts, and a file that is missing there fails."""
    expect = f"{unbound_state(root)}/{BACKUPS_SUBDIR}/{op_id}"
    if not backup_dir:
        return False, "the operation's record names no backup directory"
    if backup_dir.rstrip("/") != expect:
        return False, f"the operation's backup directory is {backup_dir!r}, not {expect!r}"
    if CONFIG_MAIN not in before:
        return False, f"{CONFIG_MAIN} is not among the configuration files whose checksums were taken before the operation"
    bad = []
    for path, want in sorted(before.items()):
        got = sha_of(f"{expect}/{path.lstrip('/')}")
        if got != want:
            bad.append(f"{path}: backup {got or 'missing'} != original {want}")
    if bad:
        return False, "the backup of this operation differs from the original configuration: " + "; ".join(bad)
    return True, f"{len(before)} configuration file(s) in {expect} equal the originals"
