"""R6.1: the runtime image installs exactly the audited set, with hashes, and nothing resolves newer."""
from __future__ import annotations

import re
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
ROOT = BACKEND.parent


def norm(n: str) -> str:
    return re.sub(r"[-_.]+", "-", n).lower()


def lock_entries() -> dict[str, tuple[str, int]]:
    text = (BACKEND / "requirements.lock").read_text()
    entries = {}
    for block in re.split(r"\n(?=[A-Za-z0-9_.\-]+==)", text):
        m = re.match(r"([A-Za-z0-9_.\-]+)==([^\s;\\]+)", block)
        if m:
            entries[norm(m.group(1))] = (m.group(2), len(re.findall(r"--hash=sha256:[0-9a-f]{64}", block)))
    return entries


def test_every_pin_has_at_least_one_hash():
    entries = lock_entries()
    assert len(entries) > 20
    assert [n for n, (_, h) in entries.items() if h == 0] == []


def test_every_direct_requirement_is_locked_at_a_version_that_satisfies_it():
    entries = lock_entries()
    for line in (BACKEND / "requirements.txt").read_text().splitlines():
        line = line.split("#")[0].strip()
        m = re.match(r"([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*(==|>=|~=)?\s*([0-9][^\s,;]*)?", line)
        if not m:
            continue
        name = norm(m.group(1))
        assert name in entries, f"{name} is in requirements.txt but not in the lock"
        if m.group(3) == "==":
            assert entries[name][0] == m.group(4), f"{name}: requirements.txt pins {m.group(4)}, the lock {entries[name][0]}"


def test_the_lock_does_not_carry_pip_or_its_vendored_components():
    entries = lock_entries()
    assert not {"pip", "setuptools", "wheel", "pkg-resources"} & set(entries)


def test_the_dockerfile_installs_the_lock_with_hashes_and_no_resolution():
    d = (ROOT / "Dockerfile").read_text()
    assert "--require-hashes --no-deps" in d and "requirements.lock" in d
    assert re.search(r"@sha256:[0-9a-f]{64}", d), "base images are pinned by digest"
    for base in ("python:3.14-slim", "golang:1.26-alpine", "node:22-alpine"):
        assert re.search(re.escape(base) + r"@sha256:[0-9a-f]{64}", d), base
