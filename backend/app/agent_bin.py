"""The agent binaries shipped with this control plane, and their manifest.

Kept apart from the router so the reconcile loop can ask "which agent version
do we ship?" without importing the HTTP layer.
"""
from __future__ import annotations

import hashlib
import json
import threading
from pathlib import Path

from .config import settings

ARCHES = ("amd64", "arm64", "arm")
_lock = threading.Lock()
_cache: tuple[tuple, dict] | None = None


def bin_dir() -> Path:
    return Path(settings.agent_bin_dir)


def binary_path(arch: str) -> Path:
    return bin_dir() / f"adguard-admin-agent-linux-{arch}"


def _read_release_manifest() -> tuple[dict | None, str | None]:
    """The build manifest written beside the binaries (R6.4), or (None, reason)."""
    path = bin_dir() / "manifest.json"
    try:
        raw = path.read_text()
    except OSError:
        return None, None  # no manifest: a development image or an older build
    try:
        m = json.loads(raw)
    except ValueError as exc:
        return None, f"manifest.json is not valid JSON: {exc}"
    problems = []
    if m.get("schema") != 1:
        problems.append(f"schema {m.get('schema')!r} is not understood")
    for field in ("version", "commit", "go_version"):
        if not isinstance(m.get(field), str) or not m[field] or m[field] in ("dev", "unknown"):
            problems.append(f"no {field}")
    if not isinstance(m.get("files"), dict) or not m["files"] or not m.get("modules"):
        problems.append("no files or modules")
    if problems:
        return None, "manifest.json is incomplete: " + ", ".join(problems)
    return m, None


def build_manifest() -> dict:
    """Checksums of the shipped binaries, recomputed only when a file changes.

    When a release manifest is present every binary is verified against it and a
    binary that does not match (corrupted or replaced) is withheld: it is neither
    offered to agents nor served. ``release`` carries the manifest, ``rejected``
    says what was withheld and why.
    """
    global _cache
    entries = []
    for arch in ARCHES:
        p = binary_path(arch)
        try:
            st = p.stat()
        except OSError:
            continue
        entries.append((arch, st.st_mtime_ns, st.st_size))
    try:
        mst = (bin_dir() / "manifest.json").stat()
        entries.append(("manifest", mst.st_mtime_ns, mst.st_size))
    except OSError:
        pass
    key = tuple(entries)
    with _lock:
        if _cache and _cache[0] == key:
            return _cache[1]
    files = {}
    release, release_error = _read_release_manifest()
    rejected: dict[str, str] = {}
    if release_error:
        rejected["manifest"] = release_error
    for arch, _mtime, size in entries:
        if arch == "manifest":
            continue
        h = hashlib.sha256()
        with open(binary_path(arch), "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        digest = h.hexdigest()
        if release is not None:
            want = (release.get("files") or {}).get(f"linux/{arch}")
            if not isinstance(want, dict) or want.get("sha256") != digest or want.get("size") != size:
                rejected[f"linux/{arch}"] = "does not match the release manifest (corrupted or replaced)"
                continue
        elif release_error:
            rejected[f"linux/{arch}"] = "withheld: the release manifest beside it is unusable"
            continue
        files[f"linux/{arch}"] = {"sha256": digest, "size": size}
    version = "unknown"
    try:
        version = (bin_dir() / "VERSION").read_text().strip() or version
    except OSError:
        pass
    if release is not None and release["version"] != version:
        rejected["version"] = f"VERSION says {version!r} but the manifest says {release['version']!r}"
        files = {}
    manifest = {"version": version, "files": files, "release": release, "rejected": rejected}
    with _lock:
        _cache = (key, manifest)
    return manifest


def shipped_version() -> str | None:
    """The agent version this control plane can hand out, or None."""
    m = build_manifest()
    if not m["files"] or m["version"] in ("", "unknown", "dev"):
        return None
    return m["version"]


def release_commit() -> str | None:
    """The build commit named by the release manifest, if there is one."""
    r = build_manifest().get("release")
    return r.get("commit") if r else None


def update_for(agent_arch: str | None) -> tuple[str, str, str] | None:
    """(version, download URL, sha256) for an agent of that arch, or None."""
    m = build_manifest()
    version = shipped_version()
    arch = (agent_arch or "").strip()
    entry = m["files"].get(f"linux/{arch}")
    if version is None or entry is None:
        return None
    base = settings.public_base_url.rstrip("/")
    return version, f"{base}/api/agents/download/linux/{arch}", entry["sha256"]
