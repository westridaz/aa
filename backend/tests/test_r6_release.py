"""R6.4/R6.5 manager side: release manifest verification and the post-upgrade confirmation.

The manifest is the traceable record of what an agent artifact is. A binary that does not
match it is withheld, and a new agent binary is confirmed only after a fresh runtime check.
"""
from __future__ import annotations

import hashlib
import json

import pytest

from app import agent_bin, hosts
from app.agent_client import AgentError
from app.config import settings


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _write(tmp_path, *, version="0.6.0-rc1", corrupt=None, drop_manifest=False, manifest_extra=None, files=None):
    files = files or {"amd64": b"amd64 binary", "arm64": b"arm64 binary"}
    for arch, body in files.items():
        (tmp_path / f"adguard-admin-agent-linux-{arch}").write_bytes(body)
    (tmp_path / "VERSION").write_text(version + "\n")
    m = {
        "schema": 1, "version": version, "commit": "c0ffee", "source_tree": "t", "go_version": "go1.26.12",
        "modules": [{"path": "github.com/quic-go/quic-go", "version": "v0.66.0"}],
        "files": {f"linux/{a}": {"goos": "linux", "goarch": a, "sha256": _sha(b), "size": len(b)} for a, b in files.items()},
        "artifact_capabilities": ["ipvs.services.v1"], "compat": {"min_manager_schema": 1},
    }
    m.update(manifest_extra or {})
    if not drop_manifest:
        (tmp_path / "manifest.json").write_text(json.dumps(m))
    if corrupt:
        (tmp_path / f"adguard-admin-agent-linux-{corrupt}").write_bytes(b"tampered")


@pytest.fixture
def bindir(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "agent_bin_dir", str(tmp_path))
    monkeypatch.setattr(agent_bin, "_cache", None)
    yield tmp_path
    agent_bin._cache = None


def test_a_matching_manifest_is_offered_with_its_identity(bindir):
    _write(bindir)
    m = agent_bin.build_manifest()
    assert m["rejected"] == {} and set(m["files"]) == {"linux/amd64", "linux/arm64"}
    assert agent_bin.shipped_version() == "0.6.0-rc1"
    assert agent_bin.release_commit() == "c0ffee"
    assert m["release"]["go_version"] == "go1.26.12" and m["release"]["modules"]


def test_a_corrupted_binary_is_withheld_not_offered(bindir):
    _write(bindir, corrupt="arm64")
    m = agent_bin.build_manifest()
    assert "linux/arm64" in m["rejected"] and "linux/arm64" not in m["files"]
    assert "linux/amd64" in m["files"]
    assert agent_bin.update_for("arm64") is None
    assert agent_bin.update_for("amd64")[0] == "0.6.0-rc1"


@pytest.mark.parametrize("extra,why", [
    ({"schema": 2}, "schema"),
    ({"commit": ""}, "commit"),
    ({"go_version": "unknown"}, "go_version"),
    ({"modules": []}, "modules"),
])
def test_an_incomplete_manifest_withholds_every_binary(bindir, extra, why):
    _write(bindir, manifest_extra=extra)
    m = agent_bin.build_manifest()
    assert m["files"] == {} and why in m["rejected"]["manifest"]
    assert agent_bin.shipped_version() is None


def test_a_version_file_that_disagrees_with_the_manifest_withholds_everything(bindir):
    _write(bindir)
    (bindir / "VERSION").write_text("0.9.9\n")
    m = agent_bin.build_manifest()
    assert m["files"] == {} and "version" in m["rejected"]


def test_an_unparseable_manifest_withholds_everything(bindir):
    _write(bindir)
    (bindir / "manifest.json").write_text("{not json")
    m = agent_bin.build_manifest()
    assert m["files"] == {} and "valid JSON" in m["rejected"]["manifest"]


def test_without_a_manifest_the_legacy_behaviour_is_unchanged(bindir):
    _write(bindir, version="abc123", drop_manifest=True)
    m = agent_bin.build_manifest()
    assert m["release"] is None and m["rejected"] == {} and set(m["files"]) == {"linux/amd64", "linux/arm64"}
    assert agent_bin.release_commit() is None


# ----------------------------------------------------------------- confirmation after an upgrade
class Client:
    def __init__(self, roles, confirm_error=None):
        self.roles, self.confirmed, self.confirm_error = roles, 0, confirm_error

    async def get_role(self, name):
        if name not in self.roles:
            raise AgentError("404", status_code=404)
        return self.roles[name]

    async def confirm_upgrade(self):
        if self.confirm_error:
            raise self.confirm_error
        self.confirmed += 1
        return {"ok": True}


class Out:
    def __init__(self, info, health=True):
        self.info, self.health = info, ({"ok": True} if health else None)


class Plan:
    name = "dir-1"


def _info(**kw):
    base = {"agent_version": "0.6.0", "roles": ["keepalived"], "upgrade": {"phase": "installed", "to": "0.6.0"}}
    base.update(kw)
    return base


@pytest.fixture
def shipped_060(monkeypatch):
    monkeypatch.setattr(hosts.agent_bin, "shipped_version", lambda: "0.6.0")


@pytest.mark.anyio
async def test_a_verified_upgrade_is_confirmed_once(shipped_060):
    c = Client({"keepalived": {"state": "ready"}})
    await hosts._confirm_upgrade_if_verified(c, Plan(), Out(_info()))
    assert c.confirmed == 1


@pytest.mark.anyio
@pytest.mark.parametrize("case", ["role_error", "role_missing", "no_health", "wrong_version", "already_confirmed", "wrong_target", "no_upgrade"])
async def test_nothing_is_confirmed_without_fresh_verification(shipped_060, case):
    roles = {"keepalived": {"state": "ready"}}
    info, health = _info(), True
    if case == "role_error":
        roles = {"keepalived": {"state": "error"}}
    elif case == "role_missing":
        roles = {}
    elif case == "no_health":
        health = False
    elif case == "wrong_version":
        info = _info(agent_version="0.5.0")
    elif case == "already_confirmed":
        info = _info(upgrade={"phase": "confirmed", "to": "0.6.0"})
    elif case == "wrong_target":
        info = _info(upgrade={"phase": "installed", "to": "0.7.0"})
    elif case == "no_upgrade":
        info = _info(upgrade=None)
    c = Client(roles)
    await hosts._confirm_upgrade_if_verified(c, Plan(), Out(info, health))
    assert c.confirmed == 0, case


@pytest.mark.anyio
async def test_a_failing_confirmation_is_not_a_failure_of_the_pass(shipped_060):
    c = Client({"keepalived": {"state": "ready"}}, confirm_error=AgentError("boom", status_code=500))
    await hosts._confirm_upgrade_if_verified(c, Plan(), Out(_info()))
    assert c.confirmed == 0
