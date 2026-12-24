"""R6.4.5: the importer installed the way an operator installs it, under a REAL systemd, next to another synchronisation.

NOT collected by the normal test run. Only for a throw-away machine or container (it installs units):

    sudo env AA_THROWAWAY=yes IMPORTER_BIN=... python -m pytest -q -p no:warnings tests/systemd_cert_importer.py
"""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import time

import pytest

from tests.boundary_cert_importer import world  # noqa: F401 - a fixture
from tests.synthetic_certs import pem_key

NAME = "adguard-admin-cert-importer"
BIN = f"/usr/local/bin/{NAME}"
pytestmark = pytest.mark.skipif(os.environ.get("AA_THROWAWAY") != "yes" or os.geteuid() != 0, reason="only on a throw-away machine")

OTHER = {"/etc/systemd/system/other-cert-sync.service": "[Service]\nType=oneshot\nExecStart=/bin/true\n",
         "/etc/systemd/system/other-cert-sync.timer": "[Timer]\nOnActiveSec=1h\nOnUnitActiveSec=1h\n[Install]\nWantedBy=timers.target\n",
         "/etc/other-cert-sync.conf": "belongs to somebody else\n"}


def sh(*a, stdin=None, ok=True):
    r = subprocess.run(a, input=stdin, capture_output=True, text=True, timeout=120)
    assert not ok or r.returncode == 0, (a[:2], r.stdout, r.stderr)
    return r


def other_state():
    show = sh("systemctl", "show", "other-cert-sync.timer", "other-cert-sync.service", "-p", "ActiveState,UnitFileState,FragmentPath,DropInPaths,ActiveEnterTimestamp,NRestarts").stdout
    return show, {p: (hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest(), os.stat(p).st_mtime_ns) for p in OTHER}


def status():
    try:
        return json.loads(pathlib.Path(f"/var/lib/{NAME}/status.json").read_text())
    except FileNotFoundError:
        return {}


def until(what, seconds, f):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if f():
            return
        time.sleep(1)
    raise AssertionError(f"not within {seconds} s: {what}: {status()} {sh('journalctl', '-u', NAME, '-n', '20', '--no-pager', ok=False).stdout}")


def test_installed_run_by_its_own_timer_and_removed(world):  # noqa: F811
    w = world
    shutil.copy(os.environ["IMPORTER_BIN"], BIN)
    os.chmod(BIN, 0o755)
    for p, text in OTHER.items():
        pathlib.Path(p).write_text(text)
    sh("systemctl", "daemon-reload")
    sh("systemctl", "enable", "--now", "other-cert-sync.timer")
    before = other_state()
    # the files as NPMplus keeps them: only root may read them, in a directory only root may enter
    live = pathlib.Path("/var/lib/synthetic-npmplus/live")
    live.mkdir(parents=True, exist_ok=True)
    os.chmod(live, 0o700)
    ca = pathlib.Path("/etc/synthetic-web-ca.pem")
    ca.write_text((w.dir / "web-ca.pem").read_text())
    w.source()

    def files(days, since=0.0):
        _, key = w.files(days, since)
        for n in ("fullchain.pem", "privkey.pem"):
            t = live / f".{n}.new"
            t.write_text((w.dir / n).read_text())
            t.chmod(0o600)
            os.replace(t, live / n)
        return key
    keys = [files(90, -30)]
    try:
        out = [sh(BIN, "setup", "--manager-url", w.base, "--source-id", str(w.src["id"]), "--certificate", str(live / "fullchain.pem"), "--private-key", str(live / "privkey.pem"),
                  "--manager-ca", str(ca), "--interval", "1")]
        assert sh("systemctl", "is-active", NAME + ".timer", ok=False).stdout.strip() == "inactive" and not status()       # setup starts nothing
        assert sh(BIN, "enable", ok=False).returncode == 1                                                              # no token yet
        out.append(sh(BIN, "set-token", stdin=w.src["token"]))
        assert oct(os.stat(f"/etc/{NAME}/token").st_mode & 0o777) == "0o600" and oct(os.stat(f"/etc/{NAME}").st_mode & 0o777) == "0o700"
        out.append(sh(BIN, "check"))
        assert w.certs() == []
        out.append(sh(BIN, "enable"))
        until("the first import by the timer", 60, lambda: status().get("outcome") == "imported")
        until("an unchanged run", 150, lambda: status().get("outcome") == "unchanged")
        keys.append(files(45))
        until("the renewal", 150, lambda: status().get("generation") == 2)
        assert w.certs()[0]["current"]["number"] == 2
        # the account: not root, no more than the one capability, and it went away
        show = sh("systemctl", "show", NAME + ".service", "-p", "DynamicUser,CapabilityBoundingSet,NoNewPrivileges,ProtectSystem,Result").stdout
        assert "DynamicUser=yes" in show and "CapabilityBoundingSet=cap_dac_read_search\n" in show and "NoNewPrivileges=yes" in show and "Result=success" in show
        # another interval, without anything else to say again
        out.append(sh(BIN, "setup", "--interval", "15"))
        assert "15min" in pathlib.Path(f"/etc/systemd/system/{NAME}.timer").read_text() and sh("systemctl", "is-active", NAME + ".timer").stdout.strip() == "active"
        # nothing secret in the journal, the unit files, the settings, the state or what the commands printed
        text = "".join(o.stdout + o.stderr for o in out) + sh("journalctl", "--no-pager", "-o", "export", "-u", NAME + ".service", "-u", NAME + ".timer").stdout
        for p in (f"/etc/{NAME}/config.json", f"/var/lib/{NAME}/status.json", f"/etc/systemd/system/{NAME}.service", f"/etc/systemd/system/{NAME}.timer"):
            text += pathlib.Path(p).read_text()
        assert w.src["token"] not in text and "PRIVATE KEY" not in text and not [k for k in keys if pem_key(k).splitlines()[1] in text]
        sh(BIN, "remove", "--purge")
        for p in (f"/etc/{NAME}", f"/var/lib/{NAME}", f"/var/lib/private/{NAME}", f"/etc/systemd/system/{NAME}.service", f"/etc/systemd/system/{NAME}.timer"):
            assert not os.path.lexists(p), p
        assert (live / "privkey.pem").exists()
        assert other_state() == before
    finally:
        sh(BIN, "remove", "--purge", ok=False)
        sh("systemctl", "disable", "--now", "other-cert-sync.timer", ok=False)
        for p in [*OTHER, BIN, str(ca)]:
            pathlib.Path(p).unlink(missing_ok=True)
        shutil.rmtree(live.parent, ignore_errors=True)
        sh("systemctl", "daemon-reload", ok=False)
