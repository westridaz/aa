"""R6.4.5: the importer installed the way an operator installs it, under a REAL systemd, next to another synchronisation.

NOT collected by the normal test run. Only for a throw-away machine or container (it installs units):

    sudo env AA_THROWAWAY=yes IMPORTER_BIN=... python -m pytest -q -p no:warnings tests/systemd_cert_importer.py
"""
import hashlib
import json
import os
import pathlib
import shutil
import socket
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
# what the importer has no business with: credentials of the other synchronisation, and keys of other certificates. Some are badly protected on purpose:
# the limit must not depend on their permissions.
SECRETS = {"/opt/fournine-cert-sync/id_ed25519": 0o600, "/opt/fournine-cert-sync/servers.conf": 0o644, "/home/fournine/.ssh/id_ed25519": 0o600, "/root/.fournine-token": 0o600,
           "/etc/fournine-cert-sync/credentials": 0o644, "/var/lib/synthetic-npmplus/live/other/privkey.pem": 0o644, "/etc/ssl/private/unrelated.key": 0o600}
UNITS = [f"/etc/systemd/system/{NAME}{x}" for x in (".service", ".timer", "-check.service", "-link.service", "-link.socket")]
ACCOUNT = "aa-cert-importer"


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
                  "--manager-ca", str(ca), "--manager-address", "127.0.0.1", "--interval", "1")]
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
        # the account: its own, no capability, no other group, no login, no network
        show = sh("systemctl", "show", NAME + ".service", "-p", "User,DynamicUser,CapabilityBoundingSet,AmbientCapabilities,NoNewPrivileges,ProtectSystem,PrivateNetwork,Result").stdout
        for x in (f"User={ACCOUNT}", "DynamicUser=no", "CapabilityBoundingSet=", "AmbientCapabilities=", "NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateNetwork=yes", "Result=success"):
            assert x in show.splitlines(), show
        entry = sh("getent", "passwd", ACCOUNT).stdout.strip().split(":")
        assert 0 < int(entry[2]) < 1000 and entry[6].endswith("nologin") and sh("id", "-Gn", ACCOUNT).stdout.split() == [ACCOUNT]
        for p in (f"/etc/{NAME}/token", str(live / "privkey.pem"), str(live / "fullchain.pem")):
            assert sh("setpriv", f"--reuid={ACCOUNT}", f"--regid={ACCOUNT}", "--clear-groups", "cat", p, ok=False).returncode != 0      # by itself the account can read none of them
        # another interval, without anything else to say again
        out.append(sh(BIN, "setup", "--interval", "15"))
        assert "15min" in pathlib.Path(f"/etc/systemd/system/{NAME}.timer").read_text() and sh("systemctl", "is-active", NAME + ".timer").stdout.strip() == "active"
        # nothing secret in the journal, the unit files, the settings, the state or what the commands printed
        text = "".join(o.stdout + o.stderr for o in out) + sh("journalctl", "--no-pager", "-o", "export", *[y for x in UNITS for y in ("-u", os.path.basename(x))]).stdout
        for p in (f"/etc/{NAME}/config.json", f"/var/lib/{NAME}/status.json", *UNITS):
            text += pathlib.Path(p).read_text()
        assert w.src["token"] not in text and "PRIVATE KEY" not in text and not [k for k in keys if pem_key(k).splitlines()[1] in text]
        confinement(w, live, files)
        shutil.copy(os.environ["IMPORTER_BIN"], BIN)
        sh(BIN, "remove", "--purge")
        for p in (f"/etc/{NAME}", f"/var/lib/{NAME}", f"/var/lib/private/{NAME}", f"/usr/local/lib/{NAME}", f"/run/{NAME}", *UNITS):
            assert not os.path.lexists(p), p
        assert sh("getent", "passwd", ACCOUNT, ok=False).returncode != 0
        assert all(pathlib.Path(p).read_text() == "SECRET-OF-SOMEBODY-ELSE\n" for p in SECRETS)
        assert (live / "privkey.pem").exists()
        assert other_state() == before
    finally:
        sh(BIN, "remove", "--purge", ok=False)
        sh("systemctl", "disable", "--now", "other-cert-sync.timer", ok=False)
        for p in [*OTHER, BIN, str(ca)]:
            pathlib.Path(p).unlink(missing_ok=True)
        shutil.rmtree(live.parent, ignore_errors=True)
        for p in SECRETS:
            pathlib.Path(p).unlink(missing_ok=True)
        sh("systemctl", "daemon-reload", ok=False)


def confinement(w, live, files) -> None:  # noqa: F811
    """R6.4.6: what the installed service could do if its program were taken over, and that it notices when its limits are gone."""
    for p, mode in SECRETS.items():
        pathlib.Path(p).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(p).write_text("SECRET-OF-SOMEBODY-ELSE\n")
        os.chmod(p, mode)
    state = pathlib.Path(f"/var/lib/{NAME}")
    sh("systemctl", "stop", NAME + ".timer")
    port = int(w.base.rsplit(":", 1)[1])
    # another service of this host, on every address: the importer must not get to it
    with socket.create_server(("0.0.0.0", 0)) as other:
        mine = sorted({a.split("/")[0] for a in sh("ip", "-o", "-4", "addr", "show").stdout.split() if a.count(".") == 3 and "/" in a})
        dial = [f"{a}:{x}" for a in mine for x in (port, other.getsockname()[1], 22, 53)] + ["1.1.1.1:443", "192.0.2.1:443", f"[::1]:{port}"]
        host = [p for p in ("/etc/shadow", "/etc/passwd", "/etc/machine-id", "/etc/ssh/ssh_host_ed25519_key", f"/etc/{NAME}/token", str(live / "privkey.pem")) if os.path.exists(p)]
        (state / "probe.json").write_text(json.dumps({"read": [*SECRETS, *host], "dial": dial, "name": "localhost"}))
        os.chmod(state / "probe.json", 0o644)
        # first without any limit, as root: the test itself must be able to see what it is about to call impossible
        env = {**os.environ, "STATE_DIRECTORY": str(state)}
        subprocess.run([os.environ["PROBE_BIN"]], env=env, check=True, timeout=120)
        free = json.loads((state / "probe-result.json").read_text())
        assert set(SECRETS) <= set(free["read"]) and f"tcp 127.0.0.1:{other.getsockname()[1]}" in free["reached"] and "inet" in free["sockets"]
        (state / "probe-result.json").unlink()
        # the same program in the importer's place, started by the importer's own unit
        shutil.copy(os.environ["PROBE_BIN"], BIN)
        sh("systemctl", "start", NAME + ".service")
        got = json.loads((state / "probe-result.json").read_text())
    print("taken over:", json.dumps(got))
    assert got["uid"] == int(sh("id", "-u", ACCOUNT).stdout)
    for nothing in ("read", "reached", "sockets", "local sockets", "wrote", "gained"):
        assert nothing not in got, (nothing, got[nothing])
    cred = f"/run/credentials/{NAME}.service"
    allowed = {f"{cred}/{x}" for x in ("config", "certificate", "private-key", "token", "manager-ca")} | {BIN, f"/run/{NAME}/link.sock"} | {str(state / x) for x in os.listdir(state) if x != "probe-result.json"}
    assert {p for p in got["sees"] if not p.startswith("/run/host/")} == allowed, got["sees"]
    assert got["processes"] == 1 and got["link"] == "localhost"                # the one way out ends at the manager
    # the way out is for that account only
    connect = "import socket; s = socket.socket(socket.AF_UNIX); s.connect('/run/%s/link.sock')" % NAME
    r = sh("setpriv", "--reuid=nobody", "--clear-groups", "/usr/bin/python3", "-c", connect, ok=False)
    assert r.returncode != 0 and "PermissionError" in r.stderr, r.stderr
    show = sh("systemctl", "show", NAME + "-link.service", "-p", "ExecStart").stdout
    assert f"127.0.0.1:{port}" in show

    # the real program again, with limits taken away one by one: it notices, reads nothing and sends nothing
    shutil.copy(os.environ["IMPORTER_BIN"], BIN)
    for x in ("probe.json", "probe-result.json"):
        (state / x).unlink()
    files(46)
    before = w.certs()[0]["current"]["number"]
    drop = pathlib.Path(f"/etc/systemd/system/{NAME}.service.d")
    for what in ("CapabilityBoundingSet=CAP_DAC_READ_SEARCH\nAmbientCapabilities=CAP_DAC_READ_SEARCH", "PrivateNetwork=no\nRestrictAddressFamilies=", "RestrictAddressFamilies=\nRestrictAddressFamilies=AF_UNIX AF_INET",
                 "RootDirectory=", "SupplementaryGroups=daemon", "User=root\nGroup=root", "SystemCallFilter=\nRestrictAddressFamilies=\nMemoryDenyWriteExecute=no"):
        drop.mkdir(exist_ok=True)
        (drop / "weaker.conf").write_text("[Service]\n" + what + "\n")
        sh("systemctl", "daemon-reload")
        sh("systemctl", "reset-failed", NAME + ".service", ok=False)               # systemd's own limit on starts must not answer for the importer
        (state / "status.json").unlink(missing_ok=True)
        assert sh("systemctl", "start", NAME + ".service", ok=False).returncode != 0, what
        assert status().get("outcome") == "not_confined" and "leaf_fingerprint" not in status(), (what, status())
        assert w.certs()[0]["current"]["number"] == before
    shutil.rmtree(drop)
    sh("systemctl", "daemon-reload")
    sh("systemctl", "reset-failed", NAME + ".service", ok=False)
    # a file it is given is gone: it does not start, and says so
    (live / "privkey.pem").rename(live / "elsewhere")
    r = sh(BIN, "check", ok=False)
    assert r.returncode != 0 and "could not start" in r.stderr, r.stderr
    assert sh("systemctl", "start", NAME + ".service", ok=False).returncode != 0 and "did not start: a file" in sh(BIN, "status").stderr
    (live / "elsewhere").rename(live / "privkey.pem")
    # and with everything in place, by hand, through the same unit
    r = sh(BIN, "run")
    assert status()["outcome"] == "imported" and status()["generation"] == before + 1 and '"outcome": "imported"' in r.stdout
