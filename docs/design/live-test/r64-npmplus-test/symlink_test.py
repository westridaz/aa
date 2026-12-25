"""Stage 1 pre-check, synthetic certificates only: the installed, confined importer follows certbot's links, exactly as on the sync host.

/opt/npmplus/tls/certbot/live/npm-1/{fullchain,privkey}.pem -> ../../archive/npm-1/{fullchain,privkey}N.pem

Only on a throw-away machine, from backend/:  AA_THROWAWAY=yes IMPORTER_BIN=... python -m pytest -rP --rootdir . ../docs/design/live-test/r64-npmplus-test/symlink_test.py
"""
import os
import pathlib
import shutil

import pytest

from tests.boundary_cert_importer import world  # noqa: F401
from tests.systemd_cert_importer import BIN, NAME, sh, status, until

pytestmark = pytest.mark.skipif(os.environ.get("AA_THROWAWAY") != "yes" or os.geteuid() != 0, reason="only on a throw-away machine")
TLS = pathlib.Path("/opt/npmplus/tls/certbot")
LIVE, ARCH = TLS / "live/npm-1", TLS / "archive/npm-1"


def test_links_are_followed_at_every_run(world):  # noqa: F811
    w, n = world, 0
    assert not TLS.exists()
    shutil.copy(os.environ["IMPORTER_BIN"], BIN)
    os.chmod(BIN, 0o755)
    for d in (LIVE, ARCH):
        d.mkdir(parents=True)
    for d in (TLS / "live", TLS / "archive", LIVE, ARCH):
        d.chmod(0o700)
    ca = pathlib.Path("/usr/local/share/test-ca.pem")
    ca.write_text((w.dir / "web-ca.pem").read_text())
    w.source()

    def write(days, since=0.0):
        nonlocal n
        n += 1
        w.files(days, since)
        for f in ("fullchain", "privkey"):
            t = ARCH / f"{f}{n}.pem"
            t.write_text((w.dir / f"{f}.pem").read_text())
            t.chmod(0o600)

    def move(*names):
        for f in names:
            (LIVE / ".new").symlink_to(f"../../archive/npm-1/{f}{n}.pem")
            os.replace(LIVE / ".new", LIVE / f"{f}.pem")

    def shape():
        return {str(p): (oct(p.lstat().st_mode), p.lstat().st_uid, p.lstat().st_gid) for p in sorted(TLS.rglob("*"))}
    try:
        write(90, -15)
        move("fullchain", "privkey")
        sh(BIN, "setup", "--manager-url", w.base, "--source-id", str(w.src["id"]), "--certificate", str(LIVE / "fullchain.pem"), "--private-key", str(LIVE / "privkey.pem"),
           "--manager-ca", str(ca), "--manager-address", "127.0.0.1", "--interval", "1")
        sh(BIN, "set-token", stdin=w.src["token"])
        before = shape()
        sh(BIN, "check")
        assert w.certs() == []
        sh(BIN, "enable")
        until("the first import", 90, lambda: status().get("generation") == 1)
        unit = pathlib.Path(f"/etc/systemd/system/{NAME}.service").read_text()
        assert f"{LIVE}/fullchain.pem" in unit and "archive" not in unit and "archive" not in pathlib.Path(f"/etc/{NAME}/config.json").read_text()
        print("generation 1 through the links; the unit names the links, not their targets")
        assert shape() == before
        write(45)                                                   # a renewal, seen between the two moves of certbot
        move("privkey")
        until("the half-made renewal is refused", 150, lambda: status().get("outcome") == "pair_mismatch")
        assert w.certs()[0]["current"]["number"] == 1
        print("one link moved, the other not: refused, generation 1 stays")
        move("fullchain")
        until("the renewal", 150, lambda: status().get("generation") == 2)
        assert w.certs()[0]["current"]["number"] == 2
        print("both links moved: generation 2 by the timer, nothing restarted or set up again")
        for p in ARCH.glob("*1.pem"):                               # certbot may also clean up old files
            p.unlink()
        write(45)
        move("fullchain", "privkey")
        until("the next renewal", 150, lambda: status().get("generation") == 3)
        assert all(v[0][-3:] in ("600", "700", "777") and v[1:] == (0, 0) for v in shape().values())
        print("old target deleted, links moved again: generation 3; owners and modes as before")
    finally:
        sh(BIN, "remove", "--purge", ok=False)
        pathlib.Path(BIN).unlink(missing_ok=True)
        ca.unlink(missing_ok=True)
        shutil.rmtree("/opt/npmplus", ignore_errors=True)
