"""The off-server copies (the 3-2-1 rule): several destinations, a folder, S3 (faked), and the settings around them."""
from __future__ import annotations

import time

import pytest

from app import backup, backup_offsite
from app.models import Role
from tests.conftest import auth_headers, make_user


@pytest.fixture(autouse=True)
def _folder(tmp_path, monkeypatch):
    monkeypatch.setattr(backup.settings, "backup_dir", str(tmp_path / "backups"))


def _folder_body(path, **over):
    return {"kind": "folder", "name": "NAS folder", "keep": 30, "folder": {"path": str(path)}, **over}


def _add(client, h, body):
    r = client.post("/api/backups/offsite", json=body, headers=h)
    assert r.status_code == 200, r.text
    return r.json()["offsite"]


def test_settings_validate_and_secrets_stay_hidden(client, admin_headers):
    assert client.post("/api/backups/offsite", json={"kind": "folder", "folder": {"path": "relative"}}, headers=admin_headers).status_code == 422
    assert client.post("/api/backups/offsite", json={"kind": "s3", "s3": {"bucket": "b"}}, headers=admin_headers).status_code == 422
    assert client.post("/api/backups/offsite", json={"kind": "tape"}, headers=admin_headers).status_code == 422
    r = client.post("/api/backups/offsite", json={"kind": "s3", "name": "Cloud", "keep": 7, "s3": {"bucket": "b", "access_key": "AK", "secret_key": "topsecret", "prefix": "/a/../b/"}}, headers=admin_headers)
    assert r.status_code == 200 and "topsecret" not in r.text
    d = r.json()["offsite"][0]
    assert d["name"] == "Cloud" and d["keep"] == 7 and d["s3"]["has_secret"] and d["s3"]["prefix"] == "a/b" and d["summary"].startswith("s3://b/a/b")
    # editing without a secret keeps the saved one
    r = client.put(f"/api/backups/offsite/{d['id']}", json={"kind": "s3", "name": "Cloud", "s3": {"bucket": "other", "access_key": "AK"}}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["offsite"][0]["s3"]["has_secret"] and r.json()["offsite"][0]["s3"]["bucket"] == "other"


def test_there_can_be_several_and_they_can_be_removed(client, admin_headers, tmp_path):
    _add(client, admin_headers, _folder_body(tmp_path / "a", name="First"))
    dests = _add(client, admin_headers, _folder_body(tmp_path / "b", name="Second"))
    assert [d["name"] for d in dests] == ["First", "Second"] and dests[0]["id"] != dests[1]["id"]
    r = client.delete(f"/api/backups/offsite/{dests[0]['id']}", headers=admin_headers)
    assert [d["name"] for d in r.json()["offsite"]] == ["Second"]
    assert client.delete("/api/backups/offsite/nope", headers=admin_headers).status_code == 404
    assert client.put("/api/backups/offsite/nope", json=_folder_body(tmp_path), headers=admin_headers).status_code == 404


def test_only_admins_touch_it(client, session):
    make_user(session, "ed", Role.editor)
    h = auth_headers(client, "ed", "pw-for-tests-123")
    assert client.post("/api/backups/offsite", json={"kind": "folder"}, headers=h).status_code == 403
    assert client.post("/api/backups/offsite/test", json={"kind": "folder"}, headers=h).status_code == 403
    assert client.delete("/api/backups/offsite/x", headers=h).status_code == 403


def test_every_enabled_destination_gets_the_backup_and_old_automatic_ones_go(client, session, admin_headers, tmp_path):
    one, two, off = tmp_path / "nas", tmp_path / "usb", tmp_path / "off"
    _add(client, admin_headers, _folder_body(one, name="NAS", keep=2))
    _add(client, admin_headers, _folder_body(two, name="USB", keep=5))
    _add(client, admin_headers, _folder_body(off, name="Paused", enabled=False))
    assert client.post("/api/backups/offsite/test", json=_folder_body(one), headers=admin_headers).json() == {"ok": True}
    assert not (one / backup_offsite._TEST_NAME).exists()
    for _ in range(3):
        made = backup.create_backup("auto")
        assert backup.offsite_copy(session, made["name"]) == []
        time.sleep(1.1)
    manual = backup.create_backup("manual")
    assert backup.offsite_copy(session, manual["name"]) == []
    autos = lambda d: [p.name for p in d.iterdir() if p.name.endswith("-auto.db.gz")]  # noqa: E731
    assert len(autos(one)) == 2 and len(autos(two)) == 3                     # each trims to its own keep
    assert (one / manual["name"]).exists() and (one / (manual["name"] + ".sha256")).exists()
    assert not off.exists()                                                    # the paused one was left alone
    status = {d["name"]: d for d in client.get("/api/backups", headers=admin_headers).json()["offsite"]}
    assert status["NAS"]["last_ok_name"] == manual["name"] and status["Paused"]["last_ok_at"] is None
    assert status["NAS"]["last_ok_size"] == manual["size"] and status["NAS"]["last_ok_sha"] == manual["sha256"]   # what the remote copy holds


def test_one_failing_destination_does_not_stop_the_others(client, session, admin_headers, tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    _add(client, admin_headers, _folder_body(blocker / "sub", name="Broken"))
    ok = tmp_path / "ok"
    _add(client, admin_headers, _folder_body(ok, name="Fine"))
    made = backup.create_backup("manual")
    problems = backup.offsite_copy(session, made["name"])
    assert [p["name"] for p in problems] == ["Broken"]
    assert (ok / made["name"]).exists() and (backup.backup_dir() / made["name"]).exists()
    status = {d["name"]: d for d in client.get("/api/backups", headers=admin_headers).json()["offsite"]}
    assert status["Broken"]["last_error"] and status["Fine"]["last_error"] is None


def test_one_destination_can_be_copied_to_on_demand(client, session, admin_headers, tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    _add(client, admin_headers, _folder_body(a, name="A", enabled=False))
    dests = _add(client, admin_headers, _folder_body(b, name="B", enabled=False))
    made = backup.create_backup("manual")
    assert client.post(f"/api/backups/{made['name']}/offsite", headers=admin_headers).status_code == 400   # nothing enabled
    assert client.post(f"/api/backups/{made['name']}/offsite?dest={dests[1]['id']}", headers=admin_headers).status_code == 200
    assert (b / made["name"]).exists() and not a.exists()
    assert client.post(f"/api/backups/{made['name']}/offsite?dest=nope", headers=admin_headers).status_code == 404


def test_the_schedule_tells_you_once_when_only_the_copy_fails(session, tmp_path, monkeypatch):
    from datetime import datetime, timezone
    sent = []
    monkeypatch.setattr("app.alerts.notify_backup_failed", lambda msg: sent.append(msg))
    monkeypatch.setattr("app.alerts.notify_backup_done", lambda name: None)
    blocker = tmp_path / "file"
    blocker.write_text("x")
    dest = backup_offsite.build(None, _folder_body(blocker / "sub", name="Broken"))
    backup_offsite.save(session, [dest])
    backup.save_settings(session, {"enabled": True, "time": "03:00", "timezone": "UTC", "keep": 5})
    assert backup.run_scheduled(datetime(2026, 12, 12, 4, 0, tzinfo=timezone.utc))
    assert len(sent) == 1 and "off the server" in sent[0] and "Broken" in sent[0]


def test_the_first_version_of_the_setting_becomes_one_destination(session, tmp_path):
    from app.models import AppSetting
    session.add(AppSetting(key=backup_offsite.KEY, value={"kind": "folder", "keep": 12, "folder": {"path": str(tmp_path / "old")}}))
    session.commit()
    (d,) = backup_offsite.load(session)
    assert d["kind"] == "folder" and d["keep"] == 12 and d["enabled"] and d["id"]
    assert backup_offsite.active(session)


def test_s3_round_trip_with_a_fake_bucket(session):
    moto = pytest.importorskip("moto")
    import boto3
    with moto.mock_aws():
        boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="backups-test")
        cfg = backup_offsite.build(None, {"kind": "s3", "keep": 1, "s3": {"bucket": "backups-test", "region": "us-east-1", "access_key": "AK", "secret_key": "SK", "prefix": "adguard"}})
        backup_offsite.test(cfg)
        backup_offsite.save(session, [cfg])
        a = backup.create_backup("auto")
        assert backup.offsite_copy(session, a["name"]) == []
        time.sleep(1.1)
        b = backup.create_backup("auto")
        assert backup.offsite_copy(session, b["name"]) == []
        keys = [o["Key"] for o in boto3.client("s3", region_name="us-east-1").list_objects_v2(Bucket="backups-test")["Contents"]]
        assert sorted(keys) == [f"adguard/{b['name']}", f"adguard/{b['name']}.sha256"]   # keep=1: the older pair is gone


def test_s3_errors_are_readable():
    moto = pytest.importorskip("moto")
    with moto.mock_aws():
        cfg = backup_offsite.build(None, {"kind": "s3", "s3": {"bucket": "nope", "region": "us-east-1", "access_key": "AK", "secret_key": "SK"}})
        with pytest.raises(backup_offsite.OffsiteError) as e:
            backup_offsite.test(cfg)
        assert "NoSuchBucket" in str(e.value)


def test_smb_settings_validate_and_hide_the_password(client, admin_headers):
    assert client.post("/api/backups/offsite", json={"kind": "smb", "smb": {"host": "nas", "share": "backups"}}, headers=admin_headers).status_code == 422
    r = client.post("/api/backups/offsite", json={"kind": "smb", "name": "Synology", "smb": {"host": "10.0.40.10", "share": "/backup/", "path": "adguard-admin/development", "username": "svc", "password": "pw-secret"}}, headers=admin_headers)
    assert r.status_code == 200 and "pw-secret" not in r.text
    d = r.json()["offsite"][0]
    assert d["smb"]["share"] == "backup" and d["smb"]["has_password"] and d["summary"] == "smb://10.0.40.10/backup/adguard-admin/development"


def test_a_copy_is_read_back_and_compared(client, session, admin_headers, tmp_path, monkeypatch):
    good = tmp_path / "good"
    _add(client, admin_headers, _folder_body(good, name="Good"))
    made = backup.create_backup("manual")
    assert backup.offsite_copy(session, made["name"]) == []
    import hashlib
    assert hashlib.sha256((good / made["name"]).read_bytes()).hexdigest() == made["sha256"]

    # a destination that damages what it stores
    real_put = backup_offsite._Folder.put
    bad = tmp_path / "bad"

    def damaging_put(self, local, name):
        real_put(self, local, name)
        if self.dir == bad and name.endswith(".db.gz"):
            with open(self.dir / name, "ab") as f:
                f.write(b"junk")
    monkeypatch.setattr(backup_offsite._Folder, "put", damaging_put)
    _add(client, admin_headers, _folder_body(bad, name="Flaky"))
    problems = backup.offsite_copy(session, made["name"])
    assert [p["name"] for p in problems] == ["Flaky"] and "not identical" in problems[0]["error"]
    assert not (bad / made["name"]).exists()                                   # the damaged copy was removed
    status = {d["name"]: d for d in client.get("/api/backups", headers=admin_headers).json()["offsite"]}
    assert status["Good"]["last_error"] is None and "not identical" in status["Flaky"]["last_error"]


def test_match_local_removes_only_what_is_gone_and_never_everything(tmp_path):
    from app import backup, backup_offsite
    remote = tmp_path / "nas"
    remote.mkdir()
    names = ["adguard-admin-2026120%d-030000-auto.db.gz" % d for d in range(1, 5)]
    for n in names:
        (remote / n).write_bytes(b"x")
        (remote / (n + ".sha256")).write_bytes(b"y")
    (remote / "holiday-photos.zip").write_bytes(b"keep me")                 # not ours: never touched
    dest = {"kind": "folder", "folder": {"path": str(remote)}, "name": "NAS"}
    plan = backup_offsite.mirror_plan(dest, names[2:], backup.NAME_RE)
    assert plan["extra"] == names[:2] and plan["remote"] == 4 and plan["local"] == 2
    removed = backup_offsite.mirror_apply(dest, names[2:], backup.NAME_RE)
    assert removed == names[:2]
    left = sorted(p.name for p in remote.iterdir())
    assert left == sorted(names[2:] + [n + ".sha256" for n in names[2:]] + ["holiday-photos.zip"])
    with pytest.raises(backup_offsite.OffsiteError):                         # no local backups at all
        backup_offsite.mirror_apply(dest, [], backup.NAME_RE)
    with pytest.raises(backup_offsite.OffsiteError):                         # none of the local ones are there
        backup_offsite.mirror_apply(dest, ["adguard-admin-20300101-000000-auto.db.gz"], backup.NAME_RE)
    assert len([p for p in remote.iterdir() if p.name.endswith(".db.gz")]) == 2


def test_match_local_through_the_api(client, session, admin_headers, tmp_path):
    nas = tmp_path / "nas"
    d = _add(client, admin_headers, _folder_body(nas))[0]
    first = backup.create_backup("manual")["name"]
    second = backup.create_backup("manual")["name"]
    for n in (first, second):
        assert client.post(f"/api/backups/{n}/offsite?dest={d['id']}", headers=admin_headers).status_code == 200
    assert client.delete(f"/api/backups/{first}", headers=admin_headers).status_code == 200
    plan = client.get(f"/api/backups/offsite/{d['id']}/sync", headers=admin_headers).json()
    assert plan["extra"] == [first] and plan["local"] == 1
    assert client.post(f"/api/backups/offsite/{d['id']}/sync", json={"confirm": "no"}, headers=admin_headers).status_code == 422
    r = client.post(f"/api/backups/offsite/{d['id']}/sync", json={"confirm": "remove"}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["removed"] == [first]
    assert not (nas / first).exists() and (nas / second).exists()
