"""The off-server copy: a folder, S3 (faked), and the settings around them."""
from __future__ import annotations

import pytest

from app import backup, backup_offsite
from app.models import Role
from tests.conftest import make_user


@pytest.fixture(autouse=True)
def _folder(tmp_path, monkeypatch):
    monkeypatch.setattr(backup.settings, "backup_dir", str(tmp_path / "backups"))


def _folder_cfg(path, keep=30):
    return {"kind": "folder", "keep": keep, "folder": {"path": str(path)}}


def test_settings_validate_and_secrets_stay_hidden(client, session, admin_headers, tmp_path):
    assert client.put("/api/backups/offsite", json={"kind": "folder", "folder": {"path": "relative"}}, headers=admin_headers).status_code == 422
    assert client.put("/api/backups/offsite", json={"kind": "s3", "s3": {"bucket": "b"}}, headers=admin_headers).status_code == 422
    r = client.put("/api/backups/offsite", json={"kind": "s3", "keep": 7, "s3": {"bucket": "b", "access_key": "AK", "secret_key": "topsecret", "prefix": "/a/../b/"}}, headers=admin_headers)
    assert r.status_code == 200
    o = r.json()["offsite"]
    assert o["kind"] == "s3" and o["keep"] == 7 and o["s3"]["has_secret"] and o["s3"]["prefix"] == "a/b"
    assert "topsecret" not in r.text
    # saving again without a secret keeps the saved one
    r = client.put("/api/backups/offsite", json={"kind": "s3", "s3": {"bucket": "other", "access_key": "AK"}}, headers=admin_headers)
    assert r.status_code == 200 and r.json()["offsite"]["s3"]["has_secret"]


def test_only_admins_touch_it(client, session):
    make_user(session, "ed", Role.editor)
    from tests.conftest import auth_headers
    h = auth_headers(client, "ed", "pw-for-tests-123")
    assert client.put("/api/backups/offsite", json={"kind": "none"}, headers=h).status_code == 403
    assert client.post("/api/backups/offsite/test", json={"kind": "none"}, headers=h).status_code == 403


def test_a_folder_gets_every_backup_and_old_automatic_ones_go(client, session, admin_headers, tmp_path):
    dest = tmp_path / "nas"
    assert client.put("/api/backups/offsite", json={"kind": "folder", "keep": 2, "folder": {"path": str(dest)}}, headers=admin_headers).status_code == 200
    assert client.post("/api/backups/offsite/test", json={"kind": "folder", "folder": {"path": str(dest)}}, headers=admin_headers).json() == {"ok": True}
    assert not (dest / backup_offsite._TEST_NAME).exists()
    for _ in range(3):
        made = backup.create_backup("auto")
        assert backup.offsite_copy(session, made["name"]) is None
        import time
        time.sleep(1.1)
    manual = backup.create_backup("manual")
    assert backup.offsite_copy(session, manual["name"]) is None
    names = sorted(p.name for p in dest.iterdir())
    assert len([n for n in names if n.endswith("-auto.db.gz")]) == 2          # trimmed to keep=2
    assert manual["name"] in names                                              # manual copies are never trimmed
    state = backup.get_state(session)
    assert state["offsite_ok_name"] == manual["name"] and not state.get("offsite_error")


def test_a_failing_destination_is_reported_not_fatal(session, tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    cfg = backup_offsite.merge_config(session, _folder_cfg(blocker / "sub"))
    backup_offsite.save_config(session, cfg)
    made = backup.create_backup("manual")
    problem = backup.offsite_copy(session, made["name"])
    assert problem and "folder" in problem.lower()
    assert backup.get_state(session)["offsite_error"] == problem
    assert (backup.backup_dir() / made["name"]).exists()                        # the local backup stands


def test_the_schedule_tells_you_once_when_only_the_copy_fails(session, tmp_path, monkeypatch):
    from datetime import datetime, timezone
    sent = []
    monkeypatch.setattr("app.alerts.notify_backup_failed", lambda msg: sent.append(msg))
    monkeypatch.setattr("app.alerts.notify_backup_done", lambda name: None)
    blocker = tmp_path / "file"
    blocker.write_text("x")
    backup_offsite.save_config(session, backup_offsite.merge_config(session, _folder_cfg(blocker / "sub")))
    backup.save_settings(session, {"enabled": True, "time": "03:00", "timezone": "UTC", "keep": 5})
    assert backup.run_scheduled(datetime(2026, 12, 12, 4, 0, tzinfo=timezone.utc))
    assert len(sent) == 1 and "off the server" in sent[0]


def test_s3_round_trip_with_a_fake_bucket(session, monkeypatch):
    moto = pytest.importorskip("moto")
    import boto3
    with moto.mock_aws():
        boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="backups-test")
        cfg = backup_offsite.merge_config(session, {"kind": "s3", "keep": 1, "s3": {"bucket": "backups-test", "region": "us-east-1", "access_key": "AK", "secret_key": "SK", "prefix": "adguard"}})
        backup_offsite.test(cfg)
        backup_offsite.save_config(session, cfg)
        a = backup.create_backup("auto")
        assert backup.offsite_copy(session, a["name"]) is None
        import time
        time.sleep(1.1)
        b = backup.create_backup("auto")
        assert backup.offsite_copy(session, b["name"]) is None
        assert backup_offsite.listing(session, backup.NAME_RE) == [b["name"]]   # keep=1 trimmed the older one
        keys = [o["Key"] for o in boto3.client("s3", region_name="us-east-1").list_objects_v2(Bucket="backups-test")["Contents"]]
        assert sorted(keys) == [f"adguard/{b['name']}", f"adguard/{b['name']}.sha256"]   # the checksum travels with it; the old pair is gone


def test_s3_errors_are_readable(session):
    moto = pytest.importorskip("moto")
    with moto.mock_aws():
        cfg = backup_offsite.merge_config(session, {"kind": "s3", "s3": {"bucket": "nope", "region": "us-east-1", "access_key": "AK", "secret_key": "SK"}})
        with pytest.raises(backup_offsite.OffsiteError) as e:
            backup_offsite.test(cfg)
        assert "NoSuchBucket" in str(e.value)


def test_smb_settings_validate_and_hide_the_password(client, admin_headers):
    r = client.put("/api/backups/offsite", json={"kind": "smb", "smb": {"host": "nas", "share": "backups"}}, headers=admin_headers)
    assert r.status_code == 422
    r = client.put("/api/backups/offsite", json={"kind": "smb", "smb": {"host": "nas", "share": "/backups/", "path": "adguard", "username": "u", "password": "pw-secret"}}, headers=admin_headers)
    assert r.status_code == 200
    s = r.json()["offsite"]["smb"]
    assert s["share"] == "backups" and s["has_password"] and "pw-secret" not in r.text
