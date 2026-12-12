"""A second copy of every backup, somewhere other than this machine.

Three kinds of destination:
  folder  a directory. NFS and SMB shares mounted on the host (and passed to the container) are folders too.
  s3      S3 or anything that speaks S3: MinIO, Backblaze B2, Wasabi, Cloudflare R2, Garage ...
  smb     a Windows/Samba share, reached directly without mounting it.

The copy is made right after the local backup. If it fails, the local backup still stands and the
failure is reported like any other backup failure. Passwords and keys are stored encrypted.
"""
from __future__ import annotations

import logging
import os
import shutil
from pathlib import Path, PurePosixPath

from sqlmodel import Session

from .models import AppSetting
from .security import decrypt_secret, encrypt_secret

logger = logging.getLogger("adguard_admin.backup.offsite")

KEY = "backup_offsite"
KINDS = ("none", "folder", "s3", "smb")
DEFAULT_KEEP = 30
_TEST_NAME = ".adguard-admin-write-test"


class OffsiteError(Exception):
    """Something the admin can act on; the message is shown as is."""


# --------------------------------------------------------------------------- #
# settings
# --------------------------------------------------------------------------- #
def _clean_path(value: str) -> str:
    parts = [p for p in (value or "").replace("\\", "/").split("/") if p and p not in (".", "..")]
    return "/".join(parts)


def _raw(session: Session) -> dict:
    row = session.get(AppSetting, KEY)
    return dict(row.value) if row and isinstance(row.value, dict) else {}


def get_config(session: Session) -> dict:
    """What is saved, with secrets reduced to "is one set"."""
    raw = _raw(session)
    kind = raw.get("kind") if raw.get("kind") in KINDS else "none"
    keep = raw.get("keep")
    return {
        "kind": kind,
        "keep": keep if isinstance(keep, int) and 1 <= keep <= 3650 else DEFAULT_KEEP,
        "folder": {"path": str(raw.get("folder", {}).get("path", ""))},
        "s3": {
            "endpoint": str(raw.get("s3", {}).get("endpoint", "")),
            "region": str(raw.get("s3", {}).get("region", "")),
            "bucket": str(raw.get("s3", {}).get("bucket", "")),
            "prefix": str(raw.get("s3", {}).get("prefix", "")),
            "access_key": str(raw.get("s3", {}).get("access_key", "")),
            "path_style": bool(raw.get("s3", {}).get("path_style", False)),
            "has_secret": bool(raw.get("s3", {}).get("secret_enc")),
        },
        "smb": {
            "host": str(raw.get("smb", {}).get("host", "")),
            "port": int(raw.get("smb", {}).get("port") or 445),
            "share": str(raw.get("smb", {}).get("share", "")),
            "path": str(raw.get("smb", {}).get("path", "")),
            "username": str(raw.get("smb", {}).get("username", "")),
            "has_password": bool(raw.get("smb", {}).get("password_enc")),
        },
    }


def merge_config(session: Session, data: dict) -> dict:
    """Combine what the form sent with what is saved. A secret that is missing or None is kept."""
    old = _raw(session)
    kind = data.get("kind", "none")
    if kind not in KINDS:
        raise OffsiteError("Choose where to copy the backups")
    new: dict = {"kind": kind, "keep": int(data.get("keep") or DEFAULT_KEEP)}
    if not 1 <= new["keep"] <= 3650:
        raise OffsiteError("Keep between 1 and 3650 copies")

    f = data.get("folder") or {}
    new["folder"] = {"path": str(f.get("path", "")).strip()}

    s = data.get("s3") or {}
    old_s = old.get("s3", {})
    secret = s.get("secret_key")
    new["s3"] = {
        "endpoint": str(s.get("endpoint", "")).strip(),
        "region": str(s.get("region", "")).strip(),
        "bucket": str(s.get("bucket", "")).strip(),
        "prefix": _clean_path(str(s.get("prefix", ""))),
        "access_key": str(s.get("access_key", "")).strip(),
        "path_style": bool(s.get("path_style", False)),
        "secret_enc": encrypt_secret(secret) if secret else old_s.get("secret_enc", ""),
    }

    m = data.get("smb") or {}
    old_m = old.get("smb", {})
    pw = m.get("password")
    try:
        port = int(m.get("port") or 445)
    except (TypeError, ValueError):
        raise OffsiteError("The SMB port must be a number")
    new["smb"] = {
        "host": str(m.get("host", "")).strip(),
        "port": port,
        "share": str(m.get("share", "")).strip().strip("/\\"),
        "path": _clean_path(str(m.get("path", ""))),
        "username": str(m.get("username", "")).strip(),
        "password_enc": encrypt_secret(pw) if pw else old_m.get("password_enc", ""),
    }
    _validate(new)
    return new


def _validate(cfg: dict) -> None:
    kind = cfg["kind"]
    if kind == "folder":
        p = cfg["folder"]["path"]
        if not p:
            raise OffsiteError("Enter the folder to copy the backups to")
        if not os.path.isabs(p):
            raise OffsiteError("The folder must be a full path, like /backups")
    elif kind == "s3":
        s = cfg["s3"]
        if not s["bucket"]:
            raise OffsiteError("Enter the bucket name")
        if not s["access_key"] or not s["secret_enc"]:
            raise OffsiteError("Enter the access key and the secret key")
        if s["endpoint"] and not s["endpoint"].startswith(("http://", "https://")):
            raise OffsiteError("The endpoint must start with https:// (or http://)")
    elif kind == "smb":
        m = cfg["smb"]
        if not m["host"] or not m["share"]:
            raise OffsiteError("Enter the server and the share name")
        if not m["username"] or not m["password_enc"]:
            raise OffsiteError("Enter the user name and the password")


def save_config(session: Session, cfg: dict) -> None:
    row = session.get(AppSetting, KEY)
    if row is None:
        row = AppSetting(key=KEY, value=cfg)
    else:
        row.value = cfg
    session.add(row)
    session.commit()


def active(session: Session) -> bool:
    return get_config(session)["kind"] != "none"


# --------------------------------------------------------------------------- #
# the destinations
# --------------------------------------------------------------------------- #
class _Target:
    def put(self, local: Path, name: str) -> None: ...
    def names(self) -> list[str]: ...
    def delete(self, name: str) -> None: ...

    def test(self) -> None:
        tmp = Path(os.path.join(os.environ.get("TMPDIR", "/tmp"), _TEST_NAME))
        tmp.write_text("ok")
        try:
            self.put(tmp, _TEST_NAME)
            self.delete(_TEST_NAME)
        finally:
            tmp.unlink(missing_ok=True)


class _Folder(_Target):
    def __init__(self, cfg: dict):
        self.dir = Path(cfg["folder"]["path"])

    def _ensure(self) -> None:
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise OffsiteError(f"Cannot use the folder {self.dir}: {exc.strerror or exc}") from exc

    def put(self, local, name):
        self._ensure()
        tmp = self.dir / (name + ".part")
        try:
            shutil.copyfile(local, tmp)
            os.replace(tmp, self.dir / name)
        except OSError as exc:
            tmp.unlink(missing_ok=True)
            raise OffsiteError(f"Could not write to {self.dir}: {exc.strerror or exc}") from exc

    def names(self):
        self._ensure()
        return sorted(p.name for p in self.dir.iterdir() if p.is_file())

    def delete(self, name):
        try:
            (self.dir / name).unlink()
        except OSError as exc:
            raise OffsiteError(f"Could not remove {name}: {exc.strerror or exc}") from exc


class _S3(_Target):
    def __init__(self, cfg: dict):
        s = cfg["s3"]
        self.bucket = s["bucket"]
        self.prefix = s["prefix"]
        try:
            import boto3
            from botocore.config import Config
        except ImportError as exc:  # pragma: no cover
            raise OffsiteError("S3 support is not installed in this image") from exc
        self.client = boto3.client(
            "s3",
            endpoint_url=s["endpoint"] or None,
            region_name=s["region"] or None,
            aws_access_key_id=s["access_key"],
            aws_secret_access_key=decrypt_secret(s["secret_enc"]),
            config=Config(signature_version="s3v4", s3={"addressing_style": "path" if s["path_style"] else "auto"},
                          connect_timeout=15, read_timeout=60, retries={"max_attempts": 2}),
        )

    def _key(self, name: str) -> str:
        return f"{self.prefix}/{name}" if self.prefix else name

    def _wrap(self, what: str, exc: Exception) -> OffsiteError:
        text = str(exc)
        if hasattr(exc, "response"):
            err = (exc.response or {}).get("Error", {})
            text = f"{err.get('Code', '')} {err.get('Message', '')}".strip() or text
        return OffsiteError(f"{what}: {text}")

    def put(self, local, name):
        try:
            self.client.upload_file(str(local), self.bucket, self._key(name))
        except Exception as exc:
            raise self._wrap("Could not upload to the bucket", exc) from exc

    def names(self):
        out: list[str] = []
        try:
            pager = self.client.get_paginator("list_objects_v2")
            for page in pager.paginate(Bucket=self.bucket, Prefix=(self.prefix + "/") if self.prefix else ""):
                for obj in page.get("Contents", []):
                    rest = obj["Key"][len(self.prefix) + 1:] if self.prefix else obj["Key"]
                    if rest and "/" not in rest:
                        out.append(rest)
        except Exception as exc:
            raise self._wrap("Could not list the bucket", exc) from exc
        return sorted(out)

    def delete(self, name):
        try:
            self.client.delete_object(Bucket=self.bucket, Key=self._key(name))
        except Exception as exc:
            raise self._wrap("Could not remove the file", exc) from exc


class _Smb(_Target):
    def __init__(self, cfg: dict):
        m = cfg["smb"]
        self.m = m
        self.password = decrypt_secret(m["password_enc"])
        base = f"\\\\{m['host']}\\{m['share']}"
        sub = str(PurePosixPath(m["path"])).replace("/", "\\") if m["path"] else ""
        self.base = base + ("\\" + sub if sub and sub != "." else "")

    def _client(self):
        try:
            import smbclient
        except ImportError as exc:  # pragma: no cover
            raise OffsiteError("SMB support is not installed in this image") from exc
        try:
            smbclient.register_session(self.m["host"], username=self.m["username"], password=self.password,
                                       port=self.m["port"], connection_timeout=15)
        except Exception as exc:
            raise OffsiteError(f"Could not sign in to the share: {exc}") from exc
        return smbclient

    def put(self, local, name):
        c = self._client()
        try:
            c.makedirs(self.base, exist_ok=True)
            tmp = f"{self.base}\\{name}.part"
            with open(local, "rb") as fi, c.open_file(tmp, mode="wb") as fo:
                shutil.copyfileobj(fi, fo, 1024 * 1024)
            try:
                c.remove(f"{self.base}\\{name}")
            except Exception:
                pass
            c.rename(tmp, f"{self.base}\\{name}")
        except OffsiteError:
            raise
        except Exception as exc:
            raise OffsiteError(f"Could not write to the share: {exc}") from exc

    def names(self):
        c = self._client()
        try:
            c.makedirs(self.base, exist_ok=True)
            return sorted(n for n in c.listdir(self.base) if not n.endswith(".part"))
        except Exception as exc:
            raise OffsiteError(f"Could not list the share: {exc}") from exc

    def delete(self, name):
        c = self._client()
        try:
            c.remove(f"{self.base}\\{name}")
        except Exception as exc:
            raise OffsiteError(f"Could not remove {name}: {exc}") from exc


def target_for(cfg: dict) -> _Target:
    kind = cfg["kind"]
    if kind == "folder":
        return _Folder(cfg)
    if kind == "s3":
        return _S3(cfg)
    if kind == "smb":
        return _Smb(cfg)
    raise OffsiteError("No off-server copy is set up")


# --------------------------------------------------------------------------- #
# using them
# --------------------------------------------------------------------------- #
def test(cfg: dict) -> None:
    """Write a small file, delete it again. Raises OffsiteError with a readable reason."""
    target_for(cfg).test()


def push(session: Session, local: Path, name: str, name_re) -> dict | None:
    """Copy one finished backup, then trim old automatic copies. Returns None when no copy is set up."""
    cfg = _raw(session)
    if cfg.get("kind", "none") not in KINDS or cfg.get("kind", "none") == "none":
        return None
    target = target_for(cfg)                      # the stored form already holds the encrypted secrets
    target.put(local, name)
    sums = local.with_name(local.name + ".sha256")
    if sums.is_file():                           # the checksum goes along, so the copy can be checked there too
        target.put(sums, name + ".sha256")
    removed = 0
    keep = get_config(session)["keep"]
    mine = sorted((n for n in target.names() if name_re.match(n) and n.endswith("-auto.db.gz")), reverse=True)
    for old in mine[keep:]:
        try:
            target.delete(old)
            try:
                target.delete(old + ".sha256")
            except OffsiteError:
                pass
            removed += 1
        except OffsiteError:
            logger.warning("Could not trim the old off-server copy %s", old)
    return {"name": name, "removed": removed}


def listing(session: Session, name_re) -> list[str]:
    cfg = _raw(session)
    if cfg.get("kind", "none") == "none":
        return []
    return sorted((n for n in target_for(cfg).names() if name_re.match(n)), reverse=True)
