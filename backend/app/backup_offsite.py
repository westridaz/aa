"""A second copy of every backup, somewhere other than this machine.

Three kinds of destination:
  folder  a directory. NFS and SMB shares mounted on the host (and passed to the container) are folders too.
  s3      S3 or anything that speaks S3: MinIO, Backblaze B2, Wasabi, Cloudflare R2, Garage ...
  smb     a Windows/Samba share, reached directly without mounting it.

The copy is made right after the local backup. If it fails, the local backup still stands and the
failure is reported like any other backup failure. Passwords and keys are stored encrypted.
"""
from __future__ import annotations

import hashlib
import logging
import os
import secrets
import shutil
from pathlib import Path, PurePosixPath

from sqlmodel import Session

from .models import AppSetting
from .security import decrypt_secret, encrypt_secret

logger = logging.getLogger("adguard_admin.backup.offsite")

KEY = "backup_offsite"
KINDS = ("folder", "s3", "smb")
DEFAULT_KEEP = 30
DEFAULT_WEEKLY = 4
DEFAULT_MONTHLY = 12
_TEST_NAME = ".adguard-admin-write-test"


class OffsiteError(Exception):
    """Something the admin can act on; the message is shown as is."""


# --------------------------------------------------------------------------- #
# settings: a list of destinations, so there can be more than one (3-2-1)
# --------------------------------------------------------------------------- #
MAX_DESTINATIONS = 6


def _clean_path(value: str) -> str:
    parts = [p for p in (value or "").replace("\\", "/").split("/") if p and p not in (".", "..")]
    return "/".join(parts)


def _new_id() -> str:
    return secrets.token_hex(4)


def load(session: Session) -> list[dict]:
    """The saved destinations, secrets still encrypted. The older single-destination form becomes one entry."""
    row = session.get(AppSetting, KEY)
    raw = row.value if row and isinstance(row.value, dict) else {}
    if isinstance(raw.get("destinations"), list):
        return [d for d in raw["destinations"] if isinstance(d, dict) and d.get("kind") in KINDS]
    if raw.get("kind") in KINDS:          # saved by the first version of this feature
        old = dict(raw)
        old.update({"id": _new_id(), "name": DEFAULT_NAMES[raw["kind"]], "enabled": True})
        return [old]
    return []


def save(session: Session, dests: list[dict]) -> None:
    row = session.get(AppSetting, KEY)
    value = {"destinations": dests}
    if row is None:
        row = AppSetting(key=KEY, value=value)
    else:
        row.value = value
    session.add(row)
    session.commit()


DEFAULT_NAMES = {"folder": "Folder", "s3": "S3 bucket", "smb": "Network share"}


def summary(d: dict) -> str:
    """One line saying where a destination points, without any secret."""
    k = d["kind"]
    if k == "folder":
        return d["folder"]["path"]
    if k == "s3":
        s = d["s3"]
        host = s["endpoint"].split("://", 1)[-1].rstrip("/") if s["endpoint"] else "AWS"
        return f"s3://{s['bucket']}" + (f"/{s['prefix']}" if s["prefix"] else "") + f"  ({host})"
    m = d["smb"]
    return f"smb://{m['host']}/{m['share']}" + (f"/{m['path']}" if m["path"] else "")


def view(d: dict, status: dict | None = None) -> dict:
    """A destination as the UI gets it: secrets reduced to "is one set", plus how the last copy went."""
    status = status or {}
    s, m = d.get("s3", {}), d.get("smb", {})
    out = {
        "id": d["id"], "name": d.get("name") or DEFAULT_NAMES[d["kind"]], "enabled": bool(d.get("enabled", True)),
        "kind": d["kind"], "keep": d.get("keep") if isinstance(d.get("keep"), int) else DEFAULT_KEEP,
        "keep_weekly": d.get("keep_weekly") if isinstance(d.get("keep_weekly"), int) else DEFAULT_WEEKLY,
        "keep_monthly": d.get("keep_monthly") if isinstance(d.get("keep_monthly"), int) else DEFAULT_MONTHLY,
        "folder": {"path": str(d.get("folder", {}).get("path", ""))},
        "s3": {"endpoint": str(s.get("endpoint", "")), "region": str(s.get("region", "")), "bucket": str(s.get("bucket", "")), "prefix": str(s.get("prefix", "")),
               "access_key": str(s.get("access_key", "")), "path_style": bool(s.get("path_style", False)), "has_secret": bool(s.get("secret_enc"))},
        "smb": {"host": str(m.get("host", "")), "port": int(m.get("port") or 445), "share": str(m.get("share", "")), "path": str(m.get("path", "")),
                "username": str(m.get("username", "")), "has_password": bool(m.get("password_enc"))},
        "last_ok_at": status.get("ok_at"), "last_ok_name": status.get("ok_name"),
        "last_ok_size": status.get("ok_size"), "last_ok_sha": status.get("ok_sha"),
        "last_error": status.get("error"), "last_error_at": status.get("error_at"),
    }
    out["summary"] = summary(out)
    return out


def build(old: dict | None, data: dict) -> dict:
    """Validate what the form sent and combine it with the saved destination. A secret left empty is kept."""
    old = old or {}
    kind = data.get("kind")
    if kind not in KINDS:
        raise OffsiteError("Choose where to copy the backups")
    try:
        keep = int(data.get("keep") or DEFAULT_KEEP)
    except (TypeError, ValueError):
        raise OffsiteError("Keep between 1 and 3650 copies")
    if not 1 <= keep <= 3650:
        raise OffsiteError("Keep between 1 and 3650 copies")
    try:
        weekly = int(data.get("keep_weekly", old.get("keep_weekly", DEFAULT_WEEKLY)))
        monthly = int(data.get("keep_monthly", old.get("keep_monthly", DEFAULT_MONTHLY)))
    except (TypeError, ValueError):
        raise OffsiteError("Weekly and monthly copies must be numbers")
    if not (0 <= weekly <= 520 and 0 <= monthly <= 240):
        raise OffsiteError("Keep 0 to 520 weekly and 0 to 240 monthly copies")
    name = str(data.get("name") or "").strip()[:40] or DEFAULT_NAMES[kind]
    new: dict = {"id": old.get("id") or _new_id(), "name": name, "enabled": bool(data.get("enabled", True)), "kind": kind, "keep": keep, "keep_weekly": weekly, "keep_monthly": monthly}

    f = data.get("folder") or {}
    new["folder"] = {"path": str(f.get("path", "")).strip()}

    sd = data.get("s3") or {}
    old_s = old.get("s3", {}) if old.get("kind") == "s3" else {}
    secret = sd.get("secret_key")
    new["s3"] = {
        "endpoint": str(sd.get("endpoint", "")).strip(), "region": str(sd.get("region", "")).strip(),
        "bucket": str(sd.get("bucket", "")).strip(), "prefix": _clean_path(str(sd.get("prefix", ""))),
        "access_key": str(sd.get("access_key", "")).strip(), "path_style": bool(sd.get("path_style", False)),
        "secret_enc": encrypt_secret(secret) if secret else old_s.get("secret_enc", ""),
    }

    md = data.get("smb") or {}
    old_m = old.get("smb", {}) if old.get("kind") == "smb" else {}
    pw = md.get("password")
    try:
        port = int(md.get("port") or 445)
    except (TypeError, ValueError):
        raise OffsiteError("The SMB port must be a number")
    new["smb"] = {
        "host": str(md.get("host", "")).strip(), "port": port,
        "share": str(md.get("share", "")).strip().strip("/\\"), "path": _clean_path(str(md.get("path", ""))),
        "username": str(md.get("username", "")).strip(),
        "password_enc": encrypt_secret(pw) if pw else old_m.get("password_enc", ""),
    }
    _validate(new)
    return new


def _refuse_own_folders(path: str) -> None:
    """A copy next to the original protects nothing, and trimming there would touch the local backups."""
    from .backup import backup_dir
    here = Path(os.path.realpath(path))
    local = Path(os.path.realpath(backup_dir()))
    if here == Path(here.anchor):
        raise OffsiteError("Pick a folder, not the root of the disk")
    if here == local or local in here.parents or here in local.parents:
        raise OffsiteError("That is the folder the local backups live in. Choose a different disk or share, so the copy is really somewhere else")


def _validate(cfg: dict) -> None:
    kind = cfg["kind"]
    if kind == "folder":
        p = cfg["folder"]["path"]
        if not p:
            raise OffsiteError("Enter the folder to copy the backups to")
        if not os.path.isabs(p):
            raise OffsiteError("The folder must be a full path, like /backups")
        _refuse_own_folders(p)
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


def active(session: Session) -> bool:
    return any(d.get("enabled", True) for d in load(session))


# --------------------------------------------------------------------------- #
# the destinations
# --------------------------------------------------------------------------- #
def _hash_stream(chunks) -> str:
    h = hashlib.sha256()
    for c in chunks:
        h.update(c)
    return h.hexdigest()


class _Target:
    def put(self, local: Path, name: str) -> None: ...
    def names(self) -> list[str]: ...
    def delete(self, name: str) -> None: ...
    def chunks(self, name: str):
        """The stored file, read back piece by piece (so it can be checked against the original)."""
        raise NotImplementedError

    def sha256_of(self, name: str) -> str:
        return _hash_stream(self.chunks(name))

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

    def chunks(self, name):
        try:
            with open(self.dir / name, "rb") as f:
                yield from iter(lambda: f.read(1024 * 1024), b"")
        except OSError as exc:
            raise OffsiteError(f"Could not read {name} back: {exc.strerror or exc}") from exc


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

    def chunks(self, name):
        try:
            body = self.client.get_object(Bucket=self.bucket, Key=self._key(name))["Body"]
            yield from body.iter_chunks(1024 * 1024)
        except Exception as exc:
            raise self._wrap("Could not read the file back", exc) from exc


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

    def chunks(self, name):
        c = self._client()
        try:
            with c.open_file(f"{self.base}\\{name}", mode="rb") as f:
                yield from iter(lambda: f.read(1024 * 1024), b"")
        except Exception as exc:
            raise OffsiteError(f"Could not read {name} back: {exc}") from exc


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


def _push_one(dest: dict, local: Path, name: str, name_re) -> None:
    target = target_for(dest)
    target.put(local, name)
    want = hashlib.sha256(local.read_bytes()).hexdigest()
    if target.sha256_of(name) != want:            # read it back: "copied" must mean "identical"
        try:
            target.delete(name)                   # never leave a damaged copy that looks like a backup
        except OffsiteError:
            pass
        raise OffsiteError("The copy on the destination is not identical to the original (its SHA-256 differs). It was removed. Try again.")
    sums = local.with_name(local.name + ".sha256")
    if sums.is_file():                           # the checksum goes along, so the copy can be checked there too
        target.put(sums, name + ".sha256")
    keep = dest["keep"] if isinstance(dest.get("keep"), int) else DEFAULT_KEEP
    from . import retention
    mine = [n for n in target.names() if name_re.match(n) and n.endswith("-auto.db.gz")]
    kept = retention.keep_names(mine, name_re, keep, dest.get("keep_weekly", DEFAULT_WEEKLY), dest.get("keep_monthly", DEFAULT_MONTHLY))
    for old in sorted(set(mine) - kept):
        try:
            target.delete(old)
            try:
                target.delete(old + ".sha256")
            except OffsiteError:
                pass
        except OffsiteError:
            logger.warning("Could not trim the old off-server copy %s", old)


def mirror_plan(dest: dict, local_names: list[str], name_re) -> dict:
    """What a 'match local' clean-up of one destination would remove: backups this app made that are
    on the destination but no longer on this server. Nothing is changed."""
    target = target_for(dest)
    remote = [n for n in target.names() if name_re.match(n) and n.endswith(".db.gz")]
    local = set(local_names)
    return {"remote": len(remote), "local": len(local), "extra": sorted(set(remote) - local)}


def mirror_apply(dest: dict, local_names: list[str], name_re) -> list[str]:
    """Remove from the destination what is no longer on this server. Refuses to empty the destination:
    at least one of the local backups must already be there, so a clean-up can never leave no copy at all."""
    plan = mirror_plan(dest, local_names, name_re)
    if not local_names:
        raise OffsiteError("There are no backups on this server, so there is nothing to match. Nothing was removed")
    if plan["remote"] and len(plan["extra"]) >= plan["remote"]:
        raise OffsiteError("None of the backups on this server are on the destination yet. Copy one there first. Nothing was removed")
    target = target_for(dest)
    removed = []
    for name in plan["extra"]:
        target.delete(name)
        try:
            target.delete(name + ".sha256")
        except OffsiteError:
            pass
        removed.append(name)
    return removed


def push_all(session: Session, local: Path, name: str, name_re, only: str | None = None) -> list[dict]:
    """Copy one finished backup to every enabled destination (or just `only`). Never raises:
    each destination reports for itself, so one that is down does not stop the others."""
    results = []
    for d in load(session):
        if only is not None and d["id"] != only:
            continue
        if only is None and not d.get("enabled", True):
            continue
        try:
            _push_one(d, local, name, name_re)
            results.append({"id": d["id"], "name": view(d)["name"], "error": None})
        except OffsiteError as exc:
            results.append({"id": d["id"], "name": view(d)["name"], "error": str(exc)})
        except Exception as exc:                  # a library error must not take the backup down with it
            logger.exception("Off-server copy to %s failed", d.get("name"))
            results.append({"id": d["id"], "name": view(d)["name"], "error": str(exc)})
    return results
