#!/usr/bin/env python3
"""C7 live acceptance: a local apt repository on the DISPOSABLE VM, made of the REAL distribution packages of the Unbound family repackaged under other
version numbers, so that real apt and real dpkg have a real update, a real failing update and a real downgrade to run. Needs root and dpkg-dev.

  c7_repo.py build <dir> <variant>    variant: good | fail | slow | extra | none
  c7_repo.py local <dir>              the local-only package files of version `+c7.0` (installed with dpkg -i, offered by NO archive: the "no rollback" case)

The repository is trusted with [trusted=yes] (a signing key for a throwaway repository would add nothing): that is a property of THIS fixture, disclosed in
the run record, and not something the product does. Nothing here touches a production archive or key.
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import c7_helpers as h

FAMILY_CMD = ["dpkg-query", "-W", "-f", "${binary:Package}\t${Version}\t${db:Status-Abbrev}\n"]
VARIANT_TAG = {"good": "1", "fail": "2", "extra": "3", "slow": "5"}


def run(*argv, cwd=None):
    r = subprocess.run(argv, capture_output=True, text=True, cwd=cwd)
    if r.returncode:
        raise SystemExit(f"FAILED: {' '.join(argv)}\n{r.stdout}\n{r.stderr}")
    return r.stdout


def family() -> dict[str, str]:
    inv = h.parse_inventory(run(*FAMILY_CMD))
    return {n: v for n, v in inv.items() if h.is_family(n) and n != "dns-root-data"}


def repack(work: Path, out: Path, name: str, version: str, new: str, mapping: dict, kind: str | None, extra: list[str] | None) -> Path:
    dl = work / f"dl-{name}"
    shutil.rmtree(dl, ignore_errors=True)
    dl.mkdir(parents=True)
    run("apt-get", "download", f"{name}={version}", cwd=str(dl))
    debs = sorted(dl.glob("*.deb"))
    if len(debs) != 1:
        raise SystemExit(f"expected exactly one downloaded file for {name}={version}, found {[p.name for p in debs]}")
    deb = debs[0]
    tree = work / f"tree-{name}"
    shutil.rmtree(tree, ignore_errors=True)
    run("dpkg-deb", "-R", str(deb), str(tree))
    ctl = tree / "DEBIAN" / "control"
    ctl.write_text(h.rewrite_control(ctl.read_text(), mapping, new, name, extra if name == "unbound" else None))
    if kind and name == "unbound":
        (tree / "DEBIAN" / "postinst").write_text(h.injected_script(kind))
        (tree / "DEBIAN" / "postinst").chmod(0o755)
    target = out / f"{name}_{new.split(':')[-1]}_{deb.name.rsplit('_', 1)[-1]}"
    run("dpkg-deb", "-b", str(tree), str(target))
    return target


def build(dirpath: str, variant: str) -> None:
    out = Path(dirpath)
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    fam = family()
    if variant == "none":
        run("bash", "-c", f"cd {out} && : > Packages && gzip -kf Packages")
        return
    tag = VARIANT_TAG[variant]
    mapping = {v: h.tagged(v, tag) for v in set(fam.values())}
    work = Path(f"/tmp/c7-work-{variant}")
    work.mkdir(exist_ok=True)
    kind = {"fail": "fail", "slow": "slow"}.get(variant)
    extra = ["c7-not-installed-extra"] if variant == "extra" else None
    for name, version in sorted(fam.items()):
        repack(work, out, name, version, mapping[version], mapping, kind, extra)
    pk = run("dpkg-scanpackages", "-m", ".", "/dev/null", cwd=str(out))
    (out / "Packages").write_text(pk)
    run("gzip", "-kf", "Packages", cwd=str(out))
    print(f"built variant {variant}: " + ", ".join(sorted(p.name for p in out.glob("*.deb"))))


def local_only(dirpath: str) -> None:
    out = Path(dirpath)
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    fam = family()
    mapping = {v: h.tagged(v, "0") for v in set(fam.values())}
    work = Path("/tmp/c7-work-local")
    work.mkdir(exist_ok=True)
    for name, version in sorted(fam.items()):
        repack(work, out, name, version, mapping[version], mapping, None, None)
    print("built local-only: " + ", ".join(sorted(p.name for p in out.glob("*.deb"))))


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] not in ("build", "local"):
        raise SystemExit(__doc__)
    if os.geteuid() != 0:
        raise SystemExit("run as root (sudo)")
    build(sys.argv[2], sys.argv[3]) if sys.argv[1] == "build" else local_only(sys.argv[2])
