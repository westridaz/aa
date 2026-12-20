#!/usr/bin/env python3
"""C7 live acceptance: a local apt repository on the DISPOSABLE VM, made of the REAL distribution packages of the Unbound family repackaged under other
version numbers, so that real apt and real dpkg have a real update, a real failing update, a real downgrade and a real unexpected dependency to deal with.
Needs root and dpkg-dev.

Immutability: the original package files are downloaded ONCE (`originals`), made read-only and listed with their SHA-256 in MANIFEST.json. Every variant is
built from those files and verified against the manifest first; a variant is built once and never rebuilt or built from an installed (possibly already
changed) package. A repository is an assembly of ready files: it never changes a file, it only chooses which ones are offered.

  c7_repo.py originals <dir> <name>...        download the exact installed version of each name (the candidate if it is not installed)
  c7_repo.py build <originals> <built> <tag>  build variant <tag> (0 local-only, 1 good update, 2 failing postinst, 3 extra dependency, 5 slow postinst)
  c7_repo.py repo <repo> <originals> <built> <tags|-> [--originals]
                                              assemble the repository <repo> offering the listed variants, and the originals with --originals
                                              (so that the previous version stays offered locally for the rollback-available cases)

The repository is trusted with [trusted=yes]: a signing key for a throwaway repository would add nothing. That is a property of THIS fixture and is stated
in the run record; nothing here touches a production archive or key.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import c7_helpers as h

TAGS = {"0": None, "1": None, "2": "fail", "3": None, "5": "slow"}
EXTRA = "c7-extra-package"
EXTRA_VERSION = "1.0"


def run(*argv, cwd=None):
    r = subprocess.run(argv, capture_output=True, text=True, cwd=cwd)
    if r.returncode:
        raise SystemExit(f"FAILED: {' '.join(argv)}\n{r.stdout}\n{r.stderr}")
    return r.stdout


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def installed_or_candidate(name: str) -> str:
    out = subprocess.run(["dpkg-query", "-W", "-f", "${Version}\t${db:Status-Abbrev}", name], capture_output=True, text=True).stdout
    if "\t" in out:
        version, st = out.split("\t", 1)
        s = h.parse_abbrev(st)
        if s and h.present(s):
            return version
    for line in run("apt-cache", "policy", name).splitlines():
        if line.strip().startswith("Candidate:"):
            return line.split(":", 1)[1].strip()
    raise SystemExit(f"no installed or candidate version of {name}")


def originals(dirpath: str, names: list[str]) -> None:
    d = Path(dirpath)
    if d.exists() and any(d.iterdir()):
        raise SystemExit(f"{d} is not empty: the originals are downloaded once and never replaced")
    d.mkdir(parents=True, exist_ok=True)
    manifest = {}
    for name in names:
        version = installed_or_candidate(name)
        tmp = d / f"tmp-{name}"
        tmp.mkdir()
        run("apt-get", "download", f"{name}={version}", cwd=str(tmp))
        debs = list(tmp.glob("*.deb"))
        if len(debs) != 1:
            raise SystemExit(f"expected one file for {name}={version}, found {[p.name for p in debs]}")
        target = d / debs[0].name
        shutil.move(str(debs[0]), target)
        tmp.rmdir()
        got = run("dpkg-deb", "-f", str(target), "Package", "Version").split()
        if got[1] != name or got[3] != version:
            raise SystemExit(f"{target.name} is {got}, not {name} {version}")
        manifest[name] = {"version": version, "file": target.name, "sha256": sha(target)}
    (d / "MANIFEST.json").write_text(json.dumps(manifest, indent=1))
    for p in d.iterdir():
        p.chmod(0o444)
    d.chmod(0o555)
    print("originals:", {n: m["version"] for n, m in manifest.items()})


def load_originals(dirpath: str) -> dict:
    d = Path(dirpath)
    manifest = json.loads((d / "MANIFEST.json").read_text())
    for name, m in manifest.items():
        if sha(d / m["file"]) != m["sha256"]:
            raise SystemExit(f"{m['file']} no longer matches the manifest: the originals were changed")
    return manifest


def extra_package(out: Path) -> Path:
    """A real, trivially installable package that nothing else in the family needs: the unexpected dependency of variant 3."""
    work = out.parent / "work-extra-tree"
    shutil.rmtree(work, ignore_errors=True)
    (work / "DEBIAN").mkdir(parents=True)
    (work / "DEBIAN" / "control").write_text(f"Package: {EXTRA}\nVersion: {EXTRA_VERSION}\nArchitecture: all\nMaintainer: c7 harness <c7@example.invalid>\n"
                                             "Description: C7 acceptance fixture, installable and unrelated to Unbound\n")
    (work / "usr/share/c7").mkdir(parents=True)
    (work / "usr/share/c7/README").write_text("fixture of the C7 live acceptance\n")
    target = out / f"{EXTRA}_{EXTRA_VERSION}_all.deb"
    run("dpkg-deb", "-b", str(work), str(target))
    shutil.rmtree(work, ignore_errors=True)
    return target


def build(orig: str, built: str, tag: str) -> None:
    if tag not in TAGS:
        raise SystemExit(f"unknown tag {tag}")
    final = Path(built) / tag
    if final.exists():
        print(f"variant {tag} already built; it is never rebuilt")
        return
    manifest = load_originals(orig)
    out = Path(built) / f"{tag}.partial"            # a variant exists only when it is complete: it is renamed into place at the very end
    shutil.rmtree(out, ignore_errors=True)
    names = [n for n in manifest]
    mapping = {m["version"]: h.tagged(m["version"], tag) for n, m in manifest.items()}
    out.mkdir(parents=True)
    work = Path(built) / f"work-{tag}"
    work.mkdir(parents=True, exist_ok=True)
    for name, m in manifest.items():
        new = mapping[m["version"]]
        tree = work / name
        shutil.rmtree(tree, ignore_errors=True)
        run("dpkg-deb", "-R", str(Path(orig) / m["file"]), str(tree))
        ctl = tree / "DEBIAN" / "control"
        ctl.write_text(h.rewrite_control(ctl.read_text(), mapping, new, name, [EXTRA] if tag == "3" and name == "unbound" else None))
        kind = TAGS[tag]
        if kind and name == "unbound":
            (tree / "DEBIAN" / "postinst").write_text(h.injected_script(kind))
            (tree / "DEBIAN" / "postinst").chmod(0o755)
        arch = run("dpkg-deb", "-f", str(Path(orig) / m["file"]), "Architecture").split()[-1]
        run("dpkg-deb", "-b", str(tree), str(out / f"{name}_{new}_{arch}.deb"))
    if tag == "3":
        extra_package(out)
    built_files = sorted(p.name for p in out.iterdir())
    if len(built_files) < len(names):
        raise SystemExit(f"variant {tag} is incomplete: {built_files}")
    for p in out.iterdir():
        p.chmod(0o444)
    out.rename(final)
    shutil.rmtree(work, ignore_errors=True)
    print(f"built variant {tag}: " + ", ".join(built_files))


def repo(repo_dir: str, orig: str, built: str, tags: str, with_originals: bool) -> None:
    r = Path(repo_dir)
    shutil.rmtree(r, ignore_errors=True)
    r.mkdir(parents=True)
    manifest = load_originals(orig)
    if with_originals:
        for m in manifest.values():
            shutil.copy(Path(orig) / m["file"], r / m["file"])
    for tag in ([] if tags == "-" else tags.split(",")):
        src = Path(built) / tag
        if not src.is_dir():
            raise SystemExit(f"variant {tag} was not built")
        for p in src.iterdir():
            shutil.copy(p, r / p.name)
    for p in r.iterdir():
        p.chmod(0o644)
    (r / "Packages").write_text(run("dpkg-scanpackages", "-m", ".", "/dev/null", cwd=str(r)))
    run("gzip", "-kf", "Packages", cwd=str(r))
    print("repository offers: " + ", ".join(sorted(p.name for p in r.glob("*.deb"))))


if __name__ == "__main__":
    a = sys.argv[1:]
    if os.geteuid() != 0:
        raise SystemExit("run as root (sudo)")
    if len(a) >= 3 and a[0] == "originals":
        originals(a[1], a[2:])
    elif len(a) == 4 and a[0] == "build":
        build(a[1], a[2], a[3])
    elif len(a) in (5, 6) and a[0] == "repo":
        repo(a[1], a[2], a[3], a[4], "--originals" in a[5:])
    else:
        raise SystemExit(__doc__)
