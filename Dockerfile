# syntax=docker/dockerfile:1
#
# Package sources are build arguments. They default to the public registries so
# a clean clone builds anywhere; internal builds override them to point at the
# caching registry, which enforces the CVE block policy:
#
#   docker build --build-arg PIP_INDEX_URL="$PIP_INDEX_URL" \
#                --build-arg NPM_CONFIG_REGISTRY="$NPM_CONFIG_REGISTRY" .
#
# Both are read natively by their tool, and being ARGs they are build-time only,
# so no internal address is baked into the published image. A build container
# that cannot resolve the internal DNS zone also needs --add-host.
ARG PIP_INDEX_URL=https://pypi.org/simple/
ARG NPM_CONFIG_REGISTRY=https://registry.npmjs.org/

# The Python images for the dependency stage and the runtime stage. Both default
# to python:3.14-slim. To build on a hardened, shell-less runtime instead, point
# them at a matching pair: a "-dev" image with a shell and pip to install into,
# and its runtime sibling to ship. CI does this when USE_DHI=true (Docker
# Hardened Images; see .gitlab-ci.yml).
#
#   docker build \
#     --build-arg PYTHON_BUILDER_IMAGE=dhi.io/python:3.14-alpine-dev \
#     --build-arg PYTHON_RUNTIME_IMAGE=dhi.io/python:3.14-alpine .
#
# The two must come from the same family: packages built against glibc in a
# slim builder will not load on a musl (Alpine) runtime, and vice versa.
#
# The defaults are pinned by digest (R6 release candidate), resolved by .github/workflows/bases.yml:
# python 3.14.11 on Debian 13.8, Go 1.26.12, Node 22.24.0. Bumping one is a deliberate change: update
# the digest here, agent/GO_VERSION for Go, and re-run the release-security workflow.
ARG PYTHON_BUILDER_IMAGE=python:3.14-slim@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e
ARG PYTHON_RUNTIME_IMAGE=python:3.14-slim@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e
# The runtime stage ships pip-free: "runtime-prepared" removes pip and the components it vendors
# from the Debian runtime. A shell-less hardened runtime (which has no pip) cannot run that step and
# is selected with --build-arg RUNTIME_BASE=runtime-raw.
ARG RUNTIME_BASE=runtime-prepared

# ---- Stage 1: build the Vue frontend ----
FROM node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498 AS frontend
ARG NPM_CONFIG_REGISTRY
WORKDIR /frontend
COPY frontend/package.json frontend/package-lock.json* ./
# The lockfile keeps upstream registry.npmjs.org URLs; npm's default
# replace-registry-host=npmjs rewrites them to whichever registry is configured,
# so the lock stays usable both inside and outside the network.
RUN npm ci
COPY frontend/ ./
RUN npm run build

# ---- Stage 2: build the host agent for every architecture we provision ----
# One static binary per arch; the control plane serves them to the install
# one-liner together with a checksum manifest (/api/agents/download/...).
# The stdlib is linked into each binary, so the Go here decides which Go CVEs
# the agents carry. Keep it on a supported release, in step with GO_IMAGE in CI.
FROM golang:1.26-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS agent
# AGENT_VERSION is the explicit release version (agent/RELEASE, plus a source-tree
# suffix on development builds); AGENT_COMMIT and AGENT_TREE identify the build input.
ARG AGENT_VERSION=dev
ARG AGENT_COMMIT=unknown
ARG AGENT_TREE=unknown
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-buildvcs=false
COPY agent/go.mod agent/go.sum ./
RUN go mod download
COPY agent/ ./
RUN set -eux; mkdir -p /out; \
    for arch in amd64 arm64 arm; do \
      GOOS=linux GOARCH=$arch GOARM=7 go build -trimpath \
        -ldflags="-s -w -X adguard-admin/agent/internal/server.Version=${AGENT_VERSION} -X adguard-admin/agent/internal/server.Commit=${AGENT_COMMIT}" \
        -o /out/adguard-admin-agent-linux-$arch ./cmd/adguard-admin-agent; \
    done; \
    printf '%s\n' "${AGENT_VERSION}" > /out/VERSION; \
    go run ./cmd/release-manifest -dir /out -version "${AGENT_VERSION}" -commit "${AGENT_COMMIT}" -tree "${AGENT_TREE}"

# ---- Stage 2b: the certificate importer (R6.4.5) ----
# A separate small program for the host that keeps the renewed certificate. It is carried in the image, with its checksums, so that the version an
# operator installs is the one built and scanned with this manager; the manager itself neither runs nor serves it (docs/certificate-importer.md).
FROM golang:1.26-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS importer
ARG IMPORTER_VERSION=dev
ARG IMPORTER_TREE=unknown
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-buildvcs=false
COPY importer/ ./
RUN set -eux; mkdir -p /out; \
    for arch in amd64 arm64 arm; do \
      GOOS=linux GOARCH=$arch GOARM=7 go build -trimpath -ldflags="-s -w -X main.Version=${IMPORTER_VERSION} -X main.Commit=tree-${IMPORTER_TREE}" \
        -o /out/adguard-admin-cert-importer-linux-$arch ./cmd/adguard-admin-cert-importer; \
    done; \
    printf '%s\n' "${IMPORTER_VERSION}" > /out/VERSION; \
    cd /out && sha256sum adguard-admin-cert-importer-linux-* > SHA256SUMS

# ---- Stage 3: install the backend's Python dependencies ----
FROM ${PYTHON_BUILDER_IMAGE} AS python-deps
ARG PIP_INDEX_URL
ENV PIP_NO_CACHE_DIR=1 PIP_ROOT_USER_ACTION=ignore
# --target rather than --prefix or a venv: a plain directory on PYTHONPATH
# does not depend on where the interpreter lives, which differs between the
# slim image (/usr/local) and the hardened one (/usr). The resolver is upgraded
# first so the version doing the resolving is a patched one (CVE-2026-8643).
# The exact audited set is installed: requirements.lock pins every package, direct and transitive, with
# hashes, and --require-hashes --no-deps stops pip resolving anything itself. Regenerate it with
#   uv pip compile requirements.txt --generate-hashes --universal --python 3.14 -o requirements.lock
COPY backend/requirements.lock /tmp/requirements.lock
RUN pip install --upgrade "pip>=26.2" \
 && pip install --require-hashes --no-deps --target=/opt/pydeps -r /tmp/requirements.lock \
 && mkdir -p /skel/data

# ---- Stage 4a: the runtime base, and the same base without pip ----
FROM ${PYTHON_RUNTIME_IMAGE} AS runtime-raw

# The application never runs pip, and pip vendors its own copy of setuptools' pkg_resources, which
# scanners report (CVE-2025-47273 and others in setuptools 70.3.0). Neither is needed at runtime, so
# they are removed from the filesystem rather than hidden from the scanner: pip, setuptools,
# pkg_resources, wheel, the ensurepip bundle and their launchers. The step fails the build if anything
# of them is left, and if the interpreter can still import them.
FROM runtime-raw AS runtime-prepared
# TEMPORARY, TARGETED SECURITY REMEDIATION (R6.2.7, CVE-2026-150246: shadow-utils, packages passwd and login.defs).
# The pinned official base (python:3.14-slim, Debian 13.8) ships 1:4.17.4-2; Debian's security archive carries
# the fix as 1:4.17.5-0+deb13u1, and no official python image contains it yet (.github/workflows/bases.yml lists
# every candidate tag). Exactly these two packages are upgraded, nothing else:
#   - the exact version is requested, never a minimum, and apt verifies the signed Debian-Security index;
#   - the downloaded .deb files must then match the SHA-256 values below, taken from that signed index, so the
#     installed bytes are fixed, not whatever the mirror serves that day;
#   - the dpkg inventory before and after must differ in these two packages only (no dependency is touched:
#     passwd's dependencies are already satisfied by the base, checked by the simulated install in bases.yml);
#   - any failure (package gone from the archive, checksum, version, unexpected change, unknown architecture)
#     fails the build; nothing falls back to the vulnerable version;
#   - package lists and downloaded archives are removed afterwards.
# Remaining limitation, stated plainly: the build needs the Debian security mirror, and Debian eventually
# removes superseded versions from it, at which point this step fails closed and the pin must be refreshed
# (or, better, removed). The image is not claimed to be byte-reproducible. REMOVE THIS STEP once an official
# python base digest carries passwd/login.defs >= SHADOW_FIXED; the post-condition check below stays valid.
ARG SHADOW_FIXED=1:4.17.5-0+deb13u1
RUN set -eu; \
    export DEBIAN_FRONTEND=noninteractive; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) passwd_sha=35deae8ce611c865bc9fc88120d9e4eaa93e001324a1db8403adfec280ce693b ;; \
      arm64) passwd_sha=d3155608228bd2a3d671cab10854cf2e0ad610695098dab78724cf794499af97 ;; \
      armhf) passwd_sha=286c849304d43304f5b2641148dfba211569c18b1b3bf2b991b5a24635a4757d ;; \
      *) echo "no pinned shadow-utils checksum for architecture $arch" >&2; exit 1 ;; \
    esac; \
    defs_sha=3fb067d6e9491eb88024ed12f2356394c1ae60e6da50291830ec9bccb28bd798; \
    dpkg-query -W -f='${Package} ${Version}\n' | sort > /tmp/dpkg-before; \
    mkdir /tmp/shadow-fix; cd /tmp/shadow-fix; \
    apt-get update -qq; \
    apt-get download "passwd=${SHADOW_FIXED}" "login.defs=${SHADOW_FIXED}"; \
    set -- *.deb; [ "$#" -eq 2 ]; \
    for f in passwd_*.deb;     do echo "${passwd_sha}  $f" | sha256sum -c -; done; \
    for f in login.defs_*.deb; do echo "${defs_sha}  $f"   | sha256sum -c -; done; \
    apt-get install -y --no-install-recommends -o Dpkg::Options::=--force-confold ./passwd_*.deb ./login.defs_*.deb; \
    cd /; rm -rf /tmp/shadow-fix /var/lib/apt/lists/* /var/cache/apt/archives/*.deb /var/cache/apt/*.bin; \
    dpkg-query -W -f='${Package} ${Version}\n' | sort > /tmp/dpkg-after; \
    diff /tmp/dpkg-before /tmp/dpkg-after > /tmp/dpkg-diff || true; cat /tmp/dpkg-diff; \
    [ "$(grep -c '^[<>]' /tmp/dpkg-diff)" -eq 4 ]; \
    for p in passwd login.defs; do \
      v="$(dpkg-query -W -f='${Version}' "$p")"; echo "$p $v"; \
      [ "$v" = "${SHADOW_FIXED}" ]; \
      grep -q "^> $p ${SHADOW_FIXED}$" /tmp/dpkg-diff; \
    done; \
    rm -f /tmp/dpkg-before /tmp/dpkg-after /tmp/dpkg-diff
RUN python - <<'PY'
import glob, importlib.util, os, shutil, sys, sysconfig
paths = sysconfig.get_paths()
roots = {paths["purelib"], paths["platlib"]}
names = ("pip", "setuptools", "pkg_resources", "wheel", "_distutils_hack", "distutils-precedence")
gone = []
def rm(p):
    if os.path.isdir(p) and not os.path.islink(p):
        shutil.rmtree(p)
    elif os.path.lexists(p):
        os.remove(p)
    else:
        return
    gone.append(p)
for root in roots:
    for n in names:
        for p in glob.glob(os.path.join(root, n)) + glob.glob(os.path.join(root, n + "-*")) + glob.glob(os.path.join(root, n + ".*")):
            rm(p)
rm(os.path.join(paths["stdlib"], "ensurepip"))
for pat in ("pip", "pip3", "pip3.*", "easy_install*", "wheel", "wheel3*"):
    for p in glob.glob(os.path.join(paths["scripts"], pat)):
        rm(p)
left = []
for root in ("/usr", "/opt", "/etc", "/var", "/root", "/home"):
    for dp, dn, fn in os.walk(root):
        for n in dn + fn:
            if n == "WHEEL" and dp.endswith(".dist-info"):
                continue    # wheel-format metadata of an installed distribution, not the wheel package
            low = n.lower()
            if low in ("pip", "pkg_resources", "setuptools", "wheel", "ensurepip") or low.startswith(("pip-", "setuptools-", "wheel-")) or low.endswith(".whl"):
                left.append(os.path.join(dp, n))
for n in ("pip", "setuptools", "pkg_resources", "wheel", "ensurepip"):
    if importlib.util.find_spec(n) is not None:
        left.append("importable: " + n)
# The service drops to uid 10001 (docker-entrypoint.py) and needs no set-uid or set-gid program. The Debian
# util-linux findings (mount, login, nsenter) are local-privilege flaws whose entry point is such a program,
# so every set-id bit is cleared (the packages and their findings stay visible to the scanner). Nothing
# in the image may keep one: the build fails otherwise.
import subprocess
subprocess.run(["find", "/", "-xdev", "-type", "f", "(", "-perm", "-4000", "-o", "-perm", "-2000", ")", "-exec", "chmod", "a-s", "{}", "+"], check=True)
setid = subprocess.run(["find", "/", "-xdev", "-type", "f", "(", "-perm", "-4000", "-o", "-perm", "-2000", ")"], capture_output=True, text=True, check=True).stdout.split()
if setid:
    left += ["set-id: " + p for p in setid]
print("removed:", *sorted(gone), sep="\n  ")
if left:
    print("STILL PRESENT:", *left, sep="\n  ")
    sys.exit(1)
PY

# ---- Stage 4b: backend runtime, serving API + built SPA + agent binaries ----
#
# No RUN steps in this stage. The hardened runtime has no shell, so everything
# here is a COPY or metadata, and the stage builds the same way on either base.
# (The pip removal is in the stage above, which is the base of this one.)
FROM ${RUNTIME_BASE}
WORKDIR /app
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/opt/pydeps
# Persist the DB on a mounted volume, not in the image.
ENV DATABASE_URL=sqlite:////data/adguard_admin.db

# Code and dependencies are root-owned, so the app process can read them but
# not change them.
COPY --from=python-deps /opt/pydeps /opt/pydeps
COPY backend/app ./app
# The SPA build lands in /app/static, which app.main serves as a fallback route.
COPY --from=frontend /frontend/dist ./static
# Agent binaries, served at /api/agents/download/* (AGENT_BIN_DIR).
COPY --from=agent /out ./agent-bin
# The certificate importer: carried, not served and not run here.
COPY --from=importer /out ./importer-bin
COPY backend/docker-entrypoint.py /usr/local/bin/docker-entrypoint.py

# /data is the only path the app writes (SQLite plus its WAL and shared-memory
# sidecars). It ships owned by the app user, so a fresh named volume inherits
# that ownership on first mount. Numeric ids, because the uid has no passwd
# entry; nothing looks it up.
COPY --from=python-deps --chown=10001:10001 /skel/data /data

# The application always runs as uid 10001, but the container starts as root:
# the entrypoint repairs a data volume left root-owned by an older build, then
# drops privileges before exec'ing the app (backend/docker-entrypoint.py). The
# hardened base defaults to a non-root user, so root is set explicitly here.
# Set `user: "10001:10001"` in compose to skip the root phase entirely once the
# volume's ownership is correct.
USER 0:0

EXPOSE 8000

# The container is unhealthy if the API stops answering, not merely if the
# process is alive — the reconcile loop can outlive a wedged event loop.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4).status == 200 else 1)"]

ENTRYPOINT ["python", "/usr/local/bin/docker-entrypoint.py"]
# `python -m`: the uvicorn launcher script is in /opt/pydeps/bin, not on PATH.
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
