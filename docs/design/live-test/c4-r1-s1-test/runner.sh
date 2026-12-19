#!/usr/bin/env bash
# Runs a short-lived browser container ON THE MANAGER'S ISOLATED NETWORK (nothing else can reach the manager; the runner has no way out either).
# RUNNER_IMAGE must be an image you have already pulled and PINNED BY DIGEST that provides node, a Chrome at $E2E_CHROME and the module
# `playwright-core`. This plan does not choose or vouch for one. Screenshots land in ./shots (a new directory owned by you).
#   RUNNER_IMAGE=<name@sha256:...> ./runner.sh shots
set -euo pipefail
cd "$(dirname "$0")"; set -a; . ./.env; set +a
case "${RUNNER_IMAGE:-}" in *@sha256:*) ;; *) echo "RUNNER_IMAGE must be pinned by digest (name@sha256:...)"; exit 2;; esac
docker image inspect "$RUNNER_IMAGE" >/dev/null || { echo "pull it first (the runner has no network to pull with)"; exit 2; }
mkdir -p shots
docker run --rm --network aa-c4r1s1-test-net --cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp \
  -e E2E_URL="http://172.30.83.10:8000" -e E2E_USER="$T_ADMIN_USERNAME" -e E2E_PASSWORD="$T_ADMIN_PASSWORD" -e E2E_CHROME="${E2E_CHROME:-/usr/bin/google-chrome}" \
  -e SHOT_PATHS="${SHOT_PATHS:-/}" -v "$PWD/shots":/out -v "$PWD/shots.mjs":/work/shots.mjs:ro -w /work "$RUNNER_IMAGE" node /work/shots.mjs
ls -l shots
