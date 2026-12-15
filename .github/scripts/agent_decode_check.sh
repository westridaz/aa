#!/usr/bin/env bash
# R6.2.3: the manager-to-agent boundary. Generate the director specifications with the REAL manager code, then
# decode and render them with the REAL agent. The Go test is copied in for this step only and removed again, so
# nothing under agent/ changes (the agent tree identity, version and binaries stay as built).
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
out="$(mktemp -d)"
trap 'rm -f "$root/agent/internal/roles/keepalived/zz_manager_spec_decode_test.go" "$root/agent/internal/roles/adminaccess/zz_manager_admin_decode_test.go"; rm -rf "$out"' EXIT
(cd "$root/backend" && MANAGER_SPEC_EXPORT="$out" python -m pytest -q -p no:warnings tests/test_r623_manager_validation.py tests/test_r624_management.py)
cp "$root/backend/tests/agent_decode/manager_spec_decode_test.go.src" "$root/agent/internal/roles/keepalived/zz_manager_spec_decode_test.go"
(cd "$root/agent" && MANAGER_SPEC_EXPORT="$out" go test -count=1 -v -run TestManagerGeneratedSpecsAreAcceptedByTheAgent ./internal/roles/keepalived/)
# R6.2.4: the management specifications, through the real admin_access decoder
cp "$root/backend/tests/agent_decode/manager_admin_decode_test.go.src" "$root/agent/internal/roles/adminaccess/zz_manager_admin_decode_test.go"
(cd "$root/agent" && MANAGER_SPEC_EXPORT="$out" go test -count=1 -v -run TestManagerGeneratedAdminSpecsAreAcceptedByTheAgent ./internal/roles/adminaccess/)
rm -f "$root/agent/internal/roles/keepalived/zz_manager_spec_decode_test.go" "$root/agent/internal/roles/adminaccess/zz_manager_admin_decode_test.go"
test -z "$(git -C "$root" status --porcelain -- agent)" || { git -C "$root" status --porcelain -- agent; echo "agent/ was modified"; exit 1; }
