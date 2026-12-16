#!/usr/bin/env bash
# R6.2.3: the manager-to-agent boundary. Generate the director specifications with the REAL manager code, then
# decode and render them with the REAL agent. The Go test is copied in for this step only and removed again, so
# nothing under agent/ changes (the agent tree identity, version and binaries stay as built).
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
out="$(mktemp -d)"
trap 'rm -f "$root/agent/internal/roles/keepalived/zz_manager_spec_decode_test.go" "$root/agent/internal/roles/adminaccess/zz_manager_admin_decode_test.go" "$root/agent/internal/roles/dohgateway/zz_manager_gateway_decode_test.go"; rm -rf "$out"' EXIT
(cd "$root/backend" && MANAGER_SPEC_EXPORT="$out" python -m pytest -q -p no:warnings tests/test_r623_manager_validation.py tests/test_r624_management.py tests/test_r627_health_identity.py)
cp "$root/backend/tests/agent_decode/manager_spec_decode_test.go.src" "$root/agent/internal/roles/keepalived/zz_manager_spec_decode_test.go"
(cd "$root/agent" && MANAGER_SPEC_EXPORT="$out" go test -count=1 -v -run TestManagerGeneratedSpecsAreAcceptedByTheAgent ./internal/roles/keepalived/)
# R6.2.4: the management specifications, through the real admin_access decoder
cp "$root/backend/tests/agent_decode/manager_admin_decode_test.go.src" "$root/agent/internal/roles/adminaccess/zz_manager_admin_decode_test.go"
(cd "$root/agent" && MANAGER_SPEC_EXPORT="$out" go test -count=1 -v -run TestManagerGeneratedAdminSpecsAreAcceptedByTheAgent ./internal/roles/adminaccess/)
rm -f "$root/agent/internal/roles/keepalived/zz_manager_spec_decode_test.go" "$root/agent/internal/roles/adminaccess/zz_manager_admin_decode_test.go"
# R6.2.7: the doh-gateway specification (with and without the probe identity) built by the real host plan, through the real decoder
cp "$root/backend/tests/agent_decode/manager_gateway_decode_test.go.src" "$root/agent/internal/roles/dohgateway/zz_manager_gateway_decode_test.go"
(cd "$root/agent" && MANAGER_SPEC_EXPORT="$out" go test -count=1 -v -run TestManagerGeneratedGatewaySpecsAreAcceptedByTheAgent ./internal/roles/dohgateway/)
rm -f "$root/agent/internal/roles/dohgateway/zz_manager_gateway_decode_test.go"
# R6.2.6: the opposite direction. The REAL agent roles (with a real activation store) write the status JSON they send to the
# manager, and the REAL manager code judges it. Catches a status shape the manager misreads (the R6.2.5 live finding).
status="$(mktemp -d)"
(cd "$root/agent" && AGENT_STATUS_EXPORT="$status" go test -count=1 -v -run 'TestAnActivatedRoleInAProductionBuildIsReadyNotAbsent|TestWithoutAuthorizationTheRoleStaysClosedAndNeverReady|TestAnExpiredCertificateIsNeverReadyEvenWhenAuthorized' ./internal/roles/certificates/)
(cd "$root/backend" && AGENT_STATUS_EXPORT="$status" python -m pytest -q -p no:warnings tests/boundary_agent_status.py)
rm -rf "$status"
# R6.2.6: certificates issued by the REAL manager issuer (a separate Python process) are requested by, installed in and served
# by the REAL agent: HTTPS on IPv4/IPv6 literals, the mutual-TLS hop with URI identities, key usages and lifetimes.
(cd "$root/agent" && MANAGER_BACKEND_DIR="$root/backend" go test -count=1 -v -run TestManagerIssuedCertificatesWorkEndToEndInTheRealAgent ./internal/adminaccess/)
test -z "$(git -C "$root" status --porcelain -- agent)" || { git -C "$root" status --porcelain -- agent; echo "agent/ was modified"; exit 1; }
