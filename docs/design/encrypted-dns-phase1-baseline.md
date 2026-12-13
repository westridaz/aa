# Encrypted DNS load balancing: Phase 1 baseline

Phase 1 of the encrypted-DNS work records how the product behaves today and pins
it with regression tests. It changes no behaviour. Branch `testing/encrypted-dns`.

- Starting commit: `7f965a56673b7b967e66d7383a2ede9c54f8d722` (`aa/main`, checked
  with `git ls-remote` before the branch was created).
- Later phases must keep every golden file below byte-identical unless the
  checkpoint that changes it was approved explicitly. Such a commit regenerates
  the affected files and says so.

## What Phase 1 adds

| Path | Purpose |
|---|---|
| `agent/internal/roles/keepalived/golden_test.go` | Golden tests for the rendered `keepalived.conf`, drain commands and status output, plus a test that pins today's handling of unknown spec fields. |
| `agent/internal/roles/keepalived/testdata/golden/` | The recorded files (10). |
| `backend/tests/test_legacy_spec_golden.py` | Golden test for the specs the control plane sends for existing zones, with their hashes. |
| `backend/tests/golden/` | The recorded specs (7). |
| `.github/workflows/ci.yml` | A test workflow. The existing workflow builds the image and runs no tests. |

Re-recording is `UPDATE_GOLDEN=1` for either suite. Never re-record to make an
unexpected difference go away.

## Test baseline (sandbox, before Phase 1 changes)

| Suite | Result |
|---|---|
| Backend `pytest` | 764 passed, 108.66 s (Python 3.13 locally; the image uses 3.14) |
| `ruff check --isolated --select E4,E7,E9,F app tests` | clean (ruff 0.16.9 locally; the repo pins 0.14.4) |
| Frontend `vite build` | builds |
| Go, 11 packages that build here | all pass: 65 tests passed, 1 skipped (`TestConvergeInstallsIpvsadmAndModule` needs `/run/systemd/system`) |
| Go, `internal/roles/adguard`, `internal/aghyaml`, `internal/server`, `cmd/adguard-admin-agent` | **cannot build in the sandbox**: `gopkg.in/yaml.v3` cannot be downloaded (`proxy.golang.org` does not resolve there). Not verified locally; verified only in GitHub CI. |

Per package (passed): `roles` 2, `roles/dnsdist` 6, `roles/ipvsbackend` 8, `roles/keepalived` 30,
`dnsprobe` 3, `execx` 2, `canon` 3, `pki` 1, `enroll` 3, `selfupdate` 6, `sysinfo` 1.

Not verifiable in the sandbox at all: real keepalived, real IPVS, a real kernel
table, real TLS or QUIC peers on the network.

## Existing CI

- One workflow, `.github/workflows/docker.yml` ("Build and publish image"). Triggers: push to
  `main` and `testing/**`, tags `v*`, manual run. It builds and pushes the image. **It runs no
  tests, no linter and no vulnerability scan.**
- Comments in the repo mention CI wiring that is not in this repository (`pip-audit` "wired into
  CI", a `GO_IMAGE` "in CI"). They appear to come from upstream.
- The Dockerfile compiles the agent for every architecture below, so a compile error in any
  package fails the image build. That is the only existing CI check of the Go packages that
  cannot build in the sandbox.
- Most recent runs on `aa`: `main` @ `7f965a5` run 49140788699 success; `main` @ `f09be05`
  run 49135806960 success; `testing/dev` @ `865a6e6` run 49135254845 success.

## Supported architectures

- Agent: `linux/amd64`, `linux/arm64`, `linux/arm` (GOARM=7), static binaries built in the
  Dockerfile with `golang:1.26-alpine`, `CGO_ENABLED=0`.
- Image: built by `docker/build-push-action` without a `platforms` list, so one platform
  (`linux/amd64` on the GitHub runner).

## Generated keepalived configuration today

Recorded in `testdata/golden/render-*.conf` (documentation addresses only). Cases: IPv4-only
single balancer, IPv4-only with a peer, IPv6-only, dual-stack, dual-stack with a backend that has
no IPv6 address, VRRP-only with a track script.

Behaviours these files pin, including the known quirks. Each is preserved until a checkpoint
changes it on purpose:

1. One `virtual_server` per port and protocol (ports × protocols), per address family.
2. The TCP/53 service is health-checked with the same UDP `probe-dns` command as the UDP service. **Corrected in Phase 3A** (`encrypted-dns-phase3a-tcp-probe.md`): TCP services now use `probe-dns --proto tcp`.
3. `unicast_src_ip` is written even when there are no peers (the single-balancer warning).
4. The IPv6 VRRP instance lists only the global VIP (the "first VIP should be link-local" warning).
5. IPv6 VRRP has no authentication and no unicast peers; IPv4 and IPv6 instances share a sync group.
6. An IPv6 service lists only backends that have an `address6`, and is omitted when none has one.
7. IPv6 probes pass `--avoid <vip>` so a director never probes from the VIP.
8. `lvs_sync_daemon` is set in IPVS mode; `check_dns` is empty in IPVS mode so no track script.
9. Output is deterministic (tested by rendering twice).
10. The agent writes the file only when it differs and then restarts keepalived (not reloads).

Control plane: `test_legacy_spec_golden.py` pins the spec and its SHA-256 for IPv4-only,
IPv6-only and dual-stack IPVS zones and a dnsdist-mode zone. New spec fields must be left out
when unused so these hashes do not move.

## Agent capabilities and compatibility

- (Phase 1 state; Phase 2 added `capabilities`, see `encrypted-dns-phase2-service-model.md`.)
- `GET /v1/info` reports `agent_version`, `agent_id`, `name`, `hostname`, `os`, `arch`, `kernel`,
  `uptime_s`, `ipv6_addresses`, `docker`, `systemd`, `package_manager`, `listen`, `cert_not_after`,
  `roles` (enabled) and `desired_hashes`. **There was no capability list.**
- `Decode` ignores unknown JSON fields and the reported hash is the hash of the raw spec. A spec
  with a field this agent does not understand renders the same and reports as converged. Pinned in
  Phase 1 by `TestGoldenUnknownSpecFieldsAreIgnoredToday`, which Phase 2 replaced with
  `TestRejectedSpecNeverReplacesTheLastWorkingConfig`.
- Desired specs are stored under the agent's state directory, reloaded at start, and every role
  converges again every 30 s and on every new spec.
- The agent version is the hash of the last commit that changed `agent/`. Any change under
  `agent/`, including tests and test data, changes it, and a control plane serving that build
  asks the fleet's agents to update. Nothing is deployed from this branch. See
  `agent-release-versioning-roadmap.md`: this is recorded as a future item and not changed.

## Drain, standby and status behaviour today

- **Drain:** `ipvsadm -e ... -g -w 0` for every port × protocol × address family the backend is in;
  undrain restores the spec weight. The set is stored in `drained.json` in the state directory and
  re-applied after every converge. Pinned by `drain-commands-dual-stack.txt`.
- **Standby:** a balancer running the backup sync daemon with `net.ipv4.vs.backup_only=1` reports
  `director: false`. Its counters are history from its last time as owner. Pinned by
  `status-standby-dual-stack.json`.
- **Status:** one aggregate per backend, summed over all of its services, matched by
  `address:backend port`. There is no per-service, per-protocol or per-family breakdown yet.
  Pinned by `status-owner-dual-stack.json` and `status-drained-dual-stack.json`.
- **Telemetry:** `qps` is derived from the sum of backend `in_pkts`, which is an IPVS packet
  count, not a query count. Later phases must keep it for plain DNS only and report encrypted
  services separately.

## Requirements recorded for later phases

Distinguish real DNS QPS from IPVS packet rates (including plain TCP DNS). Capability negotiation
so an unsupported spec never reports convergence. Validated keepalived reloads tested on the real
TEST environment. Keep the last working configuration and roll back a failed apply. No silent
downgrade of protocol-aware health checks. No administration endpoint through a client-facing
VIP. QUIC connection migration and multi-backend affinity as explicit lab acceptance scenarios.
Existing configurations and administrative drains preserved. Every encrypted service off by
default. The DoH gateway is the final checkpoint.
