# Roadmap item: artifact- or release-based agent versioning

Status: **implemented in R6** (`docs/design/encrypted-dns-r6.md`, sections 7 and 8): an explicit release
version (`agent/RELEASE`), a build manifest with checksums, toolchain and modules, a verified upgrade with a
preserved previous binary, confirmation after fresh verification, crash-loop rollback and no automatic
downgrade. The text below is the original finding and is kept for the record.

## Finding

The agent version is `git log -1 --format=%H -- agent` (`.github/workflows/docker.yml`), passed to
the build as `AGENT_VERSION` and linked into the binary. The control plane compares the version an
agent reports with the one it ships (`hosts.update_due`) and, with auto-update on, tells every
mismatching agent to replace itself.

So **any commit that touches `agent/` changes the version and moves the whole fleet to a new
binary**, including a change that only adds tests, golden files or comments. The version names a
commit, not a binary; two builds with identical code but different test files are different
versions.

Consequences seen during the encrypted-DNS work: test-only agent changes (golden tests in Phase 1,
the services tests in Phase 2) would, once on `main`, cause a fleet update and a keepalived
re-converge window on every director for no behavioural reason.

## Not a substitute for capabilities

Capability negotiation (`ipvs.services.v1`, Phase 2) decides what a spec may use. It does not make
updates less frequent, and version must never be used as proof of a capability.

## Options to evaluate

1. **Content hash of the shipped binaries.** Version = hash of the built agent binaries (per
   architecture). A test-only change then yields the same binary and no update. Needs reproducible
   builds (`-trimpath`, fixed `-ldflags`, pinned toolchain) so equal code gives equal bytes.
2. **Explicit release versions.** A `VERSION` file or release tag bumped by hand or by a release
   workflow; only a bump rolls the fleet. Simple and reviewable, but needs discipline.
3. **Path scoping.** Hash only non-test inputs (`agent/**` minus `*_test.go` and `testdata/`).
   Cheap; weaker than 1 because comments and refactors still bump it.

## Acceptance

Test-only and docs-only commits do not change the version; a behavioural change always does;
rollback to an earlier version is a normal update; the update mechanism itself (download, sha256
check, restart) is untouched.
