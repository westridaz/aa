# Source this on every host you work from:  . ./env.sh
# Values are the TEST environment from the Phase 4B checkpoint. Nothing here
# refers to production.
export LB4=10.0.1.170
export LB6=2a02:a469:614a:1001::170
export LB_IF=ens33
export DNS4=10.0.1.175
export DNS6=2a02:a469:614a:1001::175
export VIP4=10.0.1.165
export VIP6=2a02:a469:614a:1001::165
export TLS_NAME=dns-test.fournine.cloud
export NPM=10.0.10.115
# Pinned R6.1 release candidate. Code commit cfa62ee2398db21940b25ba61aa532fe5bec4fd9 (CI 49493266747, image
# run 49493266725, release-security run 49493266712). Encrypted protocols stay OFF until an administrator
# authorizes each one in the manager (scope test) AND the zone is marked as a test zone. Never use a moving tag.
# The acceptance script refuses to record a PASS unless AA_IMAGE is an immutable digest, and every result is
# stored with the fingerprints of these candidate values and of the topology below: change either and the
# old results are stale.
# R6.2.7 TEST release candidate (CI-qualified 2026-12-16, encrypted-dns-r627.md section 12; live: operator-confirmed only, see below): internal health-check identity, upgrade
# reconciliation, Query Log layout, temporary shadow-utils fix, TEST-only SQLite acceptance (expires 2027-01-15). Tested head 0ebc10780e3cbe5fa05d128ca307ec4bf4b0c96a;
# CI 49779619059, image run 49779618736, release-security run 49779618756. NEW AGENT (agent tree 1f8bd9f2f2f7): update manager and agents.
# Live: operator-confirmed on isolated TEST 2026-12-16 (encrypted-dns-r627.md section 14.1; not independently captured; unverified cases listed there). Pins unchanged.
# Supersedes the R6.2.6 manager image 67996dff... and agent 0.6.0-rc1-dev.971c77dafd5e (rollback target).
# R6.2.6 TEST release candidate (focused live acceptance 2026-12-16 recorded in encrypted-dns-r626.md section 11; pins unchanged): secure management transport (HTTPS on IP literals, management/hop CAs, mutual-TLS hop, redirect) and
# the certificate-role readiness fix. Tested head 713199910d4f40dbdc6b250cff7b9d79834397cd; CI 49683839610, image run 49683839580,
# release-security run 49683839935. NEW AGENT (agent tree 971c77dafd5e): update manager and agents. NO live evidence yet.
# R6.2.5 TEST release candidate (PARTIAL: stuck-upgrade fix, Details navigation, light theme, query-log health-check filter; the secure
# management transport is NOT implemented). Tested head d76c40ed0d3eb32da3a74abde1bd42eb52d0a8d4; CI 49674729277, image run 49674729255,
# release-security run 49674729221. The AGENT is UNCHANGED from R6.2.4 (0.6.0-rc1-dev.e1d66fefe51d): update the manager only.
# R6.2.4 TEST release candidate (tested head 2641a4e6a72f9d7289976201d3205b6a4d0f331e; CI 49660612185, image run 49660612196,
# release-security run 49660612360). New AGENT: the admin_access forwarder (AdGuard Home LAN/VIP administration) with per-request
# trusted-network enforcement; source commit 0d5026f74188d7b28c8cac417ebec1b0f9e5353e, agent tree e1d66fefe51d4484345911c16a58b0d49f1f2a12,
# built with go1.26.12. It supersedes the R6.2.3 manager image f8ed1d7d... and the R6.2.2/R6.2.3 agent 0.6.0-rc1-dev.b9cbb8f9252d.
# Every acceptance result recorded against an earlier candidate is stale and carries no PASS over. Management access is NOT live
# verified. VIP administration and the director-to-backend management hop use plain HTTP: use them only on isolated TEST management
# networks. TEST QUALIFICATION ONLY: one base-image finding (CVE-2026-91094, dpkg) is accepted conditionally for isolated TEST
# qualification, expiring 2027-01-15, and is NOT approved for production (docs/release/finding-register.json).
# Superseded images: R6.1 177330493c25..., R6.1.1 5e01a5ac36ef..., R6.2 f1d93dfcf187..., R6.2.1 1b7e453f30d2..., R6.2.2 fe769ea1e002...,
# R6.2.4 4181ae6ccf5c... R6.2.3 f8ed1d7d8eaec14b4f1e7f4537d34123bfa608b81c36f5a3264c670870986d1c.
# R6.3 C1 (read-only Unbound discovery): CI-qualified AND live-accepted on TEST-DNS (operator, 16 December 2026). Tested commit
# 4e1e103dc532cf7d03c0186f30ba18b4bf8acaec, CI 49804774258, image run 49804774358, release-security 49804774108. Superseded by C2 (below):
# image 28df6d474033..., agent 0.6.0-rc1-dev.f25320a8b9a7 (rollback target).
# R6.3 C2 (automated native Unbound installation on fresh hosts): CI-qualified AND live-accepted on TEST-UNBOUND (operator, 17 December 2026;
# encrypted-dns-r63-c2.md section 18). FOURTH candidate: qualified head 689083e381ef54fe313aad4d153360196068a7e5, CI 49949420539, image run
# 49949420545, release-security 49951679567 (FIXABLE 0, UNREVIEWED 0, BLOCKERS 0, ACCEPTED FOR TEST ONLY 49). The agent is the one built for the
# third candidate (agent tree 5cd90573562eb06407d41425695ea0d8124a3418, impl commit 9ca0b3b8, stamp e9f5a948, go1.26.12); only the manager changed.
# Superseded C2 candidates: 1 (agent 0.6.0-rc1-dev.88f82f6e47ee), 2 (0.6.0-rc1-dev.0cdaa3a3c2d3, image 9feb4305...), 3 (image da9ee665...).
# Every acceptance result recorded against the C1 pins is stale. NOT production qualification: the ten blockers stay open.
export AA_IMAGE=ghcr.io/westridaz/aa@sha256:2aac083bca8bd31c173e24bca5272205908acd0024ca49f0c9f299e80b27a5e1
export AA_AGENT_VERSION=0.6.0-rc1-dev.5cd90573562e
export AA_COMMIT=689083e381ef54fe313aad4d153360196068a7e5
export AA_AGENT_SHA256_AMD64=79170c7f3afb785f01e3ee4c7590346765c39898d510e3e115be3783f886c6f5
export AA_AGENT_SHA256_ARM64=a07fd265047eed4580bfbc6a8425367b6f471b852ea4aca48ad511b5bce92990
export AA_AGENT_SHA256_ARM=17c42b65b1074d1870bcac3fb4899f21f3e579afe9e23dd7e29e4ce0b20c39c8

# The tested topology: fill these for the test environment before running the acceptance script. A run with a
# variable unset makes the checks that need it UNVERIFIED. The values are part of the topology fingerprint.
# export MANAGER_URL=https://<test manager>          MANAGER_TOKEN=<short-lived test token, never committed>
# export MANAGER_CACERT=<path to the CA that signed the manager certificate, if it is not a public CA>
# export ZONE_ID=<the test zone id>                  AGENT_HOSTS="root@<host>:amd64 root@<host2>:arm64"
# export LB_HOST=<director 1> LB_HOST2=<director 2>  BACKEND_HOST=<backend>   QUERYLOG_HOST=root@<backend>
# export EXTERNAL_CLIENT=<ssh host outside the DoH network>  FRESH_HOST=<new host>  DEV_CONTAINER=<name> AGENT_IPS="<ip> ..."
