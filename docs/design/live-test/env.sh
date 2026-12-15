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
export AA_IMAGE=ghcr.io/westridaz/aa@sha256:3a0b6dc63730e12ff920f7b92548f6b9fc11681eafebbbfc706b6c7db805c631
export AA_AGENT_VERSION=0.6.0-rc1-dev.e1d66fefe51d
export AA_COMMIT=0d5026f74188d7b28c8cac417ebec1b0f9e5353e
export AA_AGENT_SHA256_AMD64=b7b1f8cf9630368476cf0f26f06e183fed2b67b246a8d4eabf8147a538ddf96a
export AA_AGENT_SHA256_ARM64=529bea76612227de014009bbb2e6a29f60b7a5241708ead9cda5ce16cad047ae
export AA_AGENT_SHA256_ARM=f97344865d22e05d03603a0c3c30261ba9446ef90f9b0092936382d40996026e

# The tested topology: fill these for the test environment before running the acceptance script. A run with a
# variable unset makes the checks that need it UNVERIFIED. The values are part of the topology fingerprint.
# export MANAGER_URL=https://<test manager>          MANAGER_TOKEN=<short-lived test token, never committed>
# export MANAGER_CACERT=<path to the CA that signed the manager certificate, if it is not a public CA>
# export ZONE_ID=<the test zone id>                  AGENT_HOSTS="root@<host>:amd64 root@<host2>:arm64"
# export LB_HOST=<director 1> LB_HOST2=<director 2>  BACKEND_HOST=<backend>   QUERYLOG_HOST=root@<backend>
# export EXTERNAL_CLIENT=<ssh host outside the DoH network>  FRESH_HOST=<new host>  DEV_CONTAINER=<name> AGENT_IPS="<ip> ..."
