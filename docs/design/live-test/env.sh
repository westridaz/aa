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
# R6.2.3 release candidate (tested head 0806956a5b6c5d4385750bd118b36bbbf3fe9163; MANAGER-ONLY: the agent is the R6.2.2 agent,
# source commit 069cdb5d55c075ac093770e08bbaeba610f42db1, version and binary checksums unchanged). It supersedes the R6.2.2 manager
# image fe769ea1..., whose manager rejected every DoH/DoQ tls_name and so never sent the DoH service to the directors. Every acceptance
# result recorded against an earlier candidate (R6.1 / R6.1.1 / R6.2 / R6.2.1 / R6.2.2) is stale and carries no PASS over.
# Superseded images: R6.1 177330493c25..., R6.1.1 5e01a5ac36ef..., R6.2 f1d93dfcf187..., R6.2.1 1b7e453f30d2..., R6.2.2 fe769ea1e002....
export AA_IMAGE=ghcr.io/westridaz/aa@sha256:f8ed1d7d8eaec14b4f1e7f4537d34123bfa608b81c36f5a3264c670870986d1c
export AA_AGENT_VERSION=0.6.0-rc1-dev.b9cbb8f9252d
export AA_COMMIT=069cdb5d55c075ac093770e08bbaeba610f42db1
export AA_AGENT_SHA256_AMD64=531f7e44739b8e93c540b4333b55cabff5c771fc63d1baa7489bed48bf1337ab
export AA_AGENT_SHA256_ARM64=f6b9c613b3f9b1a22dbbe365750ba90d2f70976b797aa7f92008ced655d50ba2
export AA_AGENT_SHA256_ARM=90fe53b0373161ad8d914274af8ee075c98d64aa85d1d24daa69aeffb3577541

# The tested topology: fill these for the test environment before running the acceptance script. A run with a
# variable unset makes the checks that need it UNVERIFIED. The values are part of the topology fingerprint.
# export MANAGER_URL=https://<test manager>          MANAGER_TOKEN=<short-lived test token, never committed>
# export MANAGER_CACERT=<path to the CA that signed the manager certificate, if it is not a public CA>
# export ZONE_ID=<the test zone id>                  AGENT_HOSTS="root@<host>:amd64 root@<host2>:arm64"
# export LB_HOST=<director 1> LB_HOST2=<director 2>  BACKEND_HOST=<backend>   QUERYLOG_HOST=root@<backend>
# export EXTERNAL_CLIENT=<ssh host outside the DoH network>  FRESH_HOST=<new host>  DEV_CONTAINER=<name> AGENT_IPS="<ip> ..."
