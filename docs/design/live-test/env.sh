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
# Pinned R6.1 release candidate. Code commit 17a91195f949be2dd99aeba249ac27aef50ad49f (CI 49493266747, image
# run 49493266725, release-security run 49493266712). Encrypted protocols stay OFF until an administrator
# authorizes each one in the manager (scope test) AND the zone is marked as a test zone. Never use a moving tag.
# The acceptance script refuses to record a PASS unless AA_IMAGE is an immutable digest, and every result is
# stored with the fingerprints of these candidate values and of the topology below: change either and the
# old results are stale.
# R6.1.1 corrected manager image (frontend fix, commit 2cfda87cdb68224510ade7a80ac8324664417f14). The agent
# binaries inside are byte-identical to the R6.1 candidate (same sha256 below), so the agents need no change.
# The R6.1 image 177330493c25... is superseded for the manager only.
export AA_IMAGE=ghcr.io/westridaz/aa@sha256:5e01a5ac36ef8a262b9ac880346c7b9f76e9a1a86a5c0a8b9703069190707bf0
export AA_AGENT_VERSION=0.6.0-rc1-dev.05519fd7bc17
export AA_COMMIT=17a91195f949be2dd99aeba249ac27aef50ad49f
export AA_AGENT_SHA256_AMD64=599524808e12386a47e15553f5537e033640ac5d9473fd6216de82eb05c5f14f
export AA_AGENT_SHA256_ARM64=df854811b39cea47a8f796498d7991a64783ba51ce35b464b680a2936c29fb11
export AA_AGENT_SHA256_ARM=d92339e93c8a3fffb852e2263cd87383f19a2f33ea7b5a0e55c5c7b6a8f44667

# The tested topology: fill these for the test environment before running the acceptance script. A run with a
# variable unset makes the checks that need it UNVERIFIED. The values are part of the topology fingerprint.
# export MANAGER_URL=https://<test manager>          MANAGER_TOKEN=<short-lived test token, never committed>
# export MANAGER_CACERT=<path to the CA that signed the manager certificate, if it is not a public CA>
# export ZONE_ID=<the test zone id>                  AGENT_HOSTS="root@<host>:amd64 root@<host2>:arm64"
# export LB_HOST=<director 1> LB_HOST2=<director 2>  BACKEND_HOST=<backend>   QUERYLOG_HOST=root@<backend>
# export EXTERNAL_CLIENT=<ssh host outside the DoH network>  FRESH_HOST=<new host>  DEV_CONTAINER=<name> AGENT_IPS="<ip> ..."
