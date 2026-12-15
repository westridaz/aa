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
# Pinned R6.1 release candidate. Code commit 6aff908f64c15d678a12672dd9d4ff98fa892514 (CI 49493266747, image
# run 49493266725, release-security run 49493266712). Encrypted protocols stay OFF until an administrator
# authorizes each one in the manager (scope test) AND the zone is marked as a test zone. Never use a moving tag.
# The acceptance script refuses to record a PASS unless AA_IMAGE is an immutable digest, and every result is
# stored with the fingerprints of these candidate values and of the topology below: change either and the
# old results are stale.
# R6.2 release candidate (implementation commit af85c8410c531e9478618de894bacc3ba80426e8, agent source commit
# 6aff908f64c15d678a12672dd9d4ff98fa892514). Unlike R6.1.1 this is a NEW AGENT artifact: the agents must be
# updated, and every acceptance result recorded against the R6.1 / R6.1.1 candidates (agent 0.6.0-rc1-dev.05519fd7bc17,
# build commit 17a91195..., image 5e01a5ac...) is stale and carries no PASS over. Superseded: R6.1 image
# 177330493c25..., R6.1.1 image 5e01a5ac36ef....
export AA_IMAGE=ghcr.io/westridaz/aa@sha256:f1d93dfcf187f5e3fa63bd49fbde593e5b0fe58e89f514a14e5744298799076d
export AA_AGENT_VERSION=0.6.0-rc1-dev.158811f14eb5
export AA_COMMIT=6aff908f64c15d678a12672dd9d4ff98fa892514
export AA_AGENT_SHA256_AMD64=392b2873ee794ad4f99e5b160f07ae98dceb85785edeb92c33b2ba7c3bf49c1b
export AA_AGENT_SHA256_ARM64=6b31df70b8c55643431090c6702d751ad4bf0b9c12992bf117c216161a844a69
export AA_AGENT_SHA256_ARM=d3b9ff2a817b6b8ec80667b8b34d54b414ba7b7fd109a7dd90673e6976a19f02

# The tested topology: fill these for the test environment before running the acceptance script. A run with a
# variable unset makes the checks that need it UNVERIFIED. The values are part of the topology fingerprint.
# export MANAGER_URL=https://<test manager>          MANAGER_TOKEN=<short-lived test token, never committed>
# export MANAGER_CACERT=<path to the CA that signed the manager certificate, if it is not a public CA>
# export ZONE_ID=<the test zone id>                  AGENT_HOSTS="root@<host>:amd64 root@<host2>:arm64"
# export LB_HOST=<director 1> LB_HOST2=<director 2>  BACKEND_HOST=<backend>   QUERYLOG_HOST=root@<backend>
# export EXTERNAL_CLIENT=<ssh host outside the DoH network>  FRESH_HOST=<new host>  DEV_CONTAINER=<name> AGENT_IPS="<ip> ..."
