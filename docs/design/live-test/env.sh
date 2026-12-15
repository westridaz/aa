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
# R6.2.1 release candidate (implementation commit 279c435962433f5dc4d82c3d7ed3458d674eefa9, agent source commit
# cfa62ee2398db21940b25ba61aa532fe5bec4fd9). A NEW AGENT artifact: it supersedes R6.2 (agent 0.6.0-rc1-dev.158811f14eb5,
# image f1d93dfc...), whose legacy plain-DNS directors reported no runtime evidence. Every acceptance result recorded against
# an earlier candidate (R6.1 / R6.1.1 / R6.2) is stale and carries no PASS over.
# Superseded images: R6.1 177330493c25..., R6.1.1 5e01a5ac36ef..., R6.2 f1d93dfcf187....
export AA_IMAGE=ghcr.io/westridaz/aa@sha256:1b7e453f30d28fe51bd15d6ec6337f7e66b5c997749830fab0054c3961b70b92
export AA_AGENT_VERSION=0.6.0-rc1-dev.aa5258d86fd1
export AA_COMMIT=cfa62ee2398db21940b25ba61aa532fe5bec4fd9
export AA_AGENT_SHA256_AMD64=a8cb7a7e3d7b80ff390796b8cdbec2378e37f0bd16057ac1c6689db27453597b
export AA_AGENT_SHA256_ARM64=753b3a85e3a9de6103568f0362283b8f9b157ecf2e67c480ddd505a105d1bd32
export AA_AGENT_SHA256_ARM=c20e4ead962895f0f80c9ece602786ce9aaae0e1f75a86628ef1af7ffd8de79e

# The tested topology: fill these for the test environment before running the acceptance script. A run with a
# variable unset makes the checks that need it UNVERIFIED. The values are part of the topology fingerprint.
# export MANAGER_URL=https://<test manager>          MANAGER_TOKEN=<short-lived test token, never committed>
# export MANAGER_CACERT=<path to the CA that signed the manager certificate, if it is not a public CA>
# export ZONE_ID=<the test zone id>                  AGENT_HOSTS="root@<host>:amd64 root@<host2>:arm64"
# export LB_HOST=<director 1> LB_HOST2=<director 2>  BACKEND_HOST=<backend>   QUERYLOG_HOST=root@<backend>
# export EXTERNAL_CLIENT=<ssh host outside the DoH network>  FRESH_HOST=<new host>  DEV_CONTAINER=<name> AGENT_IPS="<ip> ..."
