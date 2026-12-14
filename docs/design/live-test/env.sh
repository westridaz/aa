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
# Pinned image (R2 code commit 440abde4, image run 49369112746). Never use the moving tag for this test.
export AA_IMAGE=ghcr.io/westridaz/aa@sha256:7c0abb9fda998ff7ed78cff9d9b2591e880bf5db6f315ea101de988eaee92019
export AA_AGENT_VERSION=440abde46601bd82736d2adb573949b1bdd3bdf3
