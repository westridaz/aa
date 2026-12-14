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
# Pinned image (R4 code commit 75afe80e, image run 49415634213; encrypted services stay locked, so this is for regression runs only). Never use the moving tag for this test.
export AA_IMAGE=ghcr.io/westridaz/aa@sha256:46ab59bf4f05612ee4d4b83702fdb26c6af2adcc8686b60188ae9cc31acc944f
export AA_AGENT_VERSION=75afe80ee67622bc1145441a16df097392b25683
