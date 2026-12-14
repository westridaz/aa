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
# Pinned image (Phase 4A.1, image run 49345760648). Never use the moving tag for this test.
export AA_IMAGE=ghcr.io/westridaz/aa@sha256:a39c2caf2715b19bfefaa9759737e3f5ed7308092633429f79cb2dfb80889701
export AA_AGENT_VERSION=e8042baac5e8eb3954a20d1773070fb1e4cf833a
