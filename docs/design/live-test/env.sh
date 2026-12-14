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
# Pinned image (R5 code commit a735cb3e, image run 49402534636; encrypted services stay locked, so this is for regression runs only). Never use the moving tag for this test.
export AA_IMAGE=ghcr.io/westridaz/aa@sha256:235b2005f6dabe0840ec407b1447f185db92d2a294c2dbf20a068f64b702c778
export AA_AGENT_VERSION=a735cb3e4e84dc9fef63bc931296595f0044888c
