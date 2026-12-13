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
# Pinned image (run 49173808840). Never use the moving tag for this test.
export AA_IMAGE=ghcr.io/westridaz/aa@sha256:9c015ba3e9cc105d43759957458a9115fd6e4cab5a138eb261d3db9735eac1b4
export AA_AGENT_VERSION=7e9f6b53da528085206ee8e9329e1f903de21978
