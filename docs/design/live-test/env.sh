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
# Pinned image (Phase 4A.1, image run 49243970785). Never use the moving tag for this test.
export AA_IMAGE=ghcr.io/westridaz/aa@sha256:4e3cbaa5db0e841bbdf77e3aec4d470cc3cddc1d253979a65a7b26c62572e582
export AA_AGENT_VERSION=ca4115d578bf47cbbd78a0239878cf9942e1ba37
