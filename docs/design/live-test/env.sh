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
# Pinned image (R3 code commit b7611602, image run 49383864201; DoH stays locked, so this is for regression runs only). Never use the moving tag for this test.
export AA_IMAGE=ghcr.io/westridaz/aa@sha256:dbc18367bd5355255aa14e1b424e962382a9bc3362e1f740d895b7a9ee49aee7
export AA_AGENT_VERSION=b76116028cae5ca340974695dae34fb93234595f
