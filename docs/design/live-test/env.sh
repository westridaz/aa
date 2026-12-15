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
# Pinned R6 release candidate (code commit 832c2cad2a9faf19927cb0027b077261958fb4ef, image run 49428690848). Encrypted protocols stay OFF
# until an administrator authorizes each one in the manager (scope test). Never use the moving tag for this test.
export AA_IMAGE=ghcr.io/westridaz/aa@sha256:bbc6f55d187712fb26a8ff82fb4c93157ff6bc84c673e790cca262ef0bfbe352
export AA_AGENT_VERSION=0.6.0-rc1-dev.9cc85882cbd5
