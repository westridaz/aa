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
# Pinned image (R1 code commit 73a1dee4, image run 49350721337). Never use the moving tag for this test.
export AA_IMAGE=ghcr.io/westridaz/aa@sha256:75c5e3690b7a8f059e97a7bc420bdfbefb0798f81530ca29b26d68dac43341b0
export AA_AGENT_VERSION=73a1dee46aa7564a258b6ec2099ab44b0b12cd57
