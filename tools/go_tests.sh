#!/usr/bin/env bash
# Offline Go race tests for the unified archive and pinned libagw transport.
set -euo pipefail

cd "$(dirname "$0")/.."
SCRATCH="${AWG_SCRATCH:-/var/tmp}"
mkdir -p "$SCRATCH"
TMP="$(mktemp -d "$SCRATCH/awg-suite-go-tests.XXXXXX")"
trap 'rm -rf -- "$TMP"' EXIT INT TERM
export TMPDIR="$TMP"
export GOTMPDIR="$TMP/gotmp"
export GOCACHE="${GOCACHE:-$SCRATCH/awg-suite-gocache}"
export GOPATH="${GOPATH:-$SCRATCH/awg-suite-gopath}"
export PYTHONDONTWRITEBYTECODE=1
mkdir -p "$GOTMPDIR" "$GOCACHE" "$GOPATH"

GO_BIN="${AWG_GO_BIN:-go}"
GOWORK="$(python3 -B tools/build_vendor_go.py --print-gowork)"
export GOWORK GOPROXY=off GOSUMDB=off
export CC="${AWG_HOST_CC:-clang}" CXX="${AWG_HOST_CXX:-clang++}"

cd app/go/awgbridge
"$GO_BIN" test -race ./...
"$GO_BIN" test -race github.com/amnezia-vpn/libagw/gateway
cd ../../..
tools/go_cabi_tests.sh
