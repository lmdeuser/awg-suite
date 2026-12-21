#!/usr/bin/env bash
# Build and exercise the actual exported Gateway C ABI with bounded offline inputs.
set -euo pipefail

cd "$(dirname "$0")/.."
SCRATCH="${AWG_SCRATCH:-/var/tmp}"
mkdir -p "$SCRATCH"
TMP="$(mktemp -d "$SCRATCH/awg-suite-go-cabi-tests.XXXXXX")"
trap 'rm -rf -- "$TMP"' EXIT INT TERM
export TMPDIR="$TMP" GOTMPDIR="$TMP/gotmp"
export GOCACHE="${GOCACHE:-$SCRATCH/awg-suite-gocache}"
export GOPATH="${GOPATH:-$SCRATCH/awg-suite-gopath}"
export PYTHONDONTWRITEBYTECODE=1
mkdir -p "$GOTMPDIR" "$GOCACHE" "$GOPATH"

GO_BIN="${AWG_GO_BIN:-go}"
GOWORK="$(python3 -B tools/build_vendor_go.py --print-gowork)"
export GOWORK GOPROXY=off GOSUMDB=off GOFLAGS=-buildvcs=false
export CC="${AWG_HOST_CC:-clang}" CXX="${AWG_HOST_CXX:-clang++}"

cd app/go/awgbridge
"$GO_BIN" build -buildmode=c-shared -trimpath -o "$TMP/libawgbridge.so" .
cd ../../..
"${AWG_HOST_CC:-clang}" -std=c11 -Wall -Wextra -Werror \
    -I"$TMP" tests/host/gateway/test_gateway_cabi.c \
    -L"$TMP" -lawgbridge -Wl,-rpath,"$TMP" -pthread -o "$TMP/test_gateway_cabi"
"$TMP/test_gateway_cabi"
