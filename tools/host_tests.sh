#!/usr/bin/env bash
# Configure and run host tests under ASan+UBSan (default), coverage (--cov), or libFuzzer (--fuzz).
set -euo pipefail

cd "$(dirname "$0")/.."

MODE="asan"
while [ "$#" -gt 0 ]; do
    case "$1" in
        --cov) MODE="cov" ;;
        --asan) MODE="asan" ;;
        --fuzz) MODE="fuzz" ;;
        *) echo "usage: $0 [--asan|--cov|--fuzz]" >&2; exit 1 ;;
    esac
    shift
done

SCRATCH="${AWG_SCRATCH:-/var/tmp}"
mkdir -p "$SCRATCH"
TMP="$(mktemp -d "$SCRATCH/awg-suite-host-tests.XXXXXX")"
trap 'rm -rf -- "$TMP"' EXIT INT TERM
export TMPDIR="$TMP"

VENDOR_CACHE="${AWG_VENDOR_CACHE:-/srv/ssd/Android/vendor-cache}"
CMAKE_ARGS=(
    -S .
    -B "$TMP/build"
    -G Ninja
    -DCMAKE_BUILD_TYPE=Debug
    -DAWG_VENDOR_CACHE="$VENDOR_CACHE"
)

if [ "$MODE" = "cov" ]; then
    CMAKE_ARGS+=(-DAWG_ENABLE_COVERAGE=ON)
elif [ "$MODE" = "fuzz" ]; then
    SANITIZER_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer"
    CMAKE_ARGS+=(
        -DAWG_BUILD_FUZZERS=ON
        -DCMAKE_C_FLAGS="$SANITIZER_FLAGS"
        -DCMAKE_CXX_FLAGS="$SANITIZER_FLAGS"
        -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined"
    )
else
    SANITIZER_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer"
    CMAKE_ARGS+=(
        -DCMAKE_C_FLAGS="$SANITIZER_FLAGS"
        -DCMAKE_CXX_FLAGS="$SANITIZER_FLAGS"
        -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined"
    )
fi

JOBS="${AWG_JOBS:-${CMAKE_BUILD_PARALLEL_LEVEL:-3}}"

CC=clang CXX=clang++ cmake "${CMAKE_ARGS[@]}"
if [ "$MODE" = "fuzz" ]; then
    cmake --build "$TMP/build" --target fuzz_dns_wire fuzz_config_codec fuzz_list_blob fuzz_gateway_json -j"$JOBS"
    ctest --test-dir "$TMP/build" -R '^fuzz_' --output-on-failure
    exit 0
fi
cmake --build "$TMP/build" -j"$JOBS"

if [ "$MODE" = "cov" ]; then
    mkdir -p "$TMP/prof"
    LLVM_PROFILE_FILE="$TMP/prof/%p.profraw" \
        ctest --test-dir "$TMP/build" --output-on-failure
    shopt -s nullglob
    PROFS=("$TMP/prof/"*.profraw)
    shopt -u nullglob
    [ "${#PROFS[@]}" -gt 0 ] || { echo "no profraw files generated" >&2; exit 1; }
    llvm-profdata merge -sparse "${PROFS[@]}" -o "$TMP/coverage.profdata"

    mapfile -t BINS < <(find "$TMP/build/tests/host" -maxdepth 3 -type f -executable ! -name '*.so' | sort)
    [ "${#BINS[@]}" -gt 0 ] || { echo "no host test executables found" >&2; exit 1; }
    OBJ_ARGS=()
    for b in "${BINS[@]:1}"; do
        OBJ_ARGS+=("-object=$b")
    done

    IGNORE_RE='(_deps|googletest|rapidcheck)'
    if [ -d core ]; then
        IGNORE_RE='(_deps|googletest|rapidcheck|tests/host)'
    fi
    llvm-cov report "${BINS[0]}" "${OBJ_ARGS[@]}" \
        -instr-profile="$TMP/coverage.profdata" \
        --ignore-filename-regex="$IGNORE_RE"
else
    ctest --test-dir "$TMP/build" --output-on-failure
fi

AWG_GO_BIN="${AWG_GO_BIN:-$(command -v go)}" tools/go_tests.sh
