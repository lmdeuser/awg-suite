#!/usr/bin/env bash
# Machine gates for the android tree. Exit codes: 0 pass, 1 fail, 2 unimplemented.
# Stages: ci, host (default), device, full.
#   tools/gate.sh [ci|host|device|full]
#   tools/gate.sh diff-budget [stage]  (single check, used as a step)
set -uo pipefail

cd "$(dirname "$0")/.."
BUDGET_LINES=300

step() {
    local name="$1"; shift
    local out rc
    out="$("$@" 2>&1)"; rc=$?
    case "$rc" in
        0) RESULTS+=("PASS $name") ;;
        2) RESULTS+=("SKIP $name"); SKIPPED=$((SKIPPED + 1)); SKIPPED_NAMES+=("$name") ;;
        *) RESULTS+=("FAIL $name"); FAILED=$((FAILED + 1)); printf '%s\n' "$out" | sed 's/^/    /' ;;
    esac
}

diff_budget() {
    if ! git rev-parse --git-dir >/dev/null 2>&1; then
        echo "no git repo; cannot measure a diff against a base"
        exit 2
    fi
    local mode="${1:-host}"
    local range="" base
    if [ "$mode" = ci ]; then range="${GATE_DIFF_RANGE:-}"; fi
    if [ "$mode" != ci ]; then
        base="$(git merge-base HEAD '@{upstream}' 2>/dev/null || git merge-base HEAD origin/main 2>/dev/null || true)"
        if [ -n "$base" ] && [ "$base" != "$(git rev-parse HEAD)" ]; then
            range="$base..HEAD"
        fi
    fi
    if [ -z "$range" ]; then
        if git rev-parse --verify HEAD~1 >/dev/null 2>&1; then
            range="HEAD~1..HEAD"
        else
            range="HEAD"
        fi
    fi
    local top commits sha changed over
    local -a pathspecs=(.)
    top="$(git rev-parse --show-toplevel)"
    commits="$(git rev-list "$range" 2>/dev/null)" || {
        echo "invalid diff range: $range"
        [ "$mode" = ci ] && exit 2
        exit 1
    }
    if [ -z "$commits" ]; then
        echo "no commits in range: $range (budget $BUDGET_LINES)"
        [ "$mode" != ci ] || return 0
    fi
    over=0
    while IFS= read -r sha; do
        [ -n "$sha" ] || continue
        changed="$(git -C "$top" diff-tree --diff-merges=first-parent --root --no-commit-id --numstat -r "$sha" -- "${pathspecs[@]}" | awk '{s+=$1+$2} END {print s+0}')" || exit 1
        echo "commit $sha: $changed changed lines (budget $BUDGET_LINES)"
        if [ "$changed" -gt "$BUDGET_LINES" ]; then
            echo "over budget on $sha ($changed > $BUDGET_LINES), split the ticket"
            over=1
        fi
    done <<< "$commits"
    [ "$over" -eq 0 ] || exit 1
    if [ "$mode" != ci ]; then
        changed="$(git -C "$top" diff --numstat HEAD -- "${pathspecs[@]}" | awk '{s+=$1+$2} END {print s+0}')" || exit 1
        echo "pending tracked changes: $changed lines (budget $BUDGET_LINES)"
        [ "$changed" -le "$BUDGET_LINES" ] || exit 1
    fi
}

if [ "${1:-}" = "diff-budget" ]; then
    diff_budget "${2:-${GATE_STAGE:-host}}"
    exit $?
fi

STAGE="${1:-host}"
FAILED=0
SKIPPED=0
STRICT="${GATE_STRICT:-0}"
declare -a RESULTS
declare -a SKIPPED_NAMES=()

step ascii tools/check_ascii.sh
step layers python3 -B tools/layers.py
step layers-tests python3 -B tools/test_layers.py
step api-contracts python3 -B tools/api_scan.py
step ctrl-contract-tests python3 -B tools/test_ctrl_contract.py
step adb-harness-tests tools/test_adb_harness.sh
step zero-telemetry python3 -B tools/check_zero_telemetry.py
step zero-telemetry-tests python3 -B tools/test_zero_telemetry.py
step ledger python3 -B tools/ledger_check.py
step sync-lock python3 -B tools/sync_check.py
step sync-lock-tests python3 -B tools/test_sync_check.py
step vendor-manifest python3 -B tools/vendor_manifest.py check
step vendor-manifest-tests python3 -B tools/test_vendor_manifest.py
step templates-runlog python3 -B tools/test_templates_and_runlog.py
step gate-ci-tests python3 -B tools/test_gate_ci.py
step vector-tests python3 -B tools/test_vectors.py
step vectors python3 -B tools/vectors.py check
step diff-budget tools/gate.sh diff-budget "$STAGE"

if [ "$STAGE" = "ci" ]; then
    RESULTS+=("SKIP host-tests (ci stage: no C/C++ toolchain)")
    SKIPPED=$((SKIPPED + 1))
    SKIPPED_NAMES+=("host-tests")
elif [ ! -f CMakeLists.txt ]; then
    RESULTS+=("SKIP host-tests (no CMake project yet)")
    SKIPPED=$((SKIPPED + 1))
    SKIPPED_NAMES+=("host-tests")
elif ! command -v cmake >/dev/null 2>&1 || ! command -v clang >/dev/null 2>&1 || ! command -v clang++ >/dev/null 2>&1; then
    RESULTS+=("SKIP host-tests (cmake/clang absent)")
    SKIPPED=$((SKIPPED + 1))
    SKIPPED_NAMES+=("host-tests")
else
    step host-tests tools/host_tests.sh
fi

if [ "$STAGE" = "device" ] || [ "$STAGE" = "full" ]; then
    step device-matrix tests/adb/run.sh
fi

if [ "$STAGE" = "full" ]; then
    step parity python3 -B tools/vectors.py replay --gate
fi

printf '\n== gate summary (stage %s)\n' "$STAGE"
printf '%s\n' "${RESULTS[@]}"
BLOCKING_SKIPS=0
if [ "$STRICT" = "1" ]; then
    for n in "${SKIPPED_NAMES[@]:-}"; do
        [ -n "$n" ] || continue
        case "$n" in diff-budget*) ;; *) BLOCKING_SKIPS=$((BLOCKING_SKIPS + 1)) ;; esac
    done
fi
if [ "$FAILED" -gt 0 ] || [ "$BLOCKING_SKIPS" -gt 0 ]; then
    printf '\nGATE FAIL: %d red, %d skipped (%d blocking under GATE_STRICT)\n' \
        "$FAILED" "$SKIPPED" "$BLOCKING_SKIPS"
    exit 1
fi
printf '\nGATE PASS: %d step(s) skipped\n' "$SKIPPED"
