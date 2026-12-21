#!/usr/bin/env bash
# T31: Verify single Go archive (<= 1 Go runtime), arm64-v8a only, and >= 16 KB ELF LOAD alignment.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
APK="${1:-}"
if [ -z "$APK" ]; then
    AWG_BUILD_ROOT="${AWG_BUILD_ROOT:-/var/tmp/awg-suite-gradle}"
    for cand in \
        "$AWG_BUILD_ROOT/build/app/outputs/apk/asan/app-asan.apk" \
        "$AWG_BUILD_ROOT/build/app/outputs/apk/debug/app-debug.apk" \
        "$ROOT/app/app/build/outputs/apk/asan/app-asan.apk" \
        "$ROOT/app/app/build/outputs/apk/debug/app-debug.apk"; do
        if [ -f "$cand" ]; then
            APK="$cand"
            break
        fi
    done
fi

if [ -z "$APK" ] || [ ! -f "$APK" ]; then
    echo "FAIL T31: APK not found: ${APK:-<none>}" >&2
    exit 1
fi

READELF="${LLVM_READELF:-$(command -v llvm-readelf || true)}"
NM="${LLVM_NM:-$(command -v llvm-nm || true)}"
if [ -z "$READELF" ] || [ -z "$NM" ]; then
    echo "FAIL T31: llvm-readelf and llvm-nm are required" >&2
    exit 1
fi

TMP="$(mktemp -d /var/tmp/awg-suite-t31.XXXXXX)"
trap 'rm -rf -- "$TMP"' EXIT INT TERM

entries="$(unzip -Z1 "$APK" | grep '^lib/' || true)"
if [ -z "$entries" ]; then
    echo "FAIL T31: no lib/ entries in $APK" >&2
    exit 1
fi

bad_abis="$(printf '%s\n' "$entries" | grep -v '^lib/arm64-v8a/' || true)"
if [ -n "$bad_abis" ]; then
    echo "FAIL T31: non-arm64-v8a entries found:" >&2
    printf '%s\n' "$bad_abis" >&2
    exit 1
fi

so_entries="$(printf '%s\n' "$entries" | grep '\.so$' || true)"
has_awgcore=0
has_asan_rt=0
has_wrap_sh=0

if printf '%s\n' "$entries" | grep -qx 'lib/arm64-v8a/wrap\.sh'; then
    has_wrap_sh=1
fi

while IFS= read -r entry; do
    [ -n "$entry" ] || continue
    base="${entry#lib/arm64-v8a/}"
    case "$base" in
        libawgcore.so)
            has_awgcore=1
            ;;
        libclang_rt.asan-aarch64-android.so)
            has_asan_rt=1
            ;;
        libclang_rt.hwasan-aarch64-android.so)
            ;;
        *)
            echo "FAIL T31: unexpected native library in APK: $entry" >&2
            exit 1
            ;;
    esac
done <<EOF
$so_entries
EOF

if [ "$has_awgcore" -ne 1 ]; then
    echo "FAIL T31: missing lib/arm64-v8a/libawgcore.so in $APK" >&2
    exit 1
fi

if [ "$has_asan_rt" -eq 1 ] && [ "$has_wrap_sh" -ne 1 ]; then
    echo "FAIL T31: ASan runtime packaged without lib/arm64-v8a/wrap.sh in $APK" >&2
    exit 1
fi

unzip -q -o "$APK" 'lib/arm64-v8a/*.so' -d "$TMP"

crosscall_count=0
x_crosscall_ptr_count=0
runtime_main_count=0
so_checked=0

for so in "$TMP"/lib/arm64-v8a/*.so; do
    [ -f "$so" ] || continue
    so_checked=$((so_checked + 1))

    load_out="$("$READELF" -l "$so")"
    align_check="$(printf '%s\n' "$load_out" | awk '
        /^[[:space:]]*LOAD[[:space:]]/ {
            line = $0
            if ($NF ~ /^0x[0-9a-fA-F]+$/) {
                tok = $NF
            } else if (getline nextline > 0) {
                n = split(nextline, a, /[[:space:]]+/)
                tok = a[n]
            } else {
                tok = ""
            }
            if (tok !~ /^0x[0-9a-fA-F]+$/) {
                print "BAD_ALIGN_PARSE:" line
                bad = 1
                next
            }
            val = strtonum(tok)
            if (val < 16384) {
                print "LOW_ALIGN:" tok ":" line
                bad = 1
            }
        }
        END { exit bad ? 1 : 0 }
    ')" || {
        echo "FAIL T31: ELF PT_LOAD alignment < 16384 in $(basename "$so"):" >&2
        printf '%s\n' "$align_check" >&2
        exit 1
    }

    syms="$({ "$NM" -D --defined-only "$so" 2>/dev/null || true; "$NM" --defined-only "$so" 2>/dev/null || true; } | awk '{print $NF}' | sort -u)"
    if grep -Fxq '_crosscall2' <<< "$syms"; then
        crosscall_count=$((crosscall_count + 1))
    fi
    if grep -Fxq 'x_crosscall2_ptr' <<< "$syms"; then
        x_crosscall_ptr_count=$((x_crosscall_ptr_count + 1))
    fi
    if grep -Fxq 'runtime.main' <<< "$syms"; then
        runtime_main_count=$((runtime_main_count + 1))
    fi
done

if [ "$crosscall_count" -gt 1 ] || [ "$x_crosscall_ptr_count" -gt 1 ] || [ "$runtime_main_count" -gt 1 ]; then
    echo "FAIL T31: duplicate Go runtime detected (_crosscall2=$crosscall_count, x_crosscall2_ptr=$x_crosscall_ptr_count, runtime.main=$runtime_main_count)" >&2
    exit 1
fi

go_markers=$((crosscall_count + x_crosscall_ptr_count + runtime_main_count))
if [ "$go_markers" -eq 0 ]; then
    echo "FAIL T31: expected unified Go runtime marker in libawgcore.so, found 0" >&2
    exit 1
fi

echo "PASS T31: $(basename "$APK") (arm64-v8a only, $so_checked .so >=16KB LOAD align, Go runtime count <= 1 [x_crosscall2_ptr=$x_crosscall_ptr_count, _crosscall2=$crosscall_count, runtime.main=$runtime_main_count], wrap_sh=$has_wrap_sh)"
