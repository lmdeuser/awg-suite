#!/system/bin/sh
HERE=$(cd "$(dirname "$0")" && pwd)
export ASAN_OPTIONS=allow_user_segv_handler=1:detect_leaks=0:detect_container_overflow=0
export LD_PRELOAD="$HERE/libclang_rt.asan-aarch64-android.so"
exec "$@"
