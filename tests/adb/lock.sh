#!/usr/bin/env bash
# Wrap any ADB call in a device lock. Usage: tests/adb/lock.sh adb shell ...
set -euo pipefail
exec flock --close /var/tmp/android-awg-adb.lock "$@"
