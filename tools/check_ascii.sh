#!/usr/bin/env bash
# Fail on non-ASCII bytes in files that must stay ASCII (SPEC 19.1, AGENTS rule 10).
# Localized documentation (*.ru.md) is explicitly UTF-8 and exempt.
set -uo pipefail
cd "$(dirname "$0")/.."
bad=0
while IFS= read -r -d '' f; do
    if LC_ALL=C grep -nP '[^\x00-\x7F]' "$f" >/dev/null 2>&1; then
        echo "$f"; LC_ALL=C grep -nP '[^\x00-\x7F]' "$f" | head -3 | sed 's/^/    /'
        bad=1
    fi
done < <(find . -type f \( -name '*.md' -o -name '*.sh' -o -name '*.py' -o -name '*.hpp' \
    -o -name '*.cpp' -o -name '*.h' -o -name '*.json' -o -name '*.txt' -o -name 'CMakeLists.txt' \) \
    -not -path './.git/*' -not -path '*/build/*' -not -path '*/.cxx/*' -not -path '*/.gradle/*' \
    -not -name '*.ru.md' -print0)
[ "$bad" -eq 0 ] || { echo "non-ASCII found"; exit 1; }
echo "ascii clean"
