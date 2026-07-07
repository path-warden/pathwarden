#!/usr/bin/env bash
# Fail if production code contains .unwrap() or .expect(). Test code (everything from the first
# `#[cfg(test)]` line to end-of-file, by convention) is exempt, as are Cargo integration-test files
# under any `tests/` directory (compiled only under `cargo test`, like `#[cfg(test)]` modules). This
# backstops the clippy `unwrap_used`/`expect_used` denies. Reference: tasks.md 1.3; Requirement 23.1.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
violations=0

while IFS= read -r -d '' file; do
    # Print only lines before the first `#[cfg(test)]`, then scan for forbidden calls.
    offending="$(awk '
        /#\[cfg\(test\)\]/ { exit }
        {
            line = $0
            sub(/^[ \t]+/, "", line)
        }
        line ~ /^\/\// { next }                      # skip // and //! comment lines
        /\.unwrap\(\)|\.expect\(/ { print FILENAME ":" FNR ": " $0 }
    ' "$file" || true)"
    if [ -n "$offending" ]; then
        echo "$offending"
        violations=1
    fi
done < <(find "$root/crates" "$root/services" "$root/bins" -name '*.rs' -not -path '*/tests/*' -print0 2>/dev/null)

if [ "$violations" -ne 0 ]; then
    echo "ERROR: .unwrap()/.expect() found in production code (see above)." >&2
    exit 1
fi
echo "no-panic gate: clean"
