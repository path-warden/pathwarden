#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

memory="$(printf '1MiB / 2GiB\n512KiB / 2GiB\n1.5MB / 2GB\n' |
    python3 "$root/deploy/scripts/measurement.py" memory-total)"
[ "$memory" -eq 3072864 ] || { printf 'unexpected memory total: %s\n' "$memory" >&2; exit 1; }

peak="$(printf '%s\n' \
    '{"totalBytes":1000}' '{"totalBytes":1150}' '{"totalBytes":1300}' '{"totalBytes":1200}' |
    python3 "$root/deploy/scripts/measurement.py" peak-incremental)"
[ "$peak" -eq 300 ] || { printf 'unexpected peak increment: %s\n' "$peak" >&2; exit 1; }

for sample in 'one 300 30 3000' 'two 100 10 1000' 'three 200 20 2000'; do
    set -- $sample
    cat >"$work/$1.json" <<EOF
{"runId":"$1","metrics":{"readyMs":$2,"scenarioMs":$3,"peakIncrementalBytes":$4},"images":[]}
EOF
done
python3 "$root/deploy/scripts/measurement.py" summarize --provider k3d \
    --output "$work/summary.json" "$work/one.json" "$work/two.json" "$work/three.json"
jq -e '
  .schemaVersion == 1 and
  .provider == "k3d" and
  (.samples | length) == 3 and
  .median.readyMs == 200 and
  .median.scenarioMs == 20 and
  .median.peakIncrementalBytes == 2000
' "$work/summary.json" >/dev/null

printf 'measurement tests: pass\n'
