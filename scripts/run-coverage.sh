#!/usr/bin/env bash
# Produce branch/line JSON for the workspace and each executable package.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=coverage.env
. "$root/scripts/coverage.env"
output_dir="${COVERAGE_OUTPUT_DIR:-$root/target/coverage}"
status_file="${COVERAGE_JOB_STATUS_FILE:-}"
mkdir -p "$output_dir/packages"

blocked() {
    printf 'COVERAGE: BLOCKED: %s\n' "$*" >&2
    exit 2
}

command -v jq >/dev/null 2>&1 || blocked 'jq is required'
command -v rustup >/dev/null 2>&1 || blocked 'rustup is required for pinned branch coverage'
cargo_version="$(cargo llvm-cov --version 2>/dev/null || true)"
case "$cargo_version" in
    *"$CARGO_LLVM_COV_VERSION"*) ;;
    *) blocked "cargo-llvm-cov $CARGO_LLVM_COV_VERSION is required; found: ${cargo_version:-missing}" ;;
esac
rust_version="$(rustc "+$COVERAGE_RUST_TOOLCHAIN" --version 2>/dev/null || true)"
[ -n "$rust_version" ] || blocked "Rust toolchain $COVERAGE_RUST_TOOLCHAIN is required"
rustup component list --toolchain "$COVERAGE_RUST_TOOLCHAIN" --installed | \
    grep -q '^llvm-tools' || blocked "llvm-tools-preview is required for $COVERAGE_RUST_TOOLCHAIN"

jobs="$output_dir/jobs.tsv"
: >"$jobs"
for required_job in $COVERAGE_REQUIRED_JOBS; do
    status="not-run"
    if [ -n "$status_file" ] && [ -f "$status_file" ]; then
        found="$(awk -F '\t' -v job="$required_job" '$1 == job { value = $2 } END { print value }' "$status_file")"
        [ -z "$found" ] || status="$found"
    fi
    printf '%s\t%s\n' "$required_job" "$status" >>"$jobs"
done

run_coverage() {
    label="$1"
    output="$2"
    shift 2
    log="$(mktemp "${TMPDIR:-/tmp}/pathwarden-coverage-${label}.XXXXXX")"
    set +e
    cargo "+$COVERAGE_RUST_TOOLCHAIN" llvm-cov "$@" --branch --json --output-path "$output" \
        2>&1 | tee "$log"
    status="${PIPESTATUS[0]}"
    set -e
    if [ "$status" -ne 0 ]; then
        rm -f "$log"
        printf 'COVERAGE: FAIL: %s collection exited %s\n' "$label" "$status" >&2
        exit 1
    fi
    ignored="$(awk '/test result:/ { sum += $8 } END { print sum + 0 }' "$log")"
    rm -f "$log"
    jq -e --arg version "$CARGO_LLVM_COV_VERSION" '
        .cargo_llvm_cov.version == $version and
        (.data[0].totals.lines.percent | type == "number") and
        (.data[0].totals.branches.percent | type == "number")
    ' "$output" >/dev/null || {
        printf 'COVERAGE: FAIL: %s produced invalid or version-mismatched JSON\n' "$label" >&2
        exit 1
    }
    printf 'coverage-%s\tpass\tignored=%s\n' "$label" "$ignored" >>"$jobs"
}

cd "$root"
cargo "+$COVERAGE_RUST_TOOLCHAIN" llvm-cov clean --workspace
run_coverage workspace "$output_dir/workspace.json" --workspace
for package in $COVERAGE_EXECUTABLE_PACKAGES; do
    cargo "+$COVERAGE_RUST_TOOLCHAIN" llvm-cov clean --workspace
    run_coverage "$package" "$output_dir/packages/$package.json" --package "$package"
done

package_summaries="$output_dir/package-summaries.jsonl"
: >"$package_summaries"
for package in $COVERAGE_EXECUTABLE_PACKAGES; do
    jq -c --arg package "$package" '{
        package: $package,
        lines: .data[0].totals.lines.percent,
        branches: .data[0].totals.branches.percent
    }' "$output_dir/packages/$package.json" >>"$package_summaries"
done

jq -n \
    --arg rust "$rust_version" \
    --arg cargo_llvm_cov "$CARGO_LLVM_COV_VERSION" \
    --slurpfile workspace "$output_dir/workspace.json" \
    --slurpfile packages "$package_summaries" \
    --rawfile jobs "$jobs" '
    {
        schema_version: 1,
        toolchain: {rust: $rust, cargo_llvm_cov: $cargo_llvm_cov},
        workspace: {
            lines: $workspace[0].data[0].totals.lines.percent,
            branches: $workspace[0].data[0].totals.branches.percent
        },
        packages: ($packages | sort_by(.package)),
        jobs: ($jobs | split("\n") | map(select(length > 0) | split("\t") |
            {name: .[0], status: .[1], detail: (.[2] // "")}))
    }
' >"$output_dir/coverage-summary.json"

printf 'COVERAGE: PASS: workspace plus 8 executable package reports written to %s\n' "$output_dir"
