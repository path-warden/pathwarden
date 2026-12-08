#!/usr/bin/env bash
# WP8 X4 acceptance: run narrowly filtered existing Rust tests.
set -euo pipefail
cd "$(dirname "$0")/.."

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
exact() {
  local package=$1 target=$2
  shift 2
  cargo test --locked -p "$package" "$target" -- --exact --format pretty --color never "$@" | tee "$work/result"
  local case_name
  for case_name do
    grep -Fxq "test $case_name ... ok" "$work/result" || { echo "Missing passing case: $package $case_name" >&2; return 1; }
  done
}
exact pw-backend-sqlite --test=wp7_restore standalone_cold_sqlite_backup_restore_preserves_authority_and_history
exact pw-recording --test=ownership durable_close_receipt_survives_retention_and_prevents_id_reuse policy_owns_idle_failure_and_only_strict_stops_user_io
exact pw-recording --lib recorder::tests::size_cap_truncates_without_killing_and_audits
exact pw-webadmin --lib tests::non_admin_denied_recordings_by_middleware tests::authorize_recording_grant_and_deny tests::stream_returns_asciicast_and_audits_view
echo 'WP8 X4 native recording checks: PASS'
