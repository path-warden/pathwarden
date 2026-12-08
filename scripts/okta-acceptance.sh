#!/usr/bin/env bash
# Invoked after run-okta-integration.sh validates fixture-only inputs.
set -euo pipefail
umask 077
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
image=${1:?}; device=${2:?}; operator=${3:?}
runner=(bash "$root/scripts/run-okta-integration.sh")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
run_id="$(date -u +%Y%m%dT%H%M%SZ)-$$"
utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# Never export arbitrary cargo/provider output: an unexpected failure could contain
# an assertion payload. The original lane can be run alone for local diagnosis.
run() {
    local row=$1 mode=$2 backend=$3 marker=$4 rc=0
    shift 4
    printf 'OKTA-ACCEPTANCE run=%s case=%s mode=%s backend=%s START %s\n' "$run_id" "$row" "$mode" "$backend" "$(utc)"
    "$@" >"$work/log" 2>&1 || rc=$?
    if ((rc != 0)) || ! grep -Eq "$marker" "$work/log"; then
        printf 'OKTA-ACCEPTANCE run=%s case=%s mode=%s FAIL %s exit=%d (command failed or expected proof missing)\n' "$run_id" "$row" "$mode" "$(utc)" "$rc" >&2
        return 1
    fi
    # The two evidence formats contain only truncated receipt hashes, versions and counts.
    case $mode in
        writes) grep -Ex 'OKTA-EVIDENCE case=A06 consent_ref=[0-9a-f]{16} app_decision_version=[0-9]+ group_decision_version=[0-9]+ journal_writes=[0-9]+ final_sets=baseline' "$work/log" ;;
        drain) grep -Ex 'OKTA-EVIDENCE case=A07 drain_ref=[0-9a-f]{16} disabled_revision=[0-9]+ journal_writes=[0-9]+ final_sets=baseline issuer=denied' "$work/log" ;;
    esac
    printf 'OKTA-ACCEPTANCE run=%s case=%s mode=%s backend=%s PASS %s\n' "$run_id" "$row" "$mode" "$backend" "$(utc)"
}
cargo_offline=(env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy NO_PROXY='*' no_proxy='*' cargo test --locked --offline)
run setup isolation host-python '^Ran [1-9][0-9]* tests in ' python3 -IB scripts/test-okta-isolation.py
run A04 transport-policy loopback-https 'test reader_auth_paging_final_page_and_provider_error \.\.\. ok$' \
    "${cargo_offline[@]}" -p pw-okta-client --test https_management reader_auth_paging_final_page_and_provider_error
# operator includes candidate test, default cutover/rollback, device login and fresh publish MFA.
run A01-A02 operator postgres '^OKTA-INTEGRATION: offline operator passed ' "${runner[@]}" operator "$image" "$device" "$operator"
run A02 issuers standalone '^OKTA-INTEGRATION: offline issuer contracts passed ' "${runner[@]}" issuers "$image" "$device"
run A02 saml-assurance postgres '^OKTA-INTEGRATION: offline saml-assurance passed ' "${runner[@]}" saml-assurance "$image"
run A02 signed-callback memory 'signed_saml_callback_grants_only_the_first_delivery \.\.\. ok$' \
    "${cargo_offline[@]}" -p pw-webadmin signed_saml_callback_grants_only_the_first_delivery
run A03 workforce memory 'workforce_missed_push_reconciles_at_certificate_issuer \.\.\. ok$' "${runner[@]}" workforce
run A03 scim-profile memory 'okta09_scim_profile_push_only_rotation_and_errors \.\.\. ok$' "${runner[@]}" scim-profile
run A03 scheduled memory-sqlite 'okta08_scheduled_scan_interrupts_and_resumes_without_replay \.\.\. ok$' "${runner[@]}" scheduled
run A04 faults memory-sqlite 'a04_rejected_cursor_makes_no_token_or_resource_request \.\.\. ok$' "${runner[@]}" faults
run A05 governance memory 'a05_governance_portal_and_ownership \.\.\. ok$' "${runner[@]}" governance
run A06 writes memory 'a06_writes_observe_consent_readback_and_scoped_cleanup \.\.\. ok$' "${runner[@]}" writes
run A07 drain memory 'a07_lifecycle_drains_exact_edge_under_inflight_revoke \.\.\. ok$' "${runner[@]}" drain
printf 'OKTA-ACCEPTANCE run=%s cases=A01-A07 PASS %s tenant=not-run\n' "$run_id" "$(utc)"
