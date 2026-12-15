#!/usr/bin/env bash
# Isolated destination fixtures only. No source cluster, IdP, kubeconfig or operator credentials.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
work=$(mktemp -d)
server=''
cleanup() {
  if [[ -n $server ]]; then kill "$server" 2>/dev/null || :; wait "$server" 2>/dev/null || :; fi
  rm -rf -- "$work"
}
trap cleanup EXIT

# Rust's test runner succeeds on an empty filter; require every named case to actually pass.
exact() {
  local package=$1 target=$2 name
  shift 2
  cargo test --locked -p "$package" "$target" -- --exact --format pretty --color never "$@" | tee "$work/result"
  for name do
    grep -Fxq "test $name ... ok" "$work/result" || { echo "Missing passing case: $package $name" >&2; return 1; }
  done
}
cargo test --locked -p pw-rbac --test wp6_roles
exact pathwardctl --bin=pathwardctl tests::role_file_cannot_mix_policy_sources tests::parse_allow_rules_builds_expected_json \
  tests::parse_allow_rules_rejects_bad_specs tests::migration_guide_references_only_real_cli_flags
exact pw-auth --lib tests::unsupported_role_restrictions_are_not_published tests::role_endpoints_admin_gated_and_roundtrip \
  tests::ssh_user_principals_are_checked_deeply_and_bounded_by_parent tests::mfa::signed_flags_are_required_before_auth_can_mint_mfa \
  tests::kube_action::kube_action_forwards_only_one_connection_to_the_approved_target
exact pw-rbac --lib tests::effective_cap_is_min_across_roles_below_global
exact pw-webuser --lib federated::tests::verified_label_does_not_adopt_existing_local_account
exact pw-webadmin --lib tests::saml::signed_saml_group_change_rejects_unmapped_fresh_login_for_same_subject tests::role_create_update_delete_lifecycle_with_audit
exact pw-websession --lib tests::source_expiry_is_hard_renewal_ceiling tests::tampered_and_foreign_tokens_are_rejected
exact pw-ssh --lib server::tests::ssh_wire_rejects_untrusted_principal_expired_and_host_identities
exact pw-kube --lib forward::tests::strips_client_supplied_impersonation tests::authorize_allows_and_returns_impersonation_headers
exact pathward --bin=pathward tests::kube_bridge_closes_pending_tls_at_view_expiry
exact pw-proxy --lib tests::account_deletion_closes_live_app_and_denies_stale_authority tests::account_deletion_closes_forwarded_kube_and_denies_stale_authority
exact pw-connector --lib supervisor::tests::renewal_recovers_after_every_documented_retry_delay forward::tests::either_source_expiry_closes_live_tls_and_denies_new_forward_admission

# Exercise the operator's exact files through the CLI and real mTLS role API. The dev server
# and its authority live only on loopback and under the private temporary home.
cargo build --locked -p pathward-server -p pathwardctl
bin="$(cargo metadata --format-version 1 --no-deps | jq -er .target_directory)/debug"
read -r proxy debug < <(python3 - <<'PY'
import socket
with socket.socket() as a, socket.socket() as b:
    for s in (a, b): s.bind(('127.0.0.1', 0))
    print(a.getsockname()[1], b.getsockname()[1])
PY
)
clean=(env -i "PATH=$PATH" "HOME=$work")
"${clean[@]}" PATHWARD_BOOTSTRAP_ADMIN_DIR="$work/admin" PATHWARD_JOIN_TOKEN="$(openssl rand -hex 32)" \
  PATHWARD_AUTH_WORKLOAD_ISSUER_ENABLED=false \
  PATHWARD_PROXY_LISTEN_ADDR="127.0.0.1:$proxy" PATHWARD_PROXY_PUBLIC_ADDR="localhost:$proxy" \
  PATHWARD_DEBUG_LISTEN_ADDR="127.0.0.1:$debug" "$bin/pathward-server" --dev >"$work/server.log" 2>&1 & server=$!
for ((i=0; i<100; i++)); do
  kill -0 "$server" || { echo 'Disposable server exited before readiness' >&2; exit 1; }
  if curl --noproxy '*' -fsS --max-time 1 "http://127.0.0.1:$debug/healthz" >/dev/null 2>&1; then break; fi
  sleep 0.1
done
(( i < 100 )) || { echo 'Timed out waiting for disposable server' >&2; exit 1; }
ctl=("${clean[@]}" "$bin/pathwardctl" --proxy-addr "localhost:$proxy" --cert "$work/admin/admin-cert.pem" --key "$work/admin/admin-key.pem" --trust "$work/admin/trust.json")
roles=(examples/wp6/roles/*.json examples/wp6/clients/web-client.json)
for role in "${roles[@]}"; do "${ctl[@]}" role create --file "$role"; done
"${ctl[@]}" role ls >"$work/accepted.json"
for role in "${roles[@]}"; do
  jq -e --slurpfile want "$role" '
    def native: {allow:[],deny:[],require_mfa:false,delegated_step_up:[]} + .
      | (.allow, .deny, .delegated_step_up) |= map({labels:{}} + .);
    any(.[]; native == ($want[0] | native))
  ' "$work/accepted.json" >/dev/null || { echo "Accepted role differs from $role" >&2; exit 1; }
done
echo 'WP6 PASS: authored role round-trip, access decisions, independent trust, expiry and server-side revocation.'
