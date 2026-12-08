#!/usr/bin/env bash
set -euo pipefail
: "${PATHWARDCTL_CERT:?set PATHWARDCTL_CERT to owner-controlled admin certificate}"
: "${PATHWARDCTL_KEY:?set PATHWARDCTL_KEY to its owner-controlled private key}"
: "${PATHWARDCTL_TRUST:?set PATHWARDCTL_TRUST to owner-controlled trust enrollment}"
: "${PATHWARDCTL_PROXY_ADDR:?set live mTLS ingress}"
: "${CONNECTOR_FILE:?set secret-free connector JSON path}"
: "${CONNECTOR_NAME:?set connector name}"

root=$(cd "$(dirname "$0")" && pwd)
work=${TF_ACCEPTANCE_DIR:-"$root/.acceptance"}
plugins="$work/plugins/registry.terraform.io/pathwarden/pathwarden/0.1.0/$(go env GOOS)_$(go env GOARCH)"
mkdir -p "$plugins"
cp "$root/main.tf.example" "$work/main.tf"
if [[ -n "${TF_ACCEPTANCE_PROVIDER:-}" ]]; then
  install -m 700 "$TF_ACCEPTANCE_PROVIDER" "$plugins/terraform-provider-pathwarden_v0.1.0"
else
  (cd "$root" && go build -o "$plugins/terraform-provider-pathwarden_v0.1.0" .)
fi
cat >"$work/terraform.tfvars" <<EOF
pathwardctl = "${PATHWARDCTL_BIN:-pathwardctl}"
proxy_addr = "$PATHWARDCTL_PROXY_ADDR"
cert = "$PATHWARDCTL_CERT"
key = "$PATHWARDCTL_KEY"
trust = "$PATHWARDCTL_TRUST"
connector_file = "$CONNECTOR_FILE"
connector_name = "$CONNECTOR_NAME"
EOF
terraform_bin=${TERRAFORM_BIN:-terraform}
"$terraform_bin" -chdir="$work" init -input=false -plugin-dir="$work/plugins"

if [[ "${MODE:-existing}" == fresh ]]; then
  "$terraform_bin" -chdir="$work" apply -auto-approve -input=false -var-file=terraform.tfvars
else
  "$terraform_bin" -chdir="$work" import -input=false -var-file=terraform.tfvars pathwarden_sso_connector.this "$CONNECTOR_NAME"
fi
"$terraform_bin" -chdir="$work" validate
"$terraform_bin" -chdir="$work" plan -input=false -var-file=terraform.tfvars


callback() {
  local rev="$1"
  : "${CALLBACK_DRIVER:?set CALLBACK_DRIVER; it receives exact candidate revision only}"
  : "${TESTED_BY:?set human operator for callback proof}"
  export CONNECTOR_NAME TESTED_BY
  "$CALLBACK_DRIVER" "$rev"
}
status_json() {
  "${PATHWARDCTL_BIN:-pathwardctl}" --proxy-addr "$PATHWARDCTL_PROXY_ADDR" sso status "$CONNECTOR_NAME"
}
assert_published() {
  local pin="$1" observed
  observed=$(status_json | jq -c '{present,enabled,active_revision,candidate_revision,published_candidate_revision}')
  if ! jq -e --argjson pin "$pin" '.present and .enabled and (.active_revision > $pin) and .candidate_revision==$pin and .published_candidate_revision==$pin' <<<"$observed" >/dev/null; then
    echo "published status mismatch: $observed" >&2
    return 1
  fi
}

# Fresh mode first creates a draft, obtains the real human proof, and publishes
# that exact candidate. A subsequent plan must be a stable no-op.
if [[ "${MODE:-existing}" == fresh && "${ACTIVATE:-0}" == 1 ]]; then
  candidate=$(status_json | jq -er '.candidate_revision')
  callback "$candidate"
  cat >>"$work/terraform.tfvars" <<EOF
candidate_revision = $candidate
tested_by = "$TESTED_BY"
EOF
  "$terraform_bin" -chdir="$work" apply -auto-approve -input=false -var-file=terraform.tfvars
  assert_published "$candidate"
  "$terraform_bin" -chdir="$work" plan -detailed-exitcode -input=false -var-file=terraform.tfvars
fi

# Independently stage a changed candidate. Terraform must report drift (2), then
# reconcile only the draft. The new candidate is callback-tested and published
# separately, never by selecting the latest revision implicitly.
if [[ -n "${DRIFT_FILE:-}" ]]; then
  status_json | jq -e '.present and .active_revision' >/dev/null
  revision=$(status_json | jq -er '.revision')
  "${PATHWARDCTL_BIN:-pathwardctl}" --proxy-addr "$PATHWARDCTL_PROXY_ADDR" sso draft "$CONNECTOR_NAME" --expected-revision "$revision" --file "$DRIFT_FILE" >/dev/null
  set +e
  "$terraform_bin" -chdir="$work" plan -detailed-exitcode -input=false -var-file=terraform.tfvars
  plan_rc=$?
  set -e
  [[ "$plan_rc" == 2 ]] || { echo "expected detailed drift plan exit 2, got $plan_rc" >&2; exit 1; }
  sed -i '/^candidate_revision =/d;/^tested_by =/d' "$work/terraform.tfvars"
  "$terraform_bin" -chdir="$work" apply -auto-approve -input=false -var-file=terraform.tfvars
  "$terraform_bin" -chdir="$work" plan -detailed-exitcode -input=false -var-file=terraform.tfvars
  candidate=$(status_json | jq -er '.candidate_revision')
  callback "$candidate"
  cat >>"$work/terraform.tfvars" <<EOF
candidate_revision = $candidate
tested_by = "$TESTED_BY"
EOF
  "$terraform_bin" -chdir="$work" apply -auto-approve -input=false -var-file=terraform.tfvars
  assert_published "$candidate"
  imported_head=$(status_json | jq -er '.revision')
  "$terraform_bin" -chdir="$work" state rm pathwarden_sso_connector.this
  "$terraform_bin" -chdir="$work" import -input=false -var-file=terraform.tfvars pathwarden_sso_connector.this "$CONNECTOR_NAME"
  "$terraform_bin" -chdir="$work" apply -auto-approve -input=false -var-file=terraform.tfvars
  status_json | jq -e --argjson head "$imported_head" '.revision == $head' >/dev/null
  "$terraform_bin" -chdir="$work" plan -detailed-exitcode -input=false -var-file=terraform.tfvars
  # Check the actual persisted resource, not just the provider schema. The
  # connector body, reference values, private keys and callback tickets have
  # no state field; only operator inputs and public lifecycle coordinates do.
  "$terraform_bin" -chdir="$work" show -json | jq -e '
    .values.root_module.resources[] | select(.address=="pathwarden_sso_connector.this") |
    ((.values | keys) - ["activate_candidate_revision","active_revision","candidate_revision","default",
      "enabled","expected_pointer_revision","file_path","id","make_default","matches_candidate","name",
      "present","published_candidate_revision","revision","tested_by"] | length) == 0' >/dev/null
fi

if [[ "${ALLOW_DELETE:-0}" == 1 ]]; then
  old_state=''
  if [[ "${MODE:-existing}" == fresh && -n "${PW_FIXTURE_NETWORK:-}" ]]; then
    old_state=$(mktemp -d)
    trap 'rm -rf -- "$old_state"' EXIT
    "$terraform_bin" -chdir="$work" state pull >"$old_state/pre-delete.tfstate"
  fi
  "$terraform_bin" -chdir="$work" destroy -auto-approve -input=false -var-file=terraform.tfvars
  status_json | jq -e '(.present|not)' >/dev/null
  if [[ -n ${old_state:-} ]]; then
    # A destroy from a backup of the old state must not withdraw its successor.
    ctl=("${PATHWARDCTL_BIN:-pathwardctl}" --proxy-addr "$PATHWARDCTL_PROXY_ADDR" sso)
    floor=$(status_json | jq -er '.deleted_revision')
    successor=$("${ctl[@]}" draft "$CONNECTOR_NAME" --expected-revision "$floor" --file "$CONNECTOR_FILE" | jq -er '.candidate_revision')
    "$terraform_bin" -chdir="$work" plan -destroy -input=false -state="$old_state/pre-delete.tfstate" -out="$old_state/plan" -var-file=terraform.tfvars
    "$terraform_bin" -chdir="$work" show -json "$old_state/plan" | jq -e 'all(.resource_changes[]?; (.change.actions | index("delete")) == null)' >/dev/null
    "${ctl[@]}" delete "$CONNECTOR_NAME" --expected-revision "$successor" | jq -e '.present == false' >/dev/null
    echo "Terraform: retired state cannot plan deletion of the same-name replacement"
  fi
else
  echo "acceptance complete; set ALLOW_DELETE=1 to exercise live CAS tombstone deletion" >&2
fi
