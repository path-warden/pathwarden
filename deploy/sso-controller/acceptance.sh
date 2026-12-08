#!/bin/sh
set -eu

ns=test
cr=oidc
connector=${CONNECTOR_NAME:-test-oidc}
: "${PATHWARDCTL:?set PATHWARDCTL to the real mTLS pathwardctl binary}"
: "${CALLBACK_DRIVER:?set CALLBACK_DRIVER to the real human callback executable}"
: "${CONNECTOR_FILE:?set CONNECTOR_FILE to the fixture's full protocol object JSON}"
: "${TESTED_BY:?set TESTED_BY to the human operator identity}"
ctl() { "$PATHWARDCTL" sso "$@"; }

if kubectl -n "$ns" get ssoconnector "$cr" >/dev/null 2>&1; then
  echo "refusing to touch pre-existing $ns/$cr" >&2
  exit 1
fi
trap 'kubectl -n "$ns" delete ssoconnector "$cr" --ignore-not-found --timeout=60s >/dev/null 2>&1 || true' EXIT
resource=$(jq 'del(.schema_version,.name,.revision,.enabled)' "$CONNECTOR_FILE")
test -n "$resource"
server_status() { ctl status "$connector"; }
cr_json() { kubectl -n "$ns" get ssoconnector "$cr" -o json; }
wait_cr() {
  expression=$1
  i=0
  while [ "$i" -lt 90 ]; do
    if cr_json | jq -e "$expression" >/dev/null 2>&1; then return 0; fi
    i=$((i + 1)); sleep 2
  done
  echo "timed out waiting for $expression" >&2
  return 1
}
wait_candidate() { wait_cr '.status.candidateRevision != null and (.status.candidateRevision|tonumber) > 0'; }
apply_spec() {
  jq -n --argjson resource "$resource" --argjson importRevision "${1:-null}" \
    --argjson candidateRevision "${2:-null}" --arg testedBy "${3:-}" \
    --argjson retainOnDelete "${4:-false}" \
    '{apiVersion:"sso.pathwarden.dev/v1alpha1",kind:"SSOConnector",
      metadata:{name:"oidc",namespace:"test"},
      spec:({resource:$resource,retainOnDelete:$retainOnDelete}
        + (if $importRevision != null then {importRevision:$importRevision} else {} end)
        + (if $candidateRevision != null then {candidateRevision:$candidateRevision} else {} end)
        + (if $testedBy != "" then {testedBy:$testedBy} else {} end))}' |
    kubectl apply -f - >/dev/null
}
patch_proof() {
  kubectl -n "$ns" patch ssoconnector "$cr" --type merge -p \
    "$(jq -cn --arg t "$TESTED_BY" --argjson c "$1" '{spec:{testedBy:$t,candidateRevision:$c}}')" >/dev/null
}
clear_proof() {
  kubectl -n "$ns" patch ssoconnector "$cr" --type json \
    -p '[{"op":"remove","path":"/spec/testedBy"},{"op":"remove","path":"/spec/candidateRevision"}]' >/dev/null 2>&1 || true
}

# Initial create stages an inactive candidate and must not publish it.
apply_spec
wait_candidate
wait_cr '.status.observedGeneration == (.metadata.generation|tonumber)'
candidate=$(cr_json | jq -er '.status.candidateRevision|tonumber')
patch_proof "$candidate"
wait_cr '.status.conditions[] | select(.type=="Ready" and .reason=="PublishBlocked" and .status=="False")'

# A real operator callback is the only activation proof; no callback is faked here.
"$CALLBACK_DRIVER" "$candidate"
clear_proof
patch_proof "$candidate"
wait_cr '.status.observedGeneration == .metadata.generation and any(.status.conditions[]; .reason=="Published" and .status=="True")'
server_candidate=$(server_status | jq -er '.published_candidate_revision|tonumber')
test "$server_candidate" = "$candidate"
server_active=$(server_status | jq -er '.active_revision|tonumber')
wait_cr ".status.activeRevision == $server_active and .status.observedGeneration == (.metadata.generation|tonumber)"

# Force an observed generation without changing connector intent. Do not count a
# stale status read before the controller has reconciled the new generation.
revision=$(cr_json | jq -er '.status.revision')
kubectl -n "$ns" patch ssoconnector "$cr" --type merge -p '{"spec":{"retainOnDelete":true}}' >/dev/null
generation=$(cr_json | jq -er '.metadata.generation')
wait_cr ".status.observedGeneration == $generation and .status.revision == $revision"

# Edit the protocol object: drift must produce a new candidate requiring a new callback.
resource=$(jq 'del(.schema_version,.name,.revision,.enabled) | .credential_ttl_secs=300' "$CONNECTOR_FILE")
clear_proof
apply_spec
wait_cr ".metadata.generation > $generation and (.status.candidateRevision|tonumber) > $candidate"
next=$(cr_json | jq -er '.status.candidateRevision|tonumber')
"$CALLBACK_DRIVER" "$next"
patch_proof "$next"
wait_cr '.status.observedGeneration == .metadata.generation and any(.status.conditions[]; .reason=="Published" and .status=="True")'
server_candidate=$(server_status | jq -er '.published_candidate_revision|tonumber')
test "$server_candidate" = "$next"
server_active=$(server_status | jq -er '.active_revision|tonumber')
wait_cr ".status.activeRevision == $server_active and .status.observedGeneration == (.metadata.generation|tonumber)"

# Retain-on-delete removes the CR but deliberately retains the owned connector.
kubectl -n "$ns" patch ssoconnector "$cr" --type merge -p '{"spec":{"retainOnDelete":true}}' >/dev/null
kubectl -n "$ns" delete ssoconnector "$cr" --wait=true --timeout=60s >/dev/null
test "$(server_status | jq -r .present)" = true

# Import is explicit and revision-bound; it must not adopt an unrelated revision.
head=$(server_status | jq -er '.revision')
apply_spec "$head"
wait_cr ".status.revision == $head and .status.activeRevision == $server_active and .status.observedGeneration == .metadata.generation"

# Final deletion is not retained and must tombstone the owned connector.
kubectl -n "$ns" patch ssoconnector "$cr" --type merge -p '{"spec":{"retainOnDelete":false}}' >/dev/null
kubectl -n "$ns" delete ssoconnector "$cr" --wait=true --timeout=60s >/dev/null
test "$(server_status | jq -r .present)" = false
printf '%s\n' 'live SSO controller staged, proof-gated, drifted, retained, imported, and safely deleted'
