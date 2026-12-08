#!/usr/bin/env bash
# Exercise pathwardctl with the scoped local operator's own device-issued credential.
set -euo pipefail
# Report where a sanitized CLI error occurred, without tracing the credential or handoff.
trap 'printf "Offline operator fixture failed at line %s\\n" "$LINENO" >&2' ERR
project=${COMPOSE_PROJECT_NAME:?}
root=$(cd "$(dirname "$0")" && pwd)
name="${project}_operator"; home="${name}_home"; temp=$(mktemp -d)
keep_home=${KEEP_OPERATOR_HOME:-0}
trap 'docker rm -f "$name" >/dev/null 2>&1 || :; if [[ "$keep_home" != 1 ]]; then docker volume rm "$home" >/dev/null 2>&1 || :; fi; rm -rf -- "$temp"' EXIT
net=(--network "${project}_okta" --pull never)
ca="$FIXTURE_DIR/cluster-ca.pem:/cluster-ca.pem:ro"
docker volume create "$home" >/dev/null
cred=/home/operator/.pathward/keys/okta-offline
docker run --rm --name "$name" "${net[@]}" -e HOME=/home/operator -v "$home:/home/operator" -v "$ca" \
  -v "$PATHWARD_DEVICE_CLI:/bin/pathward-device:ro" --entrypoint /bin/pathward-device "$PATHWARD_IMAGE" \
  --proxy-addr pw-a.test:443 --cluster okta-offline login --browser --ca /cluster-ca.pem >"$temp/device" 2>&1 &
pid=$!
id=''
for _ in {1..30}; do
  id=$(grep -oE 'https://pw-a\.test:443/web/login\?login_token=[a-f0-9]{64}$' "$temp/device" | cut -d= -f2 || :)
  [[ -n $id ]] && break
  kill -0 "$pid" 2>/dev/null || break
  sleep 1
done
[[ ${#id} == 64 ]] || { echo 'Operator credential request failed before local sign-in' >&2; exit 1; }
# No private bootstrap material leaves a replica. The fixture administrator creates a
# separate role and user; only that user's login is bound to the CLI credential request.
python_image=$(grep '^python:' "$root/images.lock")
docker run --rm -i "${net[@]}" -v "$ca" -e DEVICE_ID="$id" "$python_image" python -I - <"$root/seed-operators.py"
wait "$pid"
if [[ ${PATHWARD_DECLARATIVE:-} == 1 ]]; then
  source "$root/../cross-provider/declarative.sh"
  exit 0
fi
if [[ ${PATHWARD_OKTA_SCENARIO:-} == candidates ]]; then
  source "$root/../cross-provider/candidates.sh"
  exit 0
fi
cat >"$temp/draft.json" <<'JSON'
{"schema_version":1,"name":"cli-workforce","revision":0,"kind":"saml","metadata_url":"https://provider.test:9443/saml/metadata","issuer":"https://idp.test:8443/realms/pathwarden-offline","audience":"https://pw.test/saml","assertion_consumer_url":"https://pw.test/web/sso/cli-workforce/callback","signing_certificates":["env:SAML_PREVIOUS_PIN","env:SAML_SIGNING_CERT","env:SAML_NEXT_PIN"],"signing_key":"env:SAML_SP_SIGNING_KEY","signing_certificate":"env:SAML_SP_SIGNING_CERT","sign_requests":true,"require_signed_assertions":true,"binding":"http_post","use_email_name_id":true,"mappings":[{"claim":"username","value":"synthetic.saml.operator","roles":["admin"]}]}
JSON
ctl=(docker run --rm "${net[@]}" -v "$home:/home/operator" -v "$temp/draft.json:/draft.json:ro" -v "$PATHWARD_OPERATOR_CLI:/bin/pathwardctl:ro" --entrypoint /bin/pathwardctl "$PATHWARD_IMAGE" --proxy-addr pw-a.test:443 --cert "$cred/tls-cert.pem" --key "$cred/tls-key.pem" --trust "$cred/trust.json" okta)
target=(--tenant offline --integration cli-workforce)
"${ctl[@]}" enroll "${target[@]}" --org-id offline-org --org-origin https://provider.test:9443 --workforce-app-id 0oa-workforce | jq -e '.revision == 1 and .enabled == false and .mode == "login_only"' >/dev/null
"${ctl[@]}" draft "${target[@]}" --expected-revision 1 --file /draft.json | jq -e '.candidate_revision == 2 and .active_revision == null' >/dev/null
if "${ctl[@]}" draft "${target[@]}" --expected-revision 1 --file /draft.json >"$temp/stale" 2>&1 || ! grep -Fq 'HTTP 409' "$temp/stale"; then echo 'Expected stale draft to conflict' >&2; exit 1; fi
"${ctl[@]}" status "${target[@]}" | jq -e '.revision == 2 and .active_revision == null and .default == false and (tostring | contains("env:") | not)' >/dev/null
if "${ctl[@]}" publish "${target[@]}" --expected-revision 2 --candidate-revision 2 >"$temp/untested" 2>&1 || ! grep -Fq 'HTTP 403' "$temp/untested"; then
  echo 'Expected untested publication denial' >&2; exit 1
fi
projection=$("${ctl[@]}" lifecycle "${target[@]}" status --expected-revision 2 |
  jq -ce 'select(.revision == 2 and .mode == "login_only" and (has("obligations")|not))')
handoff=$("${ctl[@]}" test "${target[@]}" --expected-revision 2 --candidate-revision 2 --web-url https://pw.test |
  jq -er '.url | select(test("^https://pw\\.test/web/admin/okta#handoff=[a-f0-9]{64}$"))')
compose=(docker compose --env-file /dev/null --project-directory "$root" -f "$root/compose.yaml")
# The operator acquired a real device credential above. A diagnostic must not
# prepare, sign, or release another, even if its claim maps to admin.
device_events() {
  "${compose[@]}" exec -T postgres psql -U pathwarden -Atc "
    SELECT count(*) FROM kv WHERE key LIKE '/audit/events/%'
      AND convert_from(value,'UTF8')::jsonb->>'type' IN
      ('device.tls.prepare','device.tls.effect_claimed','device.tls.outcome','device_login.delivered')"
}
before=$(device_events)
(( before > 0 )) || { echo 'Missing baseline device credential evidence' >&2; exit 1; }
"${compose[@]}" exec -T -e CANDIDATE_HANDOFF_URL="$handoff" -e CLI_PROJECTION="$projection" management node --input-type=module - <"$root/cli-candidate-browser.mjs"
[[ $(device_events) == "$before" ]] || { echo 'Candidate produced device credential activity' >&2; exit 1; }
"${ctl[@]}" publish "${target[@]}" --expected-revision 2 --candidate-revision 2 | jq -e '.active_revision == 3 and .enabled' >/dev/null
echo 'Operator CLI: scoped enrollment, stale edit and untested publish denied; browser-tested SAML configuration published'
