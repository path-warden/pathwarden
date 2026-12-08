# Sourced inside the disposable fixture after the operator has obtained mTLS credentials.
# No generated private key, credential or callback ticket crosses the fixture boundary.
compose=(docker compose --env-file /dev/null --project-directory "$root" -f "$root/compose.yaml")
export CONNECTOR_NAME=test-oidc CONNECTOR_FILE="$temp/connector.json" TESTED_BY=fixture.cli.operator
export PATHWARDCTL_PROXY_ADDR=pw-a.test:443 PATHWARDCTL_CERT="$cred/tls-cert.pem" PATHWARDCTL_KEY="$cred/tls-key.pem" PATHWARDCTL_TRUST="$cred/trust.json"
export PW_FIXTURE_VOLUME="$home" PW_FIXTURE_NETWORK="${project}_okta" PW_FIXTURE_ROOT="$root" PW_FIXTURE_BIN="$PATHWARD_OPERATOR_CLI"
export PATHWARDCTL_BIN="$temp/pathwardctl" CALLBACK_DRIVER="$temp/browser-test"
jq --arg name "$CONNECTOR_NAME" '.[]|select(.name==$name)' "$root/../cross-provider/candidates.json" >"$CONNECTOR_FILE"
cat >"$PATHWARDCTL_BIN" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
mount=(); args=("$@"); for ((i=1;i<${#args[@]};i++)); do
  if [[ ${args[i-1]} == --file ]]; then mount=(-v "$(realpath -e "${args[i]}"):/intent.json:ro"); args[i]=/intent.json; fi
done
exec docker run --rm --pull never --network "$PW_FIXTURE_NETWORK" -v "$PW_FIXTURE_VOLUME:/home/operator" -v "$PW_FIXTURE_BIN:/bin/pathwardctl:ro" "${mount[@]}" -e PATHWARDCTL_PROXY_ADDR -e PATHWARDCTL_CERT -e PATHWARDCTL_KEY -e PATHWARDCTL_TRUST --entrypoint /bin/pathwardctl "$PATHWARD_IMAGE" "${args[@]}"
SH
cat >"$CALLBACK_DRIVER" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
revision=${1:?candidate revision required}
head=$("$PATHWARDCTL_BIN" sso status "$CONNECTOR_NAME" | jq -er .revision)
url=$("$PATHWARDCTL_BIN" sso test "$CONNECTOR_NAME" --expected-revision "$head" --candidate-revision "$revision" --web-url https://pw.test | jq -er '.url|select(test("^https://pw\\.test/web/admin/connectors#handoff=[a-f0-9]{64}$"))')
docker compose --env-file /dev/null --project-directory "$PW_FIXTURE_ROOT" -f "$PW_FIXTURE_ROOT/compose.yaml" exec -T -e TARGET="$CONNECTOR_NAME" -e CANDIDATE_REVISION="$revision" -e HANDOFF="$url" management node --input-type=module - <"$PW_FIXTURE_ROOT/candidates-browser.mjs"
SH
chmod 700 "$PATHWARDCTL_BIN" "$CALLBACK_DRIVER"
if [[ -n ${PATHWARD_DECLARATIVE_DRIVER:-} ]]; then
  "$PATHWARD_DECLARATIVE_DRIVER"
else
  ctl=("$PATHWARDCTL_BIN" sso)
  expect_management_denial() { local code=$1; shift; if "$@" >"$temp/denial" 2>&1 || ! grep -Fq "HTTP $code" "$temp/denial"; then echo 'Management operation did not fail as expected' >&2; return 1; fi; }
  "${ctl[@]}" plan "$CONNECTOR_NAME" --file "$CONNECTOR_FILE" | jq -e '.present==false and .revision==0 and .matches_candidate==false' >/dev/null
  "${ctl[@]}" draft "$CONNECTOR_NAME" --expected-revision 0 --file "$CONNECTOR_FILE" | jq -e '.candidate_revision==1' >/dev/null
  "${ctl[@]}" plan "$CONNECTOR_NAME" --file "$CONNECTOR_FILE" | jq -e '.present and .matches_candidate and .revision==1' >/dev/null
  jq '.credential_ttl_secs=300' "$CONNECTOR_FILE" >"$temp/changed.json"
  "${ctl[@]}" plan "$CONNECTOR_NAME" --file "$temp/changed.json" | jq -e '.matches_candidate==false and .revision==1' >/dev/null
  "$CALLBACK_DRIVER" 1
  expect_management_denial 403 "${ctl[@]}" publish "$CONNECTOR_NAME" --expected-revision 1 --candidate-revision 1 --tested-by unrelated
  "${ctl[@]}" publish "$CONNECTOR_NAME" --expected-revision 1 --candidate-revision 1 --tested-by "$TESTED_BY" --make-default | jq -e '.revision==2 and .published_candidate_revision==1 and .default' >/dev/null
  expect_management_denial 409 "${ctl[@]}" delete "$CONNECTOR_NAME" --expected-revision 1
  if "${ctl[@]}" delete "$CONNECTOR_NAME" --expected-revision 2 >"$temp/default-denial" 2>&1; then echo 'Default deletion was not refused' >&2; return 1; fi
  "${ctl[@]}" disable "$CONNECTOR_NAME" --expected-revision 2 | jq -e '.revision==3 and (.default|not)' >/dev/null
  "${ctl[@]}" delete "$CONNECTOR_NAME" --expected-revision 3 | jq -e '.revision==4 and (.present|not)' >/dev/null
  "${ctl[@]}" draft "$CONNECTOR_NAME" --expected-revision 4 --file "$CONNECTOR_FILE" | jq -e '.candidate_revision==5' >/dev/null
  if "${ctl[@]}" rollback "$CONNECTOR_NAME" --expected-revision 5 --candidate-revision 1 >"$temp/history-denial" 2>&1; then echo 'Rollback revived retired connector history' >&2; return 1; fi
  "${ctl[@]}" delete "$CONNECTOR_NAME" --expected-revision 5 |jq -e '.revision==6 and (.present|not)' >/dev/null
  echo 'Declarative CLI: drift, human proof, default protection, revision-checked deletion and retired history verified'
fi
