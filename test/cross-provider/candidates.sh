# Sourced after operator.sh acquires an independent operator mTLS credential.
compose=(docker compose --env-file /dev/null --project-directory "$root" -f "$root/compose.yaml")
ctl=(docker run --rm "${net[@]}" -v "$home:/home/operator" -v "$temp:/input:ro" -v "$PATHWARD_OPERATOR_CLI:/bin/pathwardctl:ro" --entrypoint /bin/pathwardctl "$PATHWARD_IMAGE" --proxy-addr pw-a.test:443 --cert "$cred/tls-cert.pem" --key "$cred/tls-key.pem" --trust "$cred/trust.json" sso)
events() { "${compose[@]}" exec -T postgres psql -U pathwarden -Atc "select count(*) from kv where key like '/audit/events/%' and convert_from(value,'UTF8')::jsonb->>'type' in ('device.tls.prepare','device.tls.effect_claimed','device.tls.outcome','device_login.delivered')"; }
for replica in pw-a.test pw-b.test; do
  docker run --rm -i "${net[@]}" -v "$ca" -e CHECK_REPLICA="$replica" "$python_image" python -I - <"$root/seed-operators.py"
done
"${compose[@]}" exec -T provider python -I - <<'PY'
import http.client, json, ssl
ctx = ssl.create_default_context(cafile="/tls/ca.pem")
ctx.set_alpn_protocols(["pathward-auth"])
for selection, expected in [
    ({"identifier":"member@routing.example"}, "okta"),
    ({"identifier":"unmatched.example"}, None),
    ({"identifier":"withdrawn.example"}, None),
    ({"connector":"local","identifier":"member@routing.example"}, "local"),
    ({"connector":"offline-issuer","identifier":"member@routing.example"}, "denied"),
]:
    conn = http.client.HTTPSConnection("pw.test", context=ctx, timeout=5)
    conn.request("POST", "/auth/v1/login_tokens", json.dumps(selection), {"Content-Type":"application/json"})
    response = conn.getresponse()
    if expected == "denied":
        if response.status != 403: raise SystemExit("explicit offline connector did not deny")
    elif response.status != 200 or json.load(response).get("connector") != expected:
        raise SystemExit("incorrect native identifier routing decision")
    conn.close()
print("Device routing: matched, unmatched, withdrawn, explicit local and explicit unavailable verified")
PY
targets=(test-entra test-oidc test-saml test-ghes)
if [[ ${PATHWARD_KEYCLOAK_QUALIFICATION:-} == 1 ]]; then targets=(test-oidc); fi
for target in "${targets[@]}"; do
  jq --arg name "$target" '.[]|select(.name==$name)' "$root/../cross-provider/candidates.json" >"$temp/connector.json"
  "${ctl[@]}" draft "$target" --expected-revision 0 --file /input/connector.json | jq -e '.revision==1 and .candidate_revision==1 and .active_revision==null' >/dev/null
  if "${ctl[@]}" publish "$target" --expected-revision 1 --candidate-revision 1 >"$temp/denied" 2>&1; then echo 'Untested activation granted' >&2; exit 1; fi
  if "${ctl[@]}" draft "$target" --expected-revision 0 --file /input/connector.json >"$temp/stale" 2>&1 || ! grep -q 'HTTP 409' "$temp/stale"; then echo 'Stale draft not rejected' >&2; exit 1; fi
  ticket=$("${ctl[@]}" test "$target" --expected-revision 1 --candidate-revision 1 --web-url https://pw.test |jq -er '.url|select(test("^https://pw\\.test/web/admin/connectors#handoff=[a-f0-9]{64}$"))')
  before=$(events); ((before>0))
  "${compose[@]}" exec -T -e TARGET="$target" -e HANDOFF="$ticket" management node --input-type=module - <"$root/candidates-browser.mjs"
  if [[ $target == test-oidc ]]; then
    docker run --rm -i "${net[@]}" -v "$ca" -e CANDIDATE_ROLE_CHANGE=1 "$python_image" python -I - <"$root/seed-operators.py"
    if "${ctl[@]}" publish "$target" --expected-revision 1 --candidate-revision 1 >"$temp/role-change" 2>&1 || ! grep -Fq 'HTTP 403' "$temp/role-change"; then echo 'Role change did not invalidate proof' >&2; exit 1; fi
    ticket=$("${ctl[@]}" test "$target" --expected-revision 1 --candidate-revision 1 --web-url https://pw.test | jq -er .url)
    "${compose[@]}" exec -T -e TARGET="$target" -e HANDOFF="$ticket" management node --input-type=module - <"$root/candidates-browser.mjs"
  fi
  [[ $(events) == "$before" ]] || { echo 'Candidate issued a device credential' >&2; exit 1; }
  "${ctl[@]}" publish "$target" --expected-revision 1 --candidate-revision 1 --make-default |jq -e '.revision==2 and .active_revision==2 and .default' >/dev/null
  if [[ $target == test-entra ]]; then
    docker run --rm -i "${net[@]}" -v "$ca" "$python_image" python -I - <<'PY'
import http.client, json, ssl, time
ctx = ssl.create_default_context(cafile="/cluster-ca.pem")
ctx.set_alpn_protocols(["http/1.1"])
for host in ("pw-a.test", "pw-b.test"):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        conn = http.client.HTTPSConnection(host, context=ctx, timeout=5)
        try:
            conn.request("GET", "/web/auth/connectors")
            response = conn.getresponse()
            if response.status == 200 and any(row["name"] == "test-entra" and row["default"] for row in json.load(response)): break
        finally:
            conn.close()
        time.sleep(0.25)
    else: raise SystemExit(host + ": published Entra connector not ready")
PY
    PATHWARD_DEVICE_AUTH=test-entra bash "$root/device.sh"
  fi
  if [[ $target == test-oidc ]]; then
    "${compose[@]}" exec -T management node --input-type=module - <"$root/../okta/oidc-qualification-browser.mjs"
    ticket=$("${ctl[@]}" test "$target" --expected-revision 2 --candidate-revision 1 --web-url https://pw.test | jq -er .url)
    "${compose[@]}" exec -T -e TARGET="$target" -e HANDOFF="$ticket" -e STALE_DRAFT="$(jq -c . "$temp/connector.json")" management node --input-type=module - <"$root/candidates-browser.mjs"
    "${ctl[@]}" status "$target" |jq -e '.revision==3 and .active_revision==2' >/dev/null
    [[ $(events) == "$before" ]] || { echo 'Superseded callback issued a credential' >&2; exit 1; }
  else
    "${ctl[@]}" draft "$target" --expected-revision 2 --file /input/connector.json |jq -e '.revision==3 and .active_revision==2' >/dev/null
  fi
  "${ctl[@]}" rollback "$target" --expected-revision 3 --candidate-revision 1 |jq -e '.revision==4 and .active_revision==4 and .default' >/dev/null
  "${ctl[@]}" disable "$target" --expected-revision 4 |jq -e '.revision==5 and (.enabled|not) and (.default|not)' >/dev/null
  echo "Candidate $target: stale and untested denied; verified callback, publish, default, rollback, disable"
done
