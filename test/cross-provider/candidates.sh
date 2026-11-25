# Sourced after operator.sh acquires an independent operator mTLS credential.
compose=(docker compose --env-file /dev/null --project-directory "$root" -f "$root/compose.yaml")
ctl=(docker run --rm "${net[@]}" -v "$home:/home/operator" -v "$temp:/input:ro" -v "$PATHWARD_OPERATOR_CLI:/bin/pathwardctl:ro" --entrypoint /bin/pathwardctl "$PATHWARD_IMAGE" --proxy-addr pw-a.test:443 --cert "$cred/tls-cert.pem" --key "$cred/tls-key.pem" --trust "$cred/trust.json" sso)
events() { "${compose[@]}" exec -T postgres psql -U pathwarden -Atc "select count(*) from kv where key like '/audit/events/%' and convert_from(value,'UTF8')::jsonb->>'type' in ('device.tls.prepare','device.tls.effect_claimed','device.tls.outcome','device_login.delivered')"; }
for replica in pw-a.test pw-b.test; do
  docker run --rm -i "${net[@]}" -v "$ca" -e CHECK_REPLICA="$replica" "$python_image" python -I - <"$root/seed-operators.py"
done
for target in test-oidc test-saml test-ghes; do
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
  if [[ $target == test-oidc ]]; then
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
