#!/usr/bin/env bash
# Called with the runner's scrubbed environment. This compact lane needs neither
# shared storage nor a Keycloak JVM; do not touch existing Compose projects.
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd)
net="${COMPOSE_PROJECT_NAME:?}-issuers"
: "${FIXTURE_DIR:?}" "${PATHWARD_IMAGE:?}"
ids=()
cleanup() {
    local rc=$?
    if ((${#ids[@]})); then docker rm -fv "${ids[@]}" >/dev/null || rc=1; fi
    docker network rm "$net" >/dev/null || rc=1
    exit "$rc"
}
# Do not claim or remove a network we didn't create.
docker network create --internal "$net" >/dev/null
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
[[ $(docker network inspect --format '{{.Internal}}' "$net") == true ]]
run=(docker run --pull never --network "$net")
# Reuse only disposable certificate setup. No product or fixture credential is imported.
bash "$root/setup.sh"
certs="$FIXTURE_DIR/certs"
mkdir "$FIXTURE_DIR/control"
chmod 755 "$FIXTURE_DIR/control"
printf initial >"$FIXTURE_DIR/control/mode"; chmod 644 "$FIXTURE_DIR/control/mode"
idp=$("${run[@]}" -d --network-alias idp.test --entrypoint node \
    -v "$root/idp/issuers.mjs:/issuer.mjs:ro" -v "$certs/idp.key:/tls/idp.key:ro" \
    -v "$certs/idp.crt:/tls/idp.crt:ro" -v "$FIXTURE_DIR/control:/control:ro" \
    pathwarden-okta-emulator:fixture /issuer.mjs)
ids+=("$idp")
docker exec -i "$idp" node --input-type=module - <<'JS'
// Wait for the exact local listener before Pathwarden performs TLS discovery.
import net from 'node:net';
for(let attempt=0;;attempt++) {
  if(await new Promise(r=>{const s=net.connect(8443,'127.0.0.1');s.once('connect',()=>{s.end();r(true)});s.once('error',()=>r(false))})) break;
  if(attempt===100) throw Error('issuer listener not ready');
  await new Promise(r=>setTimeout(r,100));
}
JS
cfg="$FIXTURE_DIR/issuer-server.yaml"
cat >"$cfg" <<'YAML'
version: v1
cluster_name: okta-offline
proxy:
  listen_addr: 0.0.0.0:443
  public_addr: pw.test:443
  data_dir: /tmp/issuer-db
  admin_ui_enabled: true
debug:
  listen_addr: 0.0.0.0:3434
sso:
  resources:
YAML
for shape in org custom; do
    issuer=https://idp.test:8443; auth=basic
    if [[ $shape == custom ]]; then issuer+=/oauth2/default; auth=post; fi
    cat >>"$cfg" <<YAML
    - schema_version: 1
      name: $shape
      revision: 0
      kind: okta_oidc
      issuer: $issuer
      client_id: $shape
      client_secret: env:OIDC_${shape^^}
      redirect_uri: https://pw.test/web/sso/$shape/callback
      client_authentication: client_secret_$auth
      scopes: [openid, profile]
      username_claim: preferred_username
      required_acr: ["urn:offline:assigned"]
      mappings:
        - claim: groups
          value: workforce
          roles: [admin]
YAML
done
server=$("${run[@]}" -d --network-alias pw.test -v "$cfg:/fixture.yaml:ro" \
    -v "$certs/offline-ca.pem:/offline-ca.pem:ro" -e PATHWARD_IDP_CA_FILE=/offline-ca.pem \
    -e PATHWARD_ENCRYPTION_KEY=synthetic-offline-key-32-bytes-000000 \
    -e PATHWARD_AUTH_WORKLOAD_ISSUER_ENABLED=false \
    -e PATHWARD_BOOTSTRAP_ADMIN_DIR=/tmp/admin -e OIDC_ORG=synthetic-org -e OIDC_CUSTOM=synthetic-custom \
    "$PATHWARD_IMAGE" --config /fixture.yaml)
ids+=("$server")
if ! docker exec -i "$idp" node --input-type=module - <<'JS'
for(let i=0;i<90;i++) {
  if(await fetch('http://pw.test:3434/healthz',{signal:AbortSignal.timeout(1000)}).then(r=>r.ok).catch(()=>false)) process.exit(0);
  await new Promise(r=>setTimeout(r,500));
}
process.exit(1);
JS
then
    docker logs "$server" 2>&1 | grep 'pathward-server failed:' >&2 || :
    exit 1
fi
docker cp "$server:/tmp/admin/bootstrap-ca.pem" "$FIXTURE_DIR/issuer-cluster-ca.pem"
chmod 644 "$FIXTURE_DIR/issuer-cluster-ca.pem" # public certificate for the unprivileged browser
browser=$("${run[@]}" -d --entrypoint sleep -v "$certs/offline-ca.pem:/offline-ca.pem:ro" \
    -v "$FIXTURE_DIR/issuer-cluster-ca.pem:/cluster-ca.pem:ro" -v "$root/issuer-browser.py:/issuer-browser.py:ro" \
    "$(grep '^selenium/' "$root/images.lock")" infinity)
ids+=("$browser")
docker exec "$browser" bash -euc 'db=sql:$HOME/.pki/nssdb; mkdir -p "$HOME/.pki/nssdb"; test -f "$HOME/.pki/nssdb/cert9.db" || certutil -N -d "$db" --empty-password; for ca in offline cluster; do certutil -A -d "$db" -t "C,," -n "$ca" -i "/$ca-ca.pem"; done'
for scenario in 'org initial allow' 'custom initial allow' 'custom rotated allow' \
                'custom wrong-issuer deny' 'custom wrong-audience deny' 'custom wrong-nonce deny' \
                'custom wrong-class deny' 'custom unmapped deny' 'custom unassigned deny'; do
    read -r shape mode outcome <<<"$scenario"
    printf '%s' "$mode" >"$FIXTURE_DIR/control/mode"
    docker exec "$browser" python3 -IB /issuer-browser.py "$shape" "$outcome"
    printf 'OIDC browser: %s %s %s\n' "$shape" "$mode" "$outcome"
done
printf rotated >"$FIXTURE_DIR/control/mode"
for shape in org custom; do
    client=$("${run[@]}" -d --entrypoint /bin/pathward -e HOME=/home/device -v /home/device \
        -v "${PATHWARD_DEVICE_CLI:?}:/bin/pathward:ro" -v "$FIXTURE_DIR/issuer-cluster-ca.pem:/cluster.pem:ro" \
        "$PATHWARD_IMAGE" --proxy-addr pw.test:443 --cluster okta-offline login --browser --auth "$shape" --ca /cluster.pem)
    ids+=("$client")
    url=''
    for _ in {1..40}; do
        url=$(docker logs "$client" 2>&1 | grep -Eo "https://pw\\.test(:443)?/web/sso/$shape/login\\?login_token_id=[0-9a-f]{64}" | head -n1 || :)
        [[ -z $url ]] || break
        [[ $(docker inspect -f '{{.State.Running}}' "$client") == true ]] || break
        sleep .25
    done
    [[ -n $url ]] || { echo "Named $shape CLI did not receive its browser handoff" >&2; exit 1; }
    docker exec -e "DEVICE_URL=$url" "$browser" python3 -IB /issuer-browser.py "$shape" allow
    [[ $(timeout 30 docker wait "$client") == 0 ]] || { echo "Named $shape CLI did not receive credentials" >&2; exit 1; }
    who=$(docker run --rm --pull never --network none --volumes-from "$client:ro" -e HOME=/home/device \
        --entrypoint /bin/pathward "$PATHWARD_IMAGE" --proxy-addr pw.test:443 --cluster okta-offline whoami)
    if [[ $shape == custom ]]; then subject=sso:19b8ad5637600ee19a140084c60b1f35f51f1a238507b3714a57b665ca58f517
    else subject=sso:45f622992a19a393e361ead70381cc5febd2ad7f4f9ce14364b5583b3cedc021; fi
    grep -Fxq "user: $subject" <<<"$who" || { echo "Named $shape CLI installed the wrong identity" >&2; exit 1; }
    echo "OIDC CLI: --auth $shape installed the verified issuer-scoped principal"
done
