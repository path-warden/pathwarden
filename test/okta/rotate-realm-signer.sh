#!/usr/bin/env bash
# Called after a successful browser login. Replace only the disposable IdP;
# keep Pathwarden's replicas, connector revision, and credential store running.
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd)
: "${FIXTURE_DIR:?}" "${COMPOSE_PROJECT_NAME:?}"
compose=(docker compose --env-file /dev/null --project-directory "$root" -f "$root/compose.yaml")
current=$(openssl x509 -in "$FIXTURE_DIR/saml-assertion.crt" -outform DER | sha256sum | cut -d' ' -f1)
next=$(openssl x509 -in "$FIXTURE_DIR/realm-next.crt" -outform DER | sha256sum | cut -d' ' -f1)
[[ $current != "$next" ]]
check_signer() {
  "${compose[@]}" exec -T provider python -I - "$1" "$2" <<'PY'
import base64, hashlib, json, ssl, sys, time
from urllib.request import urlopen
expected, removed = sys.argv[1:]
url = 'https://idp.test:8443/realms/pathwarden-offline/protocol/openid-connect/certs'
ctx = ssl.create_default_context(cafile='/tls/ca.pem')
deadline = time.monotonic() + 180
while time.monotonic() < deadline:
    try:
        with urlopen(url, context=ctx, timeout=3) as res:
            signing = {hashlib.sha256(base64.b64decode(k['x5c'][0], validate=True)).hexdigest()
                       for k in json.load(res)['keys'] if k.get('use') == 'sig' and k.get('alg') == 'RS256'}
        if expected in signing and removed not in signing:
            break
    except (OSError, ValueError):
        pass
    time.sleep(1)
else:
    raise SystemExit('Keycloak did not advertise the expected signing certificate')
PY
}
check_signer "$current" "$next"
realm="$FIXTURE_DIR/pathwarden-offline-realm.json"
jq --rawfile key "$FIXTURE_DIR/realm-next.key" --rawfile cert "$FIXTURE_DIR/realm-next.crt" '
  def unpem: split("\n") | map(select(length > 0 and (startswith("-----") | not))) | join("");
  (.components["org.keycloak.keys.KeyProvider"][] | select(.name == "offline-realm-rsa") | .config) |=
    (.privateKey = [($key | unpem)] | .certificate = [($cert | unpem)])' "$realm" >"$realm.next"
chmod 444 "$realm.next"
mv "$realm.next" "$realm"
"${compose[@]}" up -d --no-deps --force-recreate --pull never --no-build idp
check_signer "$next" "$current"
printf 'Keycloak realm signer SHA256: %s -> %s\n' "$current" "$next"
