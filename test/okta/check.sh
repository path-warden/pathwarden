#!/usr/bin/env bash
set -euo pipefail
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
: "${COMPOSE_PROJECT_NAME:?set unique COMPOSE_PROJECT_NAME}"
compose=(docker compose --env-file /dev/null --project-directory "$root" -f "$root/compose.yaml")
network="${COMPOSE_PROJECT_NAME}_okta"
for service in pathward-a pathward-b idp management provider browser; do
  id=$("${compose[@]}" ps -q "$service")
  [[ -n "$id" ]] || { echo "missing container: $service" >&2; exit 1; }
  state=$(docker inspect --format '{{.State.Status}}' "$id")
  [[ "$state" == running ]] || { echo "$service is $state" >&2; exit 1; }
done
internal=$(docker network inspect "$network" --format '{{json .Internal}}')
[[ "$internal" == true ]] || { echo "network is externally routable" >&2; exit 1; }
# Exercise replica and provider endpoints from inside the isolated bridge. A running
# container is not evidence that a service finished bootstrapping or imported its realm.
"${compose[@]}" exec -T provider python -I - <<'PY'
import json, ssl, time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
ctx = ssl.create_default_context(cafile="/tls/ca.pem")
issuer = "https://idp.test:8443/realms/pathwarden-offline"
def check(url, predicate, headers=None):
    deadline = time.monotonic() + 90
    while True:
        try:
            with urlopen(Request(url, headers=headers or {}), timeout=3, context=ctx) as r:
                if r.status == 200 and predicate(r.read()): return
        except (OSError, URLError) as err:
            if time.monotonic() >= deadline: raise SystemExit(f"{url}: {err}")
        if time.monotonic() >= deadline: raise SystemExit(f"readiness timed out: {url}")
        time.sleep(1)
for replica in ("pathward-a", "pathward-b"):
    check(f"http://{replica}:3434/healthz", lambda _: True)
check(issuer + "/.well-known/openid-configuration", lambda b: json.loads(b)["issuer"] == issuer)
check("http://browser:4444/status", lambda b: json.loads(b)["value"]["ready"])
check("http://management:4000/api/v1/users", lambda b: any(u["status"] == "ACTIVE" for u in json.loads(b)),
      {"Authorization": "Bearer offline_inventory"})
try:
    urlopen("https://provider.test:9443/api/v1/apps/0oa-workforce/users", context=ctx, timeout=3)
except HTTPError as err:
    if err.code != 401: raise
else:
    raise SystemExit("management provider accepted an anonymous read")
# The independent oracle is a private Unix socket, never a product-accessible HTTP endpoint.
import http.client, socket
conn = http.client.HTTPConnection("fixture", timeout=3)
conn.sock = socket.socket(socket.AF_UNIX)
conn.sock.connect("/tmp/okta-fixture-control.sock")
conn.request("GET", "/state")
res = conn.getresponse()
state = json.load(res)
if res.status != 200 or not (
    ["0oa-workforce","00u-bob"] in state["app_direct"] and
    ["0oa-workforce","00g-engineering"] in state["app_groups"] and
    ["00g-engineering","00u-alice"] in state["group_members"]
):
    raise SystemExit("independent provider state did not contain the seeded direct and inherited assignments")
with open("/proc/net/route") as routes:
    if any(row.split()[1] == "00000000" for row in list(routes)[1:]):
        raise SystemExit("provider has a default IPv4 route")
with open("/proc/net/ipv6_route") as routes:
    if any(f[0] == "0"*32 and f[1] == "00" and f[-1] != "lo" for f in map(str.split,routes)):
        raise SystemExit("provider has a default IPv6 route")
PY
# Trust only the disposable IdP CA and the public cluster root from the bootstrapped
# server. Never set acceptInsecureCerts or copy bootstrap admin credentials.
"${compose[@]}" cp pathward-a:/run/pathwarden/admin/bootstrap-ca.pem "$FIXTURE_DIR/cluster-ca.pem"
# Mount the exported CA only after the copy (Docker cp can replace the destination inode).
"${compose[@]}" up -d --no-build --pull never ingress
for cert in offline-ca cluster-ca; do
  pem="$FIXTURE_DIR/$cert.pem"
  [[ $cert == offline-ca ]] && pem="$FIXTURE_DIR/certs/$cert.pem"
  "${compose[@]}" exec -T browser sh -ec '
    db=sql:$HOME/.pki/nssdb
    mkdir -p "$HOME/.pki/nssdb"
    test -f "$HOME/.pki/nssdb/cert9.db" || certutil -N -d "$db" --empty-password
    certutil -A -d "$db" -t "C,," -n "$1" -a
  ' sh "$cert" <"$pem"
done
browser_failed=0
if [[ ${PATHWARD_OKTA_SCENARIO:-smoke} == cross-provider ]]; then
  bash "$root/../cross-provider/check.sh"
elif [[ ${PATHWARD_OKTA_SCENARIO:-} == candidates ]]; then
  docker run --rm -i --network "$network" --pull never -v "$FIXTURE_DIR/cluster-ca.pem:/cluster-ca.pem:ro" "$(grep '^python:' "$root/images.lock")" python -I - <"$root/seed-operators.py"
  bash "$root/operator.sh"
elif [[ ${PATHWARD_OKTA_SCENARIO:-smoke} == assurance ]]; then
  "${compose[@]}" exec -T management node --input-type=module - <"$root/publish-assurance-browser.mjs" || browser_failed=1
elif [[ ${PATHWARD_OKTA_SCENARIO:-} == saml-interop ]]; then
  post_browser() {
    "${compose[@]}" exec -T -e SAML_CONNECTOR_NAME=saml-post -e SAML_EXPECTED_REQUEST_BINDING=post \
      management node --input-type=module - <"$root/saml-browser.mjs"
  }
  post_browser
  "${compose[@]}" exec -T management node --input-type=module - <"$root/saml-browser.mjs" || browser_failed=1
  bash "$root/rotate-realm-signer.sh"
  post_browser
  echo "SAML: fresh login and resource authorization passed with the replacement realm signer"
elif [[ ${PATHWARD_OKTA_SCENARIO:-smoke} == saml-assurance ]]; then
  "${compose[@]}" exec -T -e SAML_CONNECTOR_NAME=saml-assurance \
    -e SAML_EXPECTED_AUTHN_CONTEXT=urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified \
    management node --input-type=module - <"$root/saml-browser.mjs" || browser_failed=1
  # Upgrading the verifier must also preserve existing signed, plaintext SAML connectors.
  "${compose[@]}" exec -T management node --input-type=module - <"$root/saml-browser.mjs" || browser_failed=1
else
docker run --rm -i --network "$network" --pull never -v "$FIXTURE_DIR/cluster-ca.pem:/cluster-ca.pem:ro" \
  "$(grep '^python:' "$root/images.lock")" python -I - <"$root/seed-operators.py"
if [[ -n ${PATHWARD_OPERATOR_CLI:-} ]]; then
  operator_home="${COMPOSE_PROJECT_NAME}_operator_home"
  trap 'docker volume rm "$operator_home" >/dev/null 2>&1 || :' EXIT
  KEEP_OPERATOR_HOME=1 bash "$root/operator.sh"
fi
if [[ -n ${PATHWARD_DEVICE_CLI:-} ]]; then
  PATHWARD_DEVICE_AUTH=okta bash "$root/device.sh"
fi
if [[ ${PATHWARD_OKTA_SCENARIO:-smoke} != candidate ]]; then
"${compose[@]}" exec -T management node --input-type=module - <<'JS' || browser_failed=1
const wd = 'http://browser:4444';
async function call(method, path, data) {
  const options = {method, headers:{}};
  if (data !== undefined) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(data);
  }
  const res = await fetch(wd+path, options);
  const body = await res.json();
  if (!res.ok) throw new Error(`WebDriver ${path}: ${body.value?.error || res.statusText}`);
  return body.value;
}
let expectedOrigin = 'https://pw.test';
async function browserRequest(path, init = {}, expectedUsername) {
  return call('POST', sessionPath + '/execute/async', {
    script: `const done = arguments[arguments.length - 1];
      const request = Object.assign({credentials: 'same-origin'}, arguments[1] || {});
      if (location.origin !== arguments[3] || window.top !== window) {
        done({error: 'unexpected browser origin or frame'});
        return;
      }
      fetch(arguments[0], request).then(async response => {
        let identityMatches = null;
        let identityIsAdmin = null;
        if (typeof arguments[2] === 'string' && response.status === 200) {
          const identity = await response.json();
          identityMatches = identity.username === arguments[2];
          identityIsAdmin = identity.is_admin === true;
        }
        done({status: response.status, replica: response.headers.get('X-Fixture-Replica'),
          identityMatches, identityIsAdmin});
      }).catch(error => done({error: error.name || 'fetch failed'}));`,
    args: [path, init, expectedUsername, expectedOrigin]
  });
}
async function browserFetch(path, expectedUsername) {
  return browserRequest(path, {}, expectedUsername);
}
async function navigate(url) {
  await call('POST', sessionPath + '/url', {url});
}
async function waitFor(predicate, label) {
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await new Promise(resolve => setTimeout(resolve, 250));
  }
  const url = new URL(await call('GET', sessionPath + '/url'));
  const reason = await call('POST', sessionPath + '/execute/sync', {
    script: `const text = document.body?.innerText.trim(); return [
      'invalid or expired login state', 'connector revision is no longer active',
      'sso authentication failed', 'authentication authority unavailable',
      'Could not establish a session.', 'unknown connector'
    ].find(reason => reason === text) ?? 'unclassified response'`, args: []
  });
  throw new Error(`timed out waiting for ${label} at ${url.origin}${url.pathname}: ${reason}`);
}
async function loginAt(replica) {
  expectedOrigin = `https://${replica}`;
  await navigate(`${expectedOrigin}/web/login`);
  await waitFor(async () => await call('POST', sessionPath + '/execute/sync', {
    script: 'return Boolean(document.querySelector("#username"))', args: []
  }), 'login form');
  const denied = await browserFetch('/admin/v1/session');
  if (denied.error || denied.status !== 401) {
    throw new Error(`protected session endpoint was not denied without a session: ${denied.status ?? 'error'}`);
  }
  const username = await call('POST', sessionPath + '/element', {using:'css selector', value:'#username'});
  const password = await call('POST', sessionPath + '/element', {using:'css selector', value:'#password'});
  const elementId = element => element['element-6066-11e4-a52e-4f735466cecf'];
  await call('POST', sessionPath + `/element/${elementId(username)}/value`,
    {value:[...'fixture-admin'], text:'fixture-admin'});
  await call('POST', sessionPath + `/element/${elementId(password)}/value`,
    {value:[...'synthetic-password-offline'], text:'synthetic-password-offline'});
  const submit = await call('POST', sessionPath + '/element', {using:'css selector', value:'button[type="submit"]'});
  await call('POST', sessionPath + `/element/${elementId(submit)}/click`, {});
  await waitFor(async () => {
    const current = await call('GET', sessionPath + '/url');
    return current.includes(`/web/admin`);
  }, `${replica} admin navigation`);
  const session = await browserFetch('/admin/v1/session', 'fixture-admin');
  if (session.error || !session.identityMatches || !session.identityIsAdmin) {
    throw new Error(`authenticated admin session was not established on ${replica}`);
  }
  const overview = await browserFetch('/admin/v1/overview');
  if (overview.error || overview.status !== 200) {
    throw new Error(`protected admin surface denied authenticated administrator on ${replica}: ${overview.status ?? 'error'}`);
  }
}
let sessionPath;
let session;
try {
  ({sessionId: session} = await call('POST', '/session', {
    capabilities:{alwaysMatch:{browserName:'chrome', acceptInsecureCerts:false}}
  }));
  sessionPath = `/session/${session}`;
  await loginAt('pw-a.test');
  const logout = await browserRequest('/web/auth/logout', {method: 'POST'});
  if (logout.error || logout.status !== 204) throw new Error(`logout failed: ${logout.status ?? 'error'}`);
  const postLogout = await browserFetch('/admin/v1/session');
  if (postLogout.error || postLogout.status !== 401) throw new Error(`session survived logout: ${postLogout.status ?? 'error'}`);
  await call('DELETE', sessionPath);
  session = undefined;

  ({sessionId: session} = await call('POST', '/session', {
    capabilities:{alwaysMatch:{browserName:'chrome', acceptInsecureCerts:false}}
  }));
  sessionPath = `/session/${session}`;
  await loginAt('pw-b.test');
  expectedOrigin = 'https://pw.test';
  await navigate('https://pw.test/web/sso/okta/login');
  const current = new URL(await call('GET', sessionPath+'/url'));
  if (current.origin !== 'https://idp.test:8443' || current.searchParams.get('code_challenge_method') !== 'S256')
    throw new Error(`expected S256 at fixture issuer, got ${current.origin}${current.pathname}`);
  const element = async selector => (await call('POST',sessionPath+'/element',
    {using:'css selector', value:selector}))['element-6066-11e4-a52e-4f735466cecf'];
  for (const [selector,text] of [['#username','synthetic.operator'], ['#password','synthetic-password']]) {
    const id = await element(selector);
    await call('POST', `${sessionPath}/element/${id}/value`, {text, value:[...text]});
  }
  await call('POST', `${sessionPath}/element/${await element('#kc-login')}/click`, {});
  await waitFor(async () => (await call('GET',sessionPath+'/url')) === 'https://pw.test/web/admin',
    'upstream login and Pathwarden callback');
  const who = await browserFetch('/admin/v1/session', 'sso:9f849671396a72675fb3da517f5aa2400358c836a2b66a700b63d1d7b6328450');
  if (who.error || who.replica !== 'pw-b.test') throw new Error(`callback landed on unexpected replica: ${who.replica ?? 'error'}`);
  if (who.status !== 200 || !who.identityMatches)
    throw new Error('callback did not establish the mapped upstream identity');
  if ((await browserFetch('/admin/v1/overview')).status !== 200)
    throw new Error('upstream identity could not access the protected overview');
  const revoked = await browserRequest('/web/auth/logout', {method: 'POST'});
  if (revoked.status !== 204 || (await browserFetch('/admin/v1/session')).status !== 401)
    throw new Error('upstream-authenticated local session survived logout');
  console.log('OIDC: S256 login A → B; mapped user reached overview; local session revoked');
} finally {
  if (session !== undefined) await call('DELETE', `/session/${session}`);
}
JS
  "${compose[@]}" exec -T management node --input-type=module - <"$root/saml-browser.mjs" || browser_failed=1
fi
"${compose[@]}" exec -T management node --input-type=module - <"$root/enrollment-browser.mjs" || browser_failed=1
if [[ ${PATHWARD_OKTA_SCENARIO:-smoke} == operator && "$browser_failed" == 0 ]]; then
  "${compose[@]}" exec -T management node --input-type=module - <"$root/publish-assurance-browser.mjs" || browser_failed=1
fi
if [[ -n ${PATHWARD_OPERATOR_CLI:-} && "$browser_failed" == 0 ]]; then
  PATHWARD_DEVICE_AUTH= bash "$root/device.sh" || browser_failed=1
  cred=/home/operator/.pathward/keys/okta-offline
  operator_ctl=(docker run --rm --network "$network" -v "$operator_home:/home/operator" \
    -v "$PATHWARD_OPERATOR_CLI:/bin/pathwardctl:ro" --entrypoint /bin/pathwardctl "$PATHWARD_IMAGE" \
    --proxy-addr pw-a.test:443 --cert "$cred/tls-cert.pem" --key "$cred/tls-key.pem" \
    --trust "$cred/trust.json" okta)
  final_status=$("${operator_ctl[@]}" status --tenant offline --integration workforce)
  final_revision=$(jq -r '.revision' <<<"$final_status")
  pointer=$(jq -er '.pointer_revision' <<<"$final_status")
  # The scoped cleanup operator cannot pause the default, even at its current revision.
  if guard=$("${operator_ctl[@]}" lifecycle --tenant offline --integration workforce pause --expected-revision "$final_revision" 2>&1) ||
     [[ $guard != *'HTTP 409'* ]]; then echo 'Expected selected default to block lifecycle pause' >&2; exit 1; fi
  "${operator_ctl[@]}" status --tenant offline --integration workforce |
    jq -e --argjson revision "$final_revision" '.default and .enabled and .revision == $revision' >/dev/null
  "${operator_ctl[@]}" default --tenant offline --integration workforce --clear \
    --expected-revision "$final_revision" --expected-pointer-revision "$pointer" | jq -e '.default == false' >/dev/null
  "${operator_ctl[@]}" status --tenant offline --integration workforce | jq -e '.default == false' >/dev/null
  "${compose[@]}" exec -T provider python -I - <<'PY'
import http.client, ssl
ctx = ssl.create_default_context(cafile="/tls/ca.pem")
ctx.set_alpn_protocols(["http/1.1"])
for path, expected in (("/web/auth/default/login", 404), ("/web/sso/okta/login", 302)):
    conn = http.client.HTTPSConnection("pw.test", context=ctx, timeout=5)
    conn.request("GET", path, headers={"Host": "pw.test"})
    status = conn.getresponse().status
    conn.close()
    if status != expected:
        raise SystemExit(f"{path}: expected {expected}, got {status}")
PY
fi
fi
# Includes startup, OIDC discovery/code exchange, SAML metadata/callback, and logout.
# The single expected management call is check.sh's deliberate anonymous 401 probe above.
"${compose[@]}" exec -T provider python -I - <<'PY'
import http.client, json, socket
conn = http.client.HTTPConnection("fixture", timeout=3)
conn.sock = socket.socket(socket.AF_UNIX)
conn.sock.connect("/tmp/okta-fixture-control.sock")
conn.request("GET", "/state")
res = conn.getresponse()
if res.status != 200 or json.load(res)["management_requests"] != 1:
    raise SystemExit("unexpected Okta management traffic during login-only acceptance")
print("Login-only traffic: no service-token or management requests beyond the anonymous fixture probe")
PY
exit "$browser_failed"
