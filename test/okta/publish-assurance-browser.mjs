// Operator-only assurance proof. Runs in the disposable management container.
import crypto from 'node:crypto';

const base = 'https://pw.test';
const wd = 'http://browser:4444';
let session;

async function webdriver(method, path, data) {
  const options = {method, headers: {'Content-Type': 'application/json'}};
  if (data !== undefined) options.body = JSON.stringify(data);
  const response = await fetch(wd + path, options);
  const body = await response.json();
  if (!response.ok) throw new Error(`WebDriver: ${body.value?.error ?? response.status}`);
  return body.value;
}
const call = (path, data) => webdriver('POST', `/session/${session}${path}`, data);
const current = () => webdriver('GET', `/session/${session}/url`);
const text = () => call('/execute/sync', {script: 'return document.body?.innerText ?? "";', args: []});
async function element(selector) {
  return (await call('/element', {using: 'css selector', value: selector}))['element-6066-11e4-a52e-4f735466cecf'];
}
async function fill(selector, value) {
  const id = await element(selector);
  await call(`/element/${id}/clear`, {});
  await call(`/element/${id}/value`, {text: value, value: [...value]});
}
async function click(selector) {
  if (selector.startsWith('#okta-')) {
    await until(() => call('/execute/sync', {script: 'return document.querySelector(arguments[0])?.disabled === false;', args: [selector]}), selector);
    return call(`/element/${await element(selector)}/value`, {text: '\uE007', value: ['\uE007']});
  }
  const id = await element(selector);
  await call(`/element/${id}/click`, {});
}
async function until(predicate, label, timeout = 20000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    if (await predicate()) return;
    await new Promise(resolve => setTimeout(resolve, 200));
  }
  const {origin, pathname} = new URL(await current());
  throw new Error(`Timed out: ${label} at ${origin}${pathname}`);
}
const field = label => `input[aria-label="${label}"], textarea[aria-label="${label}"]`;
const status = () => call('/execute/sync', {script: `return fetch('/admin/v1/okta/offline/assured-workforce').then(r=>r.json());`, args: []});
async function loginPublisher() {
  await call('/url', {url: `${base}/web/sso/publish-oidc/login`});
  await publisherFactors();
  await until(async () => new URL(await current()).origin === base, 'publisher login callback');
  const actor = await call('/execute/sync', {script: `return fetch('/admin/v1/session').then(r=>r.json()).then(s=>s.username);`, args: []});
  if (actor !== 'sso:54fc6e375d66505180f94432fb9cf666fb4c1877f6c058bc17812eb97bab3045')
    throw new Error('Initial OIDC session is not the publisher');
}
let previousCounter = -1;
async function oidcCode() {
  // Keycloak's OTP credential accepts the fixture's ASCII secret as the HMAC key.
  // The initial login and publication may fall in the same 30-second window.
  // Wait for a new factor rather than relying on the IdP accepting a spent code.
  while (Math.floor(Date.now() / 30000) === previousCounter)
    await new Promise(resolve => setTimeout(resolve, 30000 - Date.now() % 30000));
  const counter = Math.floor(Date.now() / 30000);
  previousCounter = counter;
  const bytes = Buffer.alloc(8); bytes.writeBigUInt64BE(BigInt(counter));
  const digest = crypto.createHmac('sha1', Buffer.from('fixture-publisher-key', 'ascii')).update(bytes).digest();
  const offset = digest[digest.length - 1] & 15;
  return String((digest.readUInt32BE(offset) & 0x7fffffff) % 1000000).padStart(6, '0');
}
async function publisherFactors() {
  await until(async () => (await current()).startsWith('https://idp.test:8443'), 'step-up IdP');
  const editable = await call('/execute/sync', {script: `const u=document.querySelector('#username');return !!u && !u.readOnly && !u.disabled;`, args: []});
  if (editable) await fill('#username', 'synthetic.publisher');
  await fill('#password', 'synthetic-publish-password');
  await click('#kc-login');
  await until(async () => Boolean(await call('/execute/sync', {script: 'return !!document.querySelector("#otp, input[name=otp], input[autocomplete=one-time-code]");', args: []})), 'step-up OTP form');
  const otp = await oidcCode();
  const selector = (await call('/execute/sync', {script: 'return document.querySelector("#otp") ? "#otp" : (document.querySelector("input[name=otp]") ? "input[name=otp]" : "input[autocomplete=one-time-code]");', args: []}));
  await fill(selector, otp);
  await click('#kc-login');
}
async function signStepUp() {
  await publisherFactors();
  await until(async () => (await current()).startsWith(base) && (await text()).includes('Candidate revision 2 published'), 'published callback');
}
try {
  ({sessionId: session} = await webdriver('POST', '/session', {capabilities: {alwaysMatch: {browserName: 'chrome', acceptInsecureCerts: false}}}));
  await loginPublisher();
  await call('/url', {url: `${base}/web/admin/okta`});
  await until(async () => (await text()).includes('Enroll organization'), 'Okta admin page');
  for (const [label, value] of [
    ['Tenant', 'offline'], ['Integration ID', 'assured-workforce'], ['Organization ID', 'offline-org'],
    ['Organization HTTPS origin', 'https://provider.test:9443'], ['Workforce login app ID', '0oa-workforce'],
    ['Publish step-up connector', 'publish-oidc'],
  ]) await fill(field(label), value);
  await click('#okta-enroll');
  await until(async () => (await text()).includes('Current integration status'), 'enrollment');
  for (const [label, value] of [
    ['Protocol', 'saml'], ['Issuer', 'https://idp.test:8443/realms/pathwarden-offline'],
    ['Metadata URL', 'https://provider.test:9443/saml/metadata'], ['Audience', 'https://pw.test/saml'],
    ['Assertion consumer URL', 'https://pw.test/web/sso/assured-workforce/callback'],
    ['Signing certificate references', 'env:SAML_PREVIOUS_PIN env:SAML_SIGNING_CERT env:SAML_NEXT_PIN'],
    ['Mapping claim', 'username'], ['Mapping value', 'synthetic.publisher'], ['Destination roles', 'admin'],
  ]) {
    const selector = label === 'Protocol' ? 'select[aria-label="Protocol"]' : field(label);
    if (label === 'Protocol') await click(`${selector} option[value="saml"]`); else await fill(selector, value);
  }
  await click('input[aria-label="Use email-format NameID"]');
  await click('input[aria-label="Sign authentication requests"]');
  await fill(field('SP signing key'), 'env:SAML_SP_SIGNING_KEY');
  await fill(field('SP signing certificate'), 'env:SAML_SP_SIGNING_CERT');
  await click('#okta-save-candidate');
  await until(async () => (await status())?.candidate_revision === 2, 'candidate revision 2');
  await click('#okta-test-candidate');
  // Keycloak already authenticated this publisher. Its SAML response can use
  // that IdP session, but the diagnostic must not replace the console session.
  await until(async () => (await text()).includes('Candidate revision 2 passed. Effective roles: admin.'), 'publisher SAML diagnostic');
  const denied = await call('/execute/async', {script: `const done=arguments[0]; const csrf=document.cookie.split(';').map(x=>x.trim()).find(x=>x.startsWith('csrf='))?.slice(5); fetch('/admin/v1/okta/offline/assured-workforce/publish',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf ?? '', 'Idempotency-Key':crypto.randomUUID()},body:JSON.stringify({expected_revision:2,candidate_revision:2})}).then(async r=>done({status:r.status,body:await r.text()})).catch(()=>done({status:0}));`, args: []});
  if (denied.status !== 403 || (await status()).active_revision !== null)
    throw new Error('Direct publication without step-up was not denied');
  const cookie = (await webdriver('GET', `/session/${session}/cookie/pathward_session`)).value;
  await call('/url', {url: `${base}/web/admin/okta`});
  await until(async () => (await text()).includes('Enroll organization'), 'publish page');
  await fill(field('Tenant'), 'offline'); await fill(field('Integration ID'), 'assured-workforce'); await click('#okta-refresh-status');
  await until(async () => (await text()).includes('Current integration status'), 'candidate status');
  await click('#okta-publish-candidate');
  await signStepUp();
  if ((await webdriver('GET', `/session/${session}/cookie/pathward_session`)).value !== cookie) throw new Error('Publication changed the local session cookie');
  const checks = await call('/execute/async', {script: `const done=arguments[0]; Promise.all([fetch('/admin/v1/overview').then(r=>r.status),fetch('/admin/v1/okta/offline/assured-workforce').then(r=>r.json())]).then(done).catch(()=>done(null));`, args: []});
  if (!checks || checks[0] !== 200 || checks[1].active_revision !== 3) throw new Error('Published connector was not live at revision 3');
  console.log('Publish assurance: direct publish denied; fresh password+TOTP step-up published candidate revision 2');
} finally {
  if (session) await webdriver('DELETE', `/session/${session}`);
}
