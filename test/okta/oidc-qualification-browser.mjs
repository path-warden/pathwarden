const wd = process.env.WEBDRIVER_URL ?? 'http://browser:4444';
const connector = process.env.OIDC_CONNECTOR ?? 'test-oidc';
const users = {
  allowed: ['synthetic.operator', 'synthetic-password'],
  denied: ['synthetic.finance', 'synthetic-finance-password'],
};
async function call(method, path, data) {
  const res = await fetch(wd + path, {method, headers: {'Content-Type': 'application/json'}, body: data === undefined ? undefined : JSON.stringify(data)});
  const body = await res.json();
  if (!res.ok) throw new Error(`WebDriver ${path}: ${body.value?.error || res.status}`);
  return body.value;
}
let session;
try {
  ({sessionId: session} = await call('POST', '/session', {capabilities: {alwaysMatch: {browserName: 'chrome', acceptInsecureCerts: false}}}));
  const root = `/session/${session}`;
  const element = async (selector, using = 'css selector') => (await call('POST', `${root}/element`, {using, value: selector}))['element-6066-11e4-a52e-4f735466cecf'];
  const type = async (selector, text) => call('POST', `${root}/element/${await element(selector)}/value`, {text, value: [...text]});
  const click = async (selector, using = 'css selector') => call('POST', `${root}/element/${await element(selector, using)}/click`, {});
  const url = () => call('GET', `${root}/url`);
  const wait = async (predicate, label) => { const deadline = Date.now() + 30000; while (Date.now() < deadline) { if (await predicate()) return; await new Promise(resolve => setTimeout(resolve, 150)); } throw new Error(`timeout: ${label}`); };
  const sessionStatus = () => call('POST', `${root}/execute/sync`, {script: "return fetch('/web/api/session', {credentials:'same-origin'}).then(r => r.status)", args: []});
  const overviewStatus = () => call('POST', `${root}/execute/sync`, {script: "return fetch('/admin/v1/overview', {credentials:'same-origin'}).then(r => r.status)", args: []});
  async function begin() {
    await call('POST', `${root}/url`, {url: `https://pw.test/web/sso/${encodeURIComponent(connector)}/login`});
    await wait(async () => (await url()).startsWith('https://idp.test:8443/'), 'OIDC issuer redirect');
  }
  async function signIn(kind) {
    await type('#username', users[kind][0]);
    await type('#password', users[kind][1]);
    await click('#kc-login');
    try {
      await wait(async () => (await url()) === 'https://pw.test/web/admin', `OIDC ${kind} callback`);
    } catch (error) {
      // Classify only known stages; callback URLs and page bodies contain secrets.
      const at = new URL(await url());
      const status = await call('POST', `${root}/execute/sync`, {script: "return performance.getEntriesByType('navigation')[0]?.responseStatus", args: []});
      const stage = at.origin === 'https://idp.test:8443' ? 'issuer' :
        at.origin !== 'https://pw.test' ? 'other origin' :
        at.pathname === `/web/sso/${connector}/callback` ? 'callback' :
        at.pathname === '/web' ? 'portal' : 'other local page';
      throw new Error(`${error.message}; stage=${stage}; HTTP ${Number(status)}`);
    }
  }
  await begin();
  await signIn('allowed');
  if (await sessionStatus() !== 200 || await overviewStatus() !== 200) throw new Error('OIDC sign-in did not authorize the mapped operator');
  console.log('OIDC: ordinary sign-in authorized mapped user');
  await call('POST', `${root}/url`, {url: 'https://pw.test/web'});
  await wait(async () => (await url()) === 'https://pw.test/web', 'root portal');
  await click('//*[normalize-space(.)="Log out"]', 'xpath');
  await wait(async () => (await url()).startsWith('https://idp.test:8443/'), 'top-level OIDC logout at Keycloak');
  const logoutUrl = new URL(await url());
  if (!logoutUrl.pathname.endsWith('/protocol/openid-connect/logout') ||
      logoutUrl.searchParams.get('client_id') !== 'pathwarden-synthetic' ||
      logoutUrl.searchParams.get('post_logout_redirect_uri') !== 'https://pw.test/web/auth/logout/return') {
    throw new Error(`top-level logout was not an RP-initiated Keycloak end-session request: ${logoutUrl.pathname}`);
  }
  await click('input#kc-logout[type="submit"]');
  await wait(async () => (await url()) === 'https://pw.test/web/login', 'OIDC logout return');
  if (await sessionStatus() !== 401) throw new Error('OIDC top-level logout retained the local session');
  console.log('OIDC: rendered Log out triggered top-level Keycloak end-session and revoked local session');
  await begin();
  await wait(async () => (await call('POST', `${root}/elements`, {using: 'css selector', value: '#username'})).length > 0,
    'OIDC credentials required after logout');
  console.log('OIDC: subsequent non-forced login required upstream credentials');
  await signIn('denied');
  if (await overviewStatus() !== 403 || await sessionStatus() !== 200) throw new Error('mapped OIDC user reached a resource outside its role');
  console.log('OIDC: mapped user reached the callback but was denied the admin resource by RBAC');
} finally { if (session) await call('DELETE', `/session/${session}`); }
