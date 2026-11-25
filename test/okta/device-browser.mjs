const wd = 'http://browser:4444';
async function call(method, path, data) {
  const options = {method, headers: {}};
  if (data !== undefined) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(data);
  }
  const response = await fetch(wd + path, options);
  const body = await response.json();
  if (!response.ok) throw new Error(`WebDriver ${path}: ${body.value?.error || response.statusText}`);
  return body.value;
}
const unmapped = process.env.PARITY_UNMAPPED === '1';
const renew = process.env.PARITY_RENEW === '1';
const url = unmapped || renew ? 'https://pw.test/web/sso/okta/login' : process.env.DEVICE_URL;
if (!unmapped && !renew && (!url || !/^https:\/\/pw\.test(?::443)?\/web\/sso\/[A-Za-z0-9_-]+\/login\?login_token_id=[0-9a-f]{64}$/.test(url)))
  throw new Error('invalid device login URL');
const department = process.env.PARITY_DEPARTMENT;
const entra = Boolean(url && new URL(url).pathname.includes('/test-entra/'));
const issuer = entra ? 'https://login.microsoftonline.com' : 'https://idp.test:8443';
const credentials = !unmapped && new URL(url).pathname.includes('/okta/')
  ? (department === 'finance' ? ['synthetic.finance', 'synthetic-finance-password'] : ['synthetic.operator', 'synthetic-password'])
  : ['synthetic.saml.operator', 'synthetic-saml-password'];
let session;
async function exercise() {
try {
  ({sessionId: session} = await call('POST', '/session', {
    capabilities: {alwaysMatch: {browserName: 'chrome', acceptInsecureCerts: false}}
  }));
  const path = `/session/${session}`;
  await call('POST', path + '/url', {url});
  const deadline = Date.now() + 15000;
  const element = async selector => (await call('POST', path + '/element',
    {using: 'css selector', value: selector}))['element-6066-11e4-a52e-4f735466cecf'];
  while (Date.now() < deadline) {
    const current = await call('GET', path + '/url');
    if (new URL(current).origin === issuer) break;
    await new Promise(resolve => setTimeout(resolve, 200));
  }
  if (new URL(await call('GET', path + '/url')).origin !== issuer) {
    const reason = await call('POST', path + '/execute/sync', {
      script: `const text = document.body.innerText; return text.match(/(?:net::)?ERR_[A-Z_]+/)?.[0] ??
        ['unknown connector','sso unavailable','sso authentication failed'].find(s => text.includes(s)) ??
        'HTTP ' + (performance.getEntriesByType('navigation')[0]?.responseStatus || 'unavailable');`, args:[]
    });
    throw new Error(`device login did not reach the fixture IdP: ${reason}`);
  }
  if (!entra) for (const [selector, text] of [['#username', credentials[0]], ['#password', credentials[1]]]) {
    const id = await element(selector);
    await call('POST', `${path}/element/${id}/value`, {text, value: [...text]});
  }
  await call('POST', `${path}/element/${await element(entra ? '#idp-submit' : '#kc-login')}/click`, {});
  while (Date.now() < deadline + 15000) {
    const current = await call('GET', path + '/url');
    if (current === 'https://pw.test/web/admin') break;
    if (unmapped && new URL(current).pathname === '/web/sso/okta/callback') break;
    await new Promise(resolve => setTimeout(resolve, 200));
  }
  const current = await call('GET', path + '/url');
  if (unmapped) {
    const statuses = await call('POST', path + '/execute/async', {
      script: `const done=arguments[0]; Promise.all(['/admin/v1/session','/admin/v1/okta/engineering/parity']
        .map(p => fetch(p).then(r => r.status))).then(done);`, args:[]
    });
    if (new URL(current).pathname !== '/web/sso/okta/callback' || statuses.join(',') !== '401,401')
      throw new Error('unmapped actor acquired authority or did not reach the callback');
    console.log('unmapped: authenticated at IdP; no session or resource access');
    return;
  }
  if (current !== 'https://pw.test/web/admin') throw new Error('device browser callback did not complete');
  const result = await call('POST', path + '/execute/async', {
    script: `const done = arguments[arguments.length - 1]; fetch('/admin/v1/session', {credentials: 'same-origin'}).then(async r => done({status: r.status, body: await r.json()})).catch(() => done({error: 'request failed'}));`,
    args: []
  });
  if (result.error || result.status !== 200 || result.body.username !== process.env.EXPECTED_SUBJECT)
    throw new Error('device browser did not establish mapped identity');
  if (entra) {
    const status = await call('POST', path + '/execute/async', {script: "const done=arguments[0]; fetch('/admin/v1/roles').then(r=>done(r.status));",args:[]});
    if (status !== 200 || result.body.roles?.join(',') !== 'admin') throw new Error('Entra entitlement did not grant the target');
  }
  if (department) {
    if (result.body.roles.slice().sort().join(',') !== 'admin,parity-status')
      throw new Error('actors must have the same top-level roles');
    const resourceDecision = async () => {
      const [status, target] = await call('POST', path + '/execute/async', {
        script: `const done=arguments[0]; fetch('/admin/v1/okta/engineering/parity')
          .then(async r => done(r.ok ? [r.status, await r.json()] : [r.status,null]))
          .catch(() => done([0,null]));`, args:[]
      });
      if (department === 'engineering' ? status !== 200 || target?.tenant !== 'engineering' ||
          target?.integration_id !== 'parity' || target?.revision !== 1 : status !== 403)
        throw new Error('unexpected browser resource decision: ' + status);
      return status;
    };
    const status = await resourceDecision();
    console.log(`browser: ${department} → engineering/parity HTTP ${status}`);
    if (renew) {
      // The fixture role has a 40s session cap. Observe rotation without logging either cookie.
      const sessionToken = async () => (await call('GET', path + '/cookie/pathward_session')).value;
      const original = await sessionToken();
      const until = Date.now() + 45000;
      do {
        await new Promise(resolve => setTimeout(resolve, 1000));
        await resourceDecision();
      } while (await sessionToken() === original && Date.now() < until);
      if (await sessionToken() === original) throw new Error('session cookie did not renew');
      console.log(`renewed browser: ${department} → engineering/parity HTTP ${await resourceDecision()}`);
    }
  }
} finally {
  if (session !== undefined) await call('DELETE', `/session/${session}`);
}
}
await exercise();
