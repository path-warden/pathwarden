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
const url = process.env.DEVICE_URL;
if (!url || !/^https:\/\/pw\.test(?::443)?\/web\/sso\/[A-Za-z0-9_-]+\/login\?login_token_id=[0-9a-f]{64}$/.test(url))
  throw new Error('invalid device login URL');
const credentials = new URL(url).pathname.includes('/okta/')
  ? ['synthetic.operator', 'synthetic-password', 'synthetic.operator']
  : ['synthetic.saml.operator', 'synthetic-saml-password', 'saml.operator@offline.invalid'];
let session;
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
    if (current.startsWith('https://idp.test:8443/')) break;
    await new Promise(resolve => setTimeout(resolve, 200));
  }
  if (new URL(await call('GET', path + '/url')).origin !== 'https://idp.test:8443') {
    const reason = await call('POST', path + '/execute/sync', {
      script: `const text = document.body.innerText; return text.match(/(?:net::)?ERR_[A-Z_]+/)?.[0] ??
        ['unknown connector','sso unavailable','sso authentication failed'].find(s => text.includes(s)) ??
        'HTTP ' + (performance.getEntriesByType('navigation')[0]?.responseStatus || 'unavailable');`, args:[]
    });
    throw new Error(`device login did not reach the fixture IdP: ${reason}`);
  }
  for (const [selector, text] of [['#username', credentials[0]], ['#password', credentials[1]]]) {
    const id = await element(selector);
    await call('POST', `${path}/element/${id}/value`, {text, value: [...text]});
  }
  await call('POST', `${path}/element/${await element('#kc-login')}/click`, {});
  while (Date.now() < deadline + 15000) {
    const current = await call('GET', path + '/url');
    if (current === 'https://pw.test/web/admin') break;
    await new Promise(resolve => setTimeout(resolve, 200));
  }
  const current = await call('GET', path + '/url');
  if (current !== 'https://pw.test/web/admin') throw new Error('device browser callback did not complete');
  const result = await call('POST', path + '/execute/async', {
    script: `const done = arguments[arguments.length - 1]; fetch('/admin/v1/session', {credentials: 'same-origin'}).then(async r => done({status: r.status, body: await r.json()})).catch(() => done({error: 'request failed'}));`,
    args: []
  });
  if (result.error || result.status !== 200 || result.body.username !== credentials[2])
    throw new Error('device browser did not establish mapped identity');
} finally {
  if (session !== undefined) await call('DELETE', `/session/${session}`);
}
