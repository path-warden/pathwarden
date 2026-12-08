import {on, once} from 'node:events';
import {inflateRawSync} from 'node:zlib';

const wd = process.env.WEBDRIVER_URL ?? 'http://browser:4444';
const connector = process.env.SAML_CONNECTOR_NAME ?? 'saml';
const expectedContext = process.env.SAML_EXPECTED_AUTHN_CONTEXT;
const post = connector === 'saml-post';
const assured = connector === 'saml-assurance';
const loginUser = process.env.SAML_USERNAME ?? (post || assured ? 'assured.saml' : 'plain.saml');
const expectedPrincipal = post
  ? 'sso:78c8977b9d934fc8dce7031430d35bd5500de9771cdd718b14676641e4fcb155'
  : assured ? 'sso:1ef89a74d0b3cb383e002347639a36d1f61d56c53b7258ff288c6f5306d4fe32'
  : connector === 'test-saml' ? 'sso:ec34bd8bda8fc24895ec36ebf4ca69464650e9c84962b4f55915dc0eff8156ac'
  : 'sso:e881893b43925569ebb1eb7d406c7f5d6937fc3e90382c599a5e84494e2cdd30';
const beginUrl = `https://pw.test/web/sso/${encodeURIComponent(connector)}/login`;

async function call(method, path, data) {
  const options = {method, headers: {}};
  if (data !== undefined) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(data);
  }
  const res = await fetch(wd + path, options);
  const body = await res.json();
  if (!res.ok) throw new Error(`WebDriver ${path}: ${body.value?.error || res.statusText}`);
  return body.value;
}

async function waitFor(predicate, label, timeout = 30000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await new Promise(resolve => setTimeout(resolve, 250));
  }
  const url = new URL(await call('GET', `${sessionPath}/url`));
  throw new Error(`timed out waiting for ${label} at ${url.origin}${url.pathname}`);
}

async function element(selector) {
  const value = await call('POST', `${sessionPath}/element`, {using: 'css selector', value: selector});
  return value['element-6066-11e4-a52e-4f735466cecf'];
}

async function browserRequest(path, init = {}, expectedUsername) {
  return call('POST', `${sessionPath}/execute/async`, {
    script: `const done = arguments[arguments.length - 1];
      const request = Object.assign({credentials: 'same-origin'}, arguments[1] || {});
      if (location.origin !== 'https://pw.test' || window.top !== window) {
        done({error: 'unexpected browser origin or frame'});
        return;
      }
      fetch(arguments[0], request).then(async response => {
        let identityMatches = null;
        if (typeof arguments[2] === 'string' && response.status === 200) {
          const identity = await response.json();
          identityMatches = identity.username === arguments[2];
        }
        let redirect = null;
        if (arguments[0] === '/web/auth/logout' && response.status === 200) {
          redirect = (await response.json()).redirect;
        }
        done({status: response.status, replica: response.headers.get('X-Fixture-Replica'),
          identityMatches, redirect});
      }).catch(error => done({error: error.name || 'fetch failed'}));`,
    args: [path, init, expectedUsername],
  });
}

async function browserFetch(path, expectedUsername) {
  return browserRequest(path, {}, expectedUsername);
}

let session;
let sessionPath;
async function newBrowser(bidi = false) {
  if (session !== undefined) {
    await call('DELETE', `/session/${session}`);
    session = undefined;
  }
  const created = await call('POST', '/session', {
    capabilities: {alwaysMatch: {browserName: 'chrome', acceptInsecureCerts: false, ...(bidi && {webSocketUrl:true})}},
  });
  session = created.sessionId;
  sessionPath = `/session/${session}`;
  return created.capabilities.webSocketUrl;
}

function verifyRequest(url) {
  if (!expectedContext) return;
  const encoded = url.searchParams.get('SAMLRequest');
  if (!encoded) throw new Error('SAML request missing for assurance proof');
  const xml = inflateRawSync(Buffer.from(encoded, 'base64url')).toString();
  const force = xml.match(/\bForceAuthn="([^"]+)"/)?.[1];
  const context = xml.match(/<[^>]*AuthnContextClassRef[^>]*>([^<]+)</)?.[1];
  if (force !== 'true' || context !== expectedContext) {
    throw new Error(`SAML request assurance mismatch: ForceAuthn=${force}, class=${context}`);
  }
}

async function begin() {
  await call('POST', `${sessionPath}/url`, {url: beginUrl});

  await waitFor(async () => {
    const current = await call('GET', `${sessionPath}/url`);
    return current.startsWith('https://idp.test:8443/');
  }, 'Keycloak SAML login redirect');

  const current = new URL(await call('GET', `${sessionPath}/url`));
  if (process.env.SAML_EXPECTED_REQUEST_BINDING === 'post') {
    if (current.origin !== 'https://idp.test:8443' || current.searchParams.has('SAMLRequest')) {
      throw new Error('SAML begin endpoint did not use HTTP-POST AuthnRequest binding');
    }
    return current.href;
  }
  if (current.origin !== 'https://idp.test:8443' ||
      !current.searchParams.has('SAMLRequest')) {
    throw new Error('SAML begin endpoint did not issue an AuthnRequest');
  }
  if (!current.searchParams.has('SigAlg') || !current.searchParams.has('Signature')) {
    throw new Error('SAML AuthnRequest was not signed');
  }
  verifyRequest(current);
  return current.href;
}

// Hold only the second tab's outbound IdP request. Keycloak must see each
// signed request exactly once; an already-open IdP form may submit itself
// when the other tab signs in. Neither an assertion nor a cookie is fabricated.
async function holdIdpNavigation(endpoint, tab) {
  const socket = new WebSocket(endpoint);
  const signal = AbortSignal.timeout(60000);
  const messages = on(socket, 'message', {signal});
  let intercept, request;
  async function next() {
    const {value:[event]} = await messages.next();
    const msg = JSON.parse(event.data);
    if (msg.method === 'network.beforeRequestSent' && msg.params.intercepts?.includes(intercept))
      request = msg.params.request;
    return msg;
  }
  let id = 0;
  async function command(method, params) {
    socket.send(JSON.stringify({id:++id, method, params}));
    let reply;
    do { reply = await next(); } while (reply.id !== id);
    if (reply.type !== 'success') throw new Error(`WebDriver BiDi ${method}: ${reply.error}`);
    return reply.result;
  }
  try {
    await once(socket, 'open', {signal});
    await command('session.subscribe', {events:['network.beforeRequestSent'], contexts:[tab]});
    ({intercept} = await command('network.addIntercept', {phases:['beforeRequestSent'], contexts:[tab],
      urlPatterns:[{type:'pattern', protocol:'https', hostname:'idp.test', port:'8443'}]}));
    await command('browsingContext.navigate', {context:tab, url:beginUrl, wait:'none'});
    while (!request) await next();
    const url = new URL(request.url);
    const postBinding = process.env.SAML_EXPECTED_REQUEST_BINDING === 'post';
    if (url.origin !== 'https://idp.test:8443' ||
        (postBinding
          ? request.method !== 'POST'
          : !['SAMLRequest','Signature','SigAlg','RelayState'].every(k => url.searchParams.has(k)))) {
      throw new Error(postBinding
        ? `SAML POST binding sent ${request.method} to an unexpected IdP endpoint`
        : 'Second tab did not initiate a signed SAML request');
    }
    if (!postBinding) verifyRequest(url);
    return {socket, state:url.searchParams.get('RelayState'), method:request.method, async release() {
      await command('network.continueRequest', {request:request.request});
      await command('network.removeIntercept', {intercept});
    }};
  } catch (error) { socket.close(); throw error; }
}

async function signIn(user, secret, reauthenticate = false) {
  const current = new URL(await call('GET', `${sessionPath}/url`));
  if (current.origin !== 'https://idp.test:8443') throw new Error('Not on the fixture IdP');
  const password = await element('#password');
  const usernames = await call('POST', `${sessionPath}/elements`, {using:'css selector', value:'#username'});
  if (usernames.length) {
    const username = usernames[0]['element-6066-11e4-a52e-4f735466cecf'];
    await call('POST', `${sessionPath}/element/${username}/value`, {text:user, value:[...user]});
  } else if (!reauthenticate) {
    throw new Error('Initial login did not offer username selection');
  }
  await call('POST', `${sessionPath}/element/${password}/value`, {
    text: secret, value: [...secret],
  });
  await call('POST', `${sessionPath}/element/${await element('#kc-login')}/click`, {});
}

async function expectDenial(pathname) {
  await waitFor(async () => {
    const current = new URL(await call('GET', `${sessionPath}/url`));
    if (current.origin !== 'https://pw.test' || current.pathname !== pathname) return false;
    return call('POST', `${sessionPath}/execute/sync`, {
      script: "return performance.getEntriesByType('navigation')[0]?.responseStatus === 403", args: [],
    });
  }, 'denied SAML transaction');
  if ((await browserFetch('/admin/v1/session')).status !== 401) {
    throw new Error('A rejected SAML transaction established a session');
  }
}

const secret = process.env.SAML_PASSWORD ?? 'synthetic-saml-password';
const flowPath = `/web/sso/${encodeURIComponent(connector)}`;
async function expectMappedSession() {
  await waitFor(async () => (await call('GET', `${sessionPath}/url`)).startsWith('https://pw.test/web/admin'),
    'SAML callback and protected landing');
  const who = await browserFetch('/admin/v1/session', expectedPrincipal);
  if (who.status !== 200 || who.replica !== 'pw-b.test' || !who.identityMatches ||
      (await browserFetch('/admin/v1/overview')).status !== 200) {
    throw new Error('SAML callback did not authorize the mapped NameID on replica B');
  }
}
async function logout() {
  const result = await browserRequest('/web/auth/logout', {method: 'POST'});
  const after = await browserFetch('/admin/v1/session');
  if (result.status !== (post ? 200 : 204) || after.status !== 401) {
    throw new Error(`SAML logout failed: logout=${result.status}, session=${after.status}`);
  }
  if (post) {
    const upstream = new URL(result.redirect);
    if (upstream.origin !== 'https://idp.test:8443' ||
        !['SAMLRequest','Signature','SigAlg','RelayState'].every(k => upstream.searchParams.has(k))) {
      throw new Error('SAML logout was not a signed request to the registered provider');
    }
    await call('POST', `${sessionPath}/url`, {url: upstream.href});
    await waitFor(async () => (await call('GET', `${sessionPath}/url`)) === 'https://pw.test/web/login',
      'verified provider logout return');
  }
}
try {
  if (process.env.SAML_EXPECTED_REQUEST_BINDING === 'post') {
    const bidi = await newBrowser(true);
    const tab = await call('GET', `${sessionPath}/window`);
    const held = await holdIdpNavigation(bidi, tab);
    try {
      if (held.method !== 'POST') throw new Error(`expected HTTP-POST AuthnRequest, got ${held.method}`);
      await held.release();
      await waitFor(async () => {
        const current = new URL(await call('GET', `${sessionPath}/url`));
        return current.origin === 'https://idp.test:8443' &&
          (await call('POST', `${sessionPath}/elements`, {using:'css selector', value:'#password'})).length > 0;
      }, 'Keycloak login form after POST AuthnRequest');
      await signIn(loginUser, secret);
      await expectMappedSession();
      await logout();
      // This client requests neither ForceAuthn nor a fresh AuthnContext.
      // A surviving realm session would silently return to the protected page.
      await call('POST', `${sessionPath}/url`, {url: beginUrl});
      await waitFor(async () => {
        const current = new URL(await call('GET', `${sessionPath}/url`));
        return current.origin === 'https://idp.test:8443' &&
          (await call('POST', `${sessionPath}/elements`, {using:'css selector', value:'#password'})).length > 0;
      }, 'new credentials required after signed provider logout');
      console.log('SAML: subsequent non-forced login required upstream credentials');
      console.log('SAML: HTTP-POST AuthnRequest and signed ACS callback authorized and revoked');
      await call('POST', `${sessionPath}/url`, {url: beginUrl});
      await waitFor(async () => (await call('GET', `${sessionPath}/url`)).startsWith('https://idp.test:8443/'),
        'SAML role-restricted login redirect');
      await signIn('synthetic.saml.operator', secret);
      await waitFor(async () => (await call('GET', `${sessionPath}/url`)).startsWith('https://pw.test/web/admin'),
        'SAML role-restricted landing');
      const restricted = await browserFetch('/admin/v1/overview');
      if (restricted.status !== 403 || (await browserFetch('/web/api/session')).status !== 200) {
        throw new Error('mapped SAML user reached a resource outside its role');
      }
      await logout();
      console.log('SAML: mapped user was denied the admin resource by RBAC');
      held.socket.close();
    } finally { held.socket.close(); }
    await call('DELETE', `/session/${session}`);
    process.exit(0);
  }
  // The request URL is not browser proof. Send it through the real IdP in
  // a clean profile; the signed POST succeeds but the same-site landing must not.
  await newBrowser();
  const request = await begin();
  await newBrowser();
  await call('POST', `${sessionPath}/url`, {url: request});
  await signIn(loginUser, secret);
  await expectDenial(`${flowPath}/landing`);

  // An authenticated IdP user with no mapped role must also receive no session.
  await newBrowser();
  await begin();
  await signIn('synthetic.operator', 'synthetic-password');
  await expectDenial(`${flowPath}/callback`);
  const bidi = await newBrowser(true);
  const firstTab = await call('GET', `${sessionPath}/window`);
  const first = new URL(await begin());
  const {handle:secondTab} = await call('POST', `${sessionPath}/window/new`, {type:'tab'});
  const switchTo = handle => call('POST', `${sessionPath}/window`, {handle});
  await switchTo(firstTab);
  const held = await holdIdpNavigation(bidi, secondTab);
  try {
    if (first.searchParams.get('RelayState') === held.state) throw new Error('Tabs shared a SAML transaction');
    await signIn(loginUser, secret);
    await expectMappedSession();
    await logout();
    await held.release();
    await switchTo(secondTab);
    await waitFor(async () => {
      if ((await call('GET', `${sessionPath}/url`)).startsWith('https://pw.test/web/admin')) return true;
      const fields = await call('POST', `${sessionPath}/elements`, {using:'css selector', value:'#kc-login'});
      if (!fields.length) return false;
      // ForceAuthn can present a password-only challenge for the existing IdP account.
      await signIn(loginUser, secret, true);
      return true;
    }, 'second tab resumed with the original IdP request');
    await expectMappedSession();
    await logout();
  } finally { held.socket.close(); }
  console.log('SAML: two concurrent signed requests A → B independently authorized the mapped NameID; both sessions revoked');
} finally {
  if (session !== undefined) await call('DELETE', `/session/${session}`);
}
