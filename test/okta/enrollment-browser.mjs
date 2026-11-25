// Runs inside the disposable management container on the fixture-only network.
const base = 'https://pw.test';
const operator = 'synthetic.okta.operator';
const password = 'synthetic-okta-password';
let session;

async function webdriver(method, path, data) {
  const response = await fetch(`http://browser:4444${path}`, {
    method, headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data),
  });
  const {value} = await response.json();
  if (!response.ok) throw new Error(`WebDriver: ${value?.error ?? response.status}`);
  return value;
}
const call = (path, data) => webdriver('POST', `/session/${session}${path}`, data);
async function element(selector) {
  try { return (await call('/element', {using:'css selector', value:selector}))['element-6066-11e4-a52e-4f735466cecf']; }
  catch (error) { throw new Error(`Control ${selector}: ${error.message}`); }
}
async function click(selector) {
  if (selector.startsWith('#okta-')) {
    // A completed API write can precede the status rerender. Use the enabled
    // button's native keyboard action rather than clicking at stale coordinates.
    await until(() => call('/execute/sync', {script:'return document.querySelector(arguments[0])?.disabled === false;',args:[selector]}), selector);
    return call(`/element/${await element(selector)}/value`, {text:'\uE007',value:['\uE007']});
  }
  return call(`/element/${await element(selector)}/click`, {});
}
async function fill(selector, text) {
  const field = await element(selector);
  await call(`/element/${field}/clear`, {});
  await call(`/element/${field}/value`, {text, value:[...text]});
}
const page = () => call('/execute/sync', {script:'return document.body.innerText;', args:[]});
async function until(predicate, label) {
  const end = Date.now() + 15000;
  do {
    if (await predicate()) return;
    await new Promise(resolve => setTimeout(resolve, 200));
  } while (Date.now() < end);
  const location = new URL(await webdriver('GET', `/session/${session}/url`));
  const hasAlert = await call('/execute/sync', {
    script: `return Boolean(document.querySelector('[role=alert]'));`, args:[],
  });
  throw new Error(`Timed out: ${label} at ${location.origin}${location.pathname}; alert present: ${hasAlert}`);
}
async function sessionStatus() {
  return call('/execute/async', {
    script: `const done = arguments[0];
      fetch('/admin/v1/session', {credentials:'same-origin'})
        .then(r => done(r.status)).catch(() => done(0));`, args:[],
  });
}
async function operatorPost(path, body, read = null) {
  return call('/execute/async', {
    script: `const [path, body, read, done] = arguments;
      const csrf = document.cookie.split(';').map(x=>x.trim()).find(x=>x.startsWith('csrf='))?.slice(5);
      if (!csrf) return done({status:0});
      fetch(path, {method:'POST', headers:{'Content-Type':'application/json','X-CSRF-Token':csrf,
        'Idempotency-Key':crypto.randomUUID()},
        body:JSON.stringify(body)}).then(async r => {
          const reply = read && r.ok ? await r.json() : {};
          done(read === 'verdict'
            ? {status:r.status, passed:reply.passed, category:reply.category, roles:reply.effective_roles}
            : read === 'projection'
              ? {status:r.status, body:reply}
              : {status:r.status, state:reply.state, redirect:reply.redirect});
        }).catch(()=>done({status:0}));`,
    args:[path,body,read],
  });
}
function candidatePost(operation, revision, fields = {}, read = null) {
  return operatorPost('/admin/v1/okta/offline/workforce/candidate/'+operation,
    {expected_revision:revision,candidate_revision:revision,...fields}, read);
}
function lifecyclePost(operation, expectedRevision, candidateRevision, read = null) {
  return operatorPost('/admin/v1/okta/offline/workforce/'+operation,
    {expected_revision:expectedRevision,candidate_revision:candidateRevision}, read);
}
async function localLogin(name, secret) {
  await call('/url', {url:`${base}/web/login`});
  await until(() => call('/execute/sync', {script:'return !!document.querySelector("#username");', args:[]}), 'local login form');
  await fill('#username', name);
  await fill('#password', secret);
  await click('form:has(#username) button[type="submit"]');
  await until(async () => (await webdriver('GET', `/session/${session}/url`)).startsWith(`${base}/web/admin`), 'local login');
  if (await sessionStatus() !== 200) throw new Error('Missing local operator session');
}
const field = label => `input[aria-label="${label}"], textarea[aria-label="${label}"]`;
const current = () => webdriver('GET', `/session/${session}/url`);
const status = () => call('/execute/sync', {script:
  `return fetch('/admin/v1/okta/offline/workforce').then(r => r.json());`,args:[]});
async function reopen() {
  await call('/url', {url:`${base}/web/admin/okta`});
  await until(async () => (await page()).includes('Enroll organization'), 'enrollment controls');
  await fill(field('Tenant'), 'offline'); await fill(field('Integration ID'), 'workforce');
  await click('#okta-refresh-status');
  await until(async () => (await page()).includes('Current integration status'), 'scoped readback');
}
async function awaitLogin(outcome) {
  // The IdP may reuse its own SSO session on subsequent tests.
  let submitted = false;
  await until(async () => {
    const url = new URL(await current());
    if (url.origin === 'https://idp.test:8443' && !submitted &&
        await call('/execute/sync', {script:'return !!document.querySelector("#kc-login");',args:[]})) {
      await fill('#username', 'synthetic.saml.operator'); await fill('#password', 'synthetic-saml-password');
      await click('#kc-login'); submitted = true;
    }
    return url.origin === base && await outcome();
  }, 'signed IdP login outcome');
}
async function verifyLiveDefault(expectedUser) {
  // Wait for the registry watch, not merely the successful activation response.
  await until(async () => (await call('/execute/sync', {script:
    `return fetch('/web/auth/connectors').then(async r => r.ok && (await r.json()).some(c=>c.name==='workforce' && c.default));`,
    args:[]})), 'live managed connector');
  await call('/url', {url:`${base}/web/auth/default/login`});
  await awaitLogin(async () => new URL(await current()).pathname === '/web/admin');
  const identity = await call('/execute/sync', {script:`return fetch('/admin/v1/session').then(r=>r.json());`,args:[]});
  if (identity.username !== expectedUser) throw new Error('Live SAML subject does not match the selected revision');
}
async function saveSaml(mapping, nameId, revision) {
  await click('select[aria-label="Protocol"] option[value="saml"]');
  for (const [label,text] of [
    ['Issuer','https://idp.test:8443/realms/pathwarden-offline'], ['Metadata URL','https://provider.test:9443/saml/metadata'],
    ['Audience','https://pw.test/saml'], ['Assertion consumer URL','https://pw.test/web/sso/workforce/callback'],
    ['Signing certificate references','env:SAML_PREVIOUS_PIN env:SAML_SIGNING_CERT env:SAML_NEXT_PIN'], ['Mapping claim','username'],
    ['Mapping value',mapping], ['Destination roles','admin'],
  ]) await fill(field(label), text);
  if (nameId) await click('input[aria-label="Use email-format NameID"]');
  await click('input[aria-label="Sign authentication requests"]');
  await fill(field('SP signing key'), 'env:SAML_SP_SIGNING_KEY');
  await fill(field('SP signing certificate'), 'env:SAML_SP_SIGNING_CERT');
  await click('#okta-save-candidate');
  await until(async () => (await status()).candidate_revision === revision, 'saved candidate');
}

try {
  ({sessionId:session} = await webdriver('POST', '/session', {
    capabilities:{alwaysMatch:{browserName:'chrome', acceptInsecureCerts:false}},
  }));
  await localLogin(operator, password);
  await call('/url', {url:`${base}/web/admin/okta`});
  await until(async () => (await page()).includes('Enroll organization'), 'Okta enrollment page');
  for (const [label,text] of [
    ['Tenant','offline'], ['Integration ID','workforce'], ['Organization ID','offline-org'],
    ['Organization HTTPS origin','https://provider.test:9443'], ['Workforce login app ID','0oa-workforce'],
  ]) await fill(field(label), text);
  await click('#okta-enroll');
  await until(async () => (await page()).includes('Current integration status'), 'enrollment status');
  for (const [label,text] of [
    ['Issuer','https://provider.test:9443'], ['Client ID','synthetic-client'],
    ['Redirect URI','https://pw.test/web/sso/workforce/callback'], ['Credential reference','env:WORKFORCE_CLIENT_SECRET'],
    ['Mapping value','synthetic-group'], ['Destination roles','admin'],
  ]) await fill(field(label), text);
  await click('#okta-save-candidate');
  await until(async () => /Candidate revision:\s*[1-9]\d*/.test(await page()), 'candidate revision');
  await click('#okta-refresh-status');
  await until(async () => !(await call('/execute/sync', {script:'return document.querySelector("#okta-refresh-status").disabled;', args:[]})), 'status readback');
  if (!/Active revision:\s*none/.test(await page())) throw new Error('Saving a candidate changed the active pointer');
  if ((await candidatePost('test', 2)).status !== 403)
    throw new Error('Expected the undelegated OIDC credential to be denied');
  await fill(field('Destination roles'), '*');
  await click('#okta-save-candidate');
  await until(async () => (await page()).includes('Wildcard destination roles are not allowed'), 'wildcard rejection');
  await saveSaml('synthetic.saml.operator', true, 3);
  const denied = await candidatePost('test', 3, {}, 'state');
  if (!denied.state) throw new Error('Could not start negative callback test');
  const verdict = await candidatePost('result', 3, {state:denied.state,code:null,error:null}, 'verdict');
  if (verdict.status !== 200 || verdict.passed !== false || verdict.category !== 'Protocol'
      || !Array.isArray(verdict.roles) || verdict.roles.length !== 0)
    throw new Error('Missing SAML response yielded evidence or credentials');
  if (!/Active revision:\s*none/.test(await page())) throw new Error('SAML draft became active');
  const sessionToken = async () => (await webdriver('GET', `/session/${session}/cookie/pathward_session`)).value;
  const original = await sessionToken();
  await click('#okta-test-candidate');
  await until(async () => {
    const current = new URL(await webdriver('GET', `/session/${session}/url`));
    return current.origin === 'https://idp.test:8443' && current.searchParams.has('Signature');
  }, 'signed candidate redirect');
  const relayState = new URL(await webdriver('GET', `/session/${session}/url`)).searchParams.get('RelayState');
  if (!/^[a-f0-9]{32}$/.test(relayState)) throw new Error('Missing test correlation');
  await fill('#username', 'synthetic.saml.operator');
  await fill('#password', 'synthetic-saml-password');
  await click('#kc-login');
  await until(async () => (await page()).includes('Candidate revision 3 passed. Effective roles: admin.'), 'verified candidate mapping');
  if (await sessionToken() !== original) throw new Error('Candidate callback replaced operator session');
  const observed = await call('/execute/async', {
    script: `const done = arguments[0]; Promise.all(['/admin/v1/session', '/admin/v1/okta/offline/workforce']
      .map(path => fetch(path).then(r => r.json()))).then(([s,i]) => done([s.username,i.active_revision,i.default]));`, args:[],
  });
  if (observed[0] !== operator || observed[1] != null || observed[2] !== false)
    throw new Error('Candidate test changed identity or published the draft');
  const replay = await candidatePost('result', 3, {state:relayState,code:null,error:null});
  if (replay.status !== 403) throw new Error(`Spent test state returned ${replay.status}`);
  const pending = await candidatePost('test', 3, {}, 'state');
  if (pending.status !== 200 || !pending.state) throw new Error('Could not start policy-change test');
  // Change the real role catalog without granting anyone access. With a fresh
  // binding a cancellation would yield a diagnostic; a stale binding must not.
  const change = await operatorPost('/admin/v1/roles', {name:'fixture-policy-generation',allow:[],deny:[]});
  if (change.status !== 200) throw new Error(`Role catalog edit returned ${change.status}`);
  const stale = await candidatePost('result', 3, {state:pending.state,code:null,error:'access_denied'});
  if (stale.status !== 403) throw new Error(`Old role generation returned ${stale.status}`);
  const stalePublish = await lifecyclePost('publish', 3, 3);
  if (stalePublish.status !== 403) throw new Error(`Stale role generation was published (${stalePublish.status})`);
  await reopen();
  await click('#okta-test-candidate');
  await awaitLogin(async () => (await page()).includes('Candidate revision 3 passed. Effective roles: admin.'));
  await reopen();
  await click('#okta-publish-candidate');
  await until(async () => (await status()).active_revision === 4, 'first publication');
  await until(async () => (await page()).includes('Candidate published'), 'publish control');
  await click('#okta-set-default');
  await until(async () => (await status()).default === true, 'default selection');
  await reopen();
  await saveSaml('no-such-fixture-user', false, 5);
  await click('#okta-test-candidate');
  await awaitLogin(async () => (await page()).includes('No authorized role mapping'));
  if ((await lifecyclePost('publish',5,5)).status !== 403 || (await status()).active_revision !== 4)
    throw new Error('An unmatched mapping replaced the working connector');
  const emailPrincipal = 'sso:539561136290d42ad92df88cf002d248d6b2511424677452bf9d5372a39e5c4c';
  await verifyLiveDefault(emailPrincipal);
  await localLogin(operator, password);
  await reopen();
  // In an alias-only profile a different login attribute cannot take over the previous principal.
  await saveSaml('synthetic.saml.operator', false, 6);
  await click('#okta-test-candidate');
  await awaitLogin(async () => (await page()).includes('Candidate revision 6 passed. Effective roles: admin.'));
  await reopen();
  await click('#okta-publish-candidate');
  await until(async () => (await status()).active_revision === 7, 'second publication');
  await until(async () => (await page()).includes('Candidate published'), 'second publish control');
  await verifyLiveDefault('sso:5a0ad208ad460e75c6fd8c2f81b7e6b6749d8df2eb4c2befc867a3d1b366c609');
  await localLogin(operator, password);
  await reopen();
  await fill(field('Rollback revision'), '3'); await click('#okta-rollback-candidate');
  await until(async () => {const s=await status(); return s.active_revision === 8 && s.default;}, 'rollback to earlier configuration');
  await verifyLiveDefault(emailPrincipal);
  const connectors = await call('/execute/sync', {script:
    `return fetch('/web/auth/connectors').then(r => r.json());`, args:[]});
  if (!connectors.some(c => c.name === 'okta')) throw new Error('Static connector disappeared after managed cutover');
  await webdriver('DELETE', `/session/${session}`); session = undefined;
  ({sessionId:session} = await webdriver('POST','/session',{
    capabilities:{alwaysMatch:{browserName:'chrome', acceptInsecureCerts:false}},
  }));
  await localLogin('fixture-admin','synthetic-password-offline');
  if (!(await call('/execute/sync', {script:`return fetch('/admin/v1/overview').then(r=>r.ok)`,args:[]})))
    throw new Error('Independent administrator did not reach the protected overview');
  console.log('Enrollment: stale publication rejected; tested candidate published/defaulted, rolled back, unnamed login used default, static connector and local recovery remained');
} finally {
  if (session) await webdriver('DELETE', `/session/${session}`);
}
