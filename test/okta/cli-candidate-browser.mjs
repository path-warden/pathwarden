const wd = 'http://browser:4444';
const handoff = process.env.CANDIDATE_HANDOFF_URL;
if (!handoff) throw new Error('missing candidate handoff URL');
async function call(method, path, data) {
  const options = {method, headers:{}};
  if (data !== undefined) { options.headers['Content-Type'] = 'application/json'; options.body = JSON.stringify(data); }
  const response = await fetch(wd + path, options); const body = await response.json();
  if (!response.ok) throw new Error(`WebDriver ${path}: ${body.value?.error || response.status}`);
  return body.value;
}
let session;
try {
  ({sessionId:session} = await call('POST', '/session', {capabilities:{alwaysMatch:{browserName:'chrome',acceptInsecureCerts:false}}}));
  const root = `/session/${session}`;
  await call('POST', root + '/timeouts', {implicit:15000});
  const element = async selector => (await call('POST', root + '/element', {using:'css selector',value:selector}))['element-6066-11e4-a52e-4f735466cecf'];
  const fill = async (selector, text) => { const id = await element(selector); await call('POST', `${root}/element/${id}/value`, {text,value:[...text]}); };
  await call('POST', root + '/url', {url:'https://pw.test/web/login'});
  await fill('#username', 'fixture.cli.operator'); await fill('#password', 'synthetic-cli-password');
  await call('POST', `${root}/element/${await element('form:has(#username) button[type="submit"]')}/click`, {});
  const end = Date.now() + 30000;
  while (Date.now() < end && !(await call('GET', root + '/url')).startsWith('https://pw.test/web/admin')) await new Promise(r => setTimeout(r, 200));
  const sessionCookie = async () => (await call('GET', root + '/cookie/pathward_session')).value;
  const originalSession = await sessionCookie();
  const projection = JSON.parse(process.env.CLI_PROJECTION);
  await call('POST', root + '/url', {url:'https://pw.test/web/admin/okta'});
  await fill('input[aria-label="Tenant"]', projection.tenant);
  await fill('input[aria-label="Integration ID"]', projection.integration_id);
  await call('POST', `${root}/element/${await element('#okta-refresh-status')}/click`, {});
  async function waitForEnabledButton(label) {
    const deadline = Date.now() + 15000;
    do {
      const button = (await call('POST', root+'/element', {using:'xpath',value:`//button[normalize-space(.)='${label}']`}))['element-6066-11e4-a52e-4f735466cecf'];
      if (await call('GET', `${root}/element/${button}/enabled`)) return button;
      await new Promise(r => setTimeout(r, 100));
    } while (Date.now() < deadline);
    throw new Error(`Lifecycle ${label} was not enabled`);
  }
  await call('POST', `${root}/element/${await waitForEnabledButton('Status')}/click`, {});
  const section = (await call('POST', root+'/element', {using:'xpath', value:"//section[h3[normalize-space(.)='Lifecycle projection']]" }))['element-6066-11e4-a52e-4f735466cecf'];
  const rendered = await call('GET', `${root}/element/${section}/text`);
  const labels = {state:'State',mode:'Mode',revision:'Revision',generation:'Generation',pending_grants:'Pending grants',
    confirmed_assignments:'Confirmed assignments',unresolved_revokes:'Unresolved revokes',failed_assignments:'Failed assignments',
    nested_references:'Nested references',next_action:'Next action'};
  for (const [key,label] of Object.entries(labels)) {
    if (!rendered.split('\n').some(line => line.trim() === `${label}: ${projection[key]}`))
      throw new Error(`Rendered lifecycle ${key} differs from pathwardctl`);
  }
  console.log('Lifecycle: Chromium and pathwardctl agree on scoped enrollment revision, counts and next action');
  // A handoff is a new document visit, not a hash edit on the mounted status form.
  await call('POST', root + '/url', {url:'about:blank'});
  await call('POST', root + '/url', {url:handoff});
  const handoffEnd = Date.now() + 30000;
  while (Date.now() < handoffEnd && !(await call('GET', root + '/url')).startsWith('https://idp.test:8443/')) await new Promise(r => setTimeout(r, 200));
  if (!(await call('GET', root + '/url')).startsWith('https://idp.test:8443/')) {
    const stage = await call('POST', root + '/execute/sync', {script:`return {
      page:location.pathname, form:!!document.querySelector('#okta-enroll'),
      claim:performance.getEntriesByType('resource').find(e=>new URL(e.name).pathname==='/admin/v1/okta/candidate/claim')?.responseStatus ?? 'not sent'
    };`,args:[]});
    throw new Error(`CLI handoff did not reach fixture IdP: ${JSON.stringify(stage)}`);
  }
  await fill('#username','synthetic.saml.operator'); await fill('#password','synthetic-saml-password');
  await call('POST', `${root}/element/${await element('#kc-login')}/click`, {});
  while (Date.now() < handoffEnd && !(await call('GET', root + '/url')).startsWith('https://pw.test/')) await new Promise(r => setTimeout(r, 200));
  const current = await call('GET', root + '/url');
  if (!current.startsWith('https://pw.test/')) throw new Error('CLI callback did not return to Pathwarden');
  const resultDeadline = Date.now() + 15000;
  let passed = false;
  do {
    const text = await call('POST', root + '/execute/sync', {script:'return document.body.innerText;',args:[]});
    if (text.includes('Candidate revision 2 passed. Effective roles: admin.')) { passed = true; break; }
    if (text.includes('Candidate revision 2 failed:')) break;
    await new Promise(r => setTimeout(r, 200));
  } while (Date.now() < resultDeadline);
  if (!passed) throw new Error('CLI candidate callback did not verify revision 2 with the expected roles');
  if (await sessionCookie() !== originalSession) throw new Error('CLI candidate replaced the operator session');
  const protectedStatus = await call('POST', root + '/execute/sync', {
    script:`return fetch('/admin/v1/overview',{credentials:'omit'}).then(r=>r.status);`,args:[]});
  if (protectedStatus !== 401) throw new Error('Protected resource did not require an independent credential');
  console.log('CLI handoff: verified the signed assertion and role mapping');
} finally { if (session) await call('DELETE', `/session/${session}`); }
