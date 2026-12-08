const wd = 'http://browser:4444';
async function call(method, path, data) {
  const res = await fetch(wd+path,{method,headers:{'Content-Type':'application/json'},body:data===undefined?undefined:JSON.stringify(data)});
  const body=await res.json(); if(!res.ok) throw new Error(`WebDriver: ${body.value?.error||res.status}`); return body.value;
}
let session;
try {
  ({sessionId:session}=await call('POST','/session',{capabilities:{alwaysMatch:{browserName:'chrome',acceptInsecureCerts:false}}}));
  const root=`/session/${session}`;
  const element=async selector=>(await call('POST',root+'/element',{using:'css selector',value:selector}))['element-6066-11e4-a52e-4f735466cecf'];
  const visit=url=>call('POST',root+'/url',{url});
  const type=async (selector,text)=>call('POST',`${root}/element/${await element(selector)}/value`,{text,value:[...text]});
  const click=async selector=>call('POST',`${root}/element/${await element(selector)}/click`,{});
  const cookie=async ()=>(await call('GET',root+'/cookie/pathward_session')).value;
  const text=()=>call('POST',root+'/execute/sync',{script:'return document.body.innerText',args:[]});
  const until=async(predicate,stage)=>{const end=Date.now()+30000;do{if(await predicate())return;await new Promise(r=>setTimeout(r,150));}while(Date.now()<end);throw new Error(`Timeout: ${stage}`);};
  await call('POST',root+'/timeouts',{implicit:10000});
  await visit('https://pw.test/web/login');
  if (process.env.TARGET === 'test-entra') {
    for (const hint of ['unmatched.example', 'withdrawn.example']) {
      await type('#identifier', hint);
      await click('form:has(#identifier) button[type="submit"]');
      await until(async () => (await text()).includes('No matching sign-in provider.'), 'safe chooser fallback');
      await visit('https://pw.test/web/login');
    }
    await type('#identifier', 'member@routing.example');
    await click('form:has(#identifier) button[type="submit"]');
    await until(async () => (await call('GET',root+'/url')).startsWith('https://idp.test:8443/'), 'identifier routing');
    const destination = await call('GET',root+'/url');
    if (decodeURIComponent(destination).includes('member@routing.example')) throw new Error('identifier leaked into redirect');
    await visit('https://pw.test/web/login');
  }
  await type('#username','fixture.cli.operator'); await type('#password','synthetic-cli-password'); await click('form:has(#username) button[type="submit"]');
  await until(async()=>(await call('GET',root+'/url')).startsWith('https://pw.test/web/admin'),'operator login');
  const original=await cookie(); await visit('https://pw.test/web/admin/connectors'); await element('#candidate-heading');
  await visit('about:blank'); await visit(process.env.HANDOFF);
  if (process.env.TARGET === 'test-entra') {
    await until(async () => (await call('GET',root+'/url')).startsWith('https://login.microsoftonline.com/'), 'Entra redirect');
    await click('#idp-submit');
  } else if(process.env.TARGET!=='test-ghes'){
    await until(async()=>(await call('GET',root+'/url')).startsWith('https://idp.test:8443/'),'IDP redirect');
    if(process.env.STALE_DRAFT) {
      const idp=await call('GET',root+'/window'); const {handle}=await call('POST',root+'/window/new',{type:'tab'});
      await call('POST',root+'/window',{handle}); await visit('https://pw.test/web/admin/connectors');
      const box='section[aria-labelledby="candidate-heading"]'; await type(box+' input:not([type])',process.env.TARGET);
      const button=async label=>{const el=await call('POST',root+'/element',{using:'xpath',value:`//section[@aria-labelledby="candidate-heading"]//button[normalize-space(.)="${label}"]`});await call('POST',root+'/element/'+el['element-6066-11e4-a52e-4f735466cecf']+'/click',{});};
      await button('Load status'); await until(async()=>(await text()).includes('Revision: 2;'),'load active revision');
      await type(box+' textarea',process.env.STALE_DRAFT); await button('Save inactive draft');
      await until(async()=>(await text()).includes('Revision: 3;'),'new draft'); await call('POST',root+'/window',{handle:idp});
    }
    const saml=process.env.TARGET==='test-saml'; await type('#username',saml?'synthetic.saml.operator':'synthetic.operator'); await type('#password',saml?'synthetic-saml-password':'synthetic-password'); await click('#kc-login');
  }
  if(process.env.STALE_DRAFT) {
    await until(async()=>(await text()).includes('Candidate test failed or expired'),'superseded callback rejection');
    console.log('Chromium: a web draft superseded the in-flight callback; no stale proof');
  } else {
    await until(async()=>{
      const result=await text(), denial=result.match(/Candidate revision \d+ failed: ([a-z_]+)/i);
      if (denial) throw new Error(`candidate callback denied: ${denial[1]}`);
      if (result.includes('Candidate test failed')) {
        const stages=await call('POST',root+'/execute/sync',{script:`return {
          generic: location.pathname === '/web/admin/connectors',
          csrf: document.cookie.split(';').some(c=>c.trim().startsWith('csrf=')),
          result: performance.getEntriesByType('resource').filter(e=>new URL(e.name).pathname.endsWith('/candidate/result')).map(e=>e.responseStatus)
        };`,args:[]});
        throw new Error(`candidate callback denied before proof: ${JSON.stringify(stages)}`);
      }
      return result.includes(`Candidate revision ${process.env.CANDIDATE_REVISION ?? '1'} passed. Effective roles: admin.`);
    },'candidate verifier');
    if(process.env.TARGET==='test-oidc' && !(await text()).includes('released traits: department'))throw new Error('missing released trait explanation');
    console.log('Chromium: real callback mapped admin without replacing the operator session');
  }
  if(await cookie()!==original)throw new Error('test changed browser session');
} finally { if(session)await call('DELETE',`/session/${session}`); }
