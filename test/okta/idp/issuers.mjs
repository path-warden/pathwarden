// Narrow Okta OIDC wire fixture, not an authentication or management service.
// One assigned synthetic persona per client. Never accepts an external callback or issuer.
import {createHash, generateKeyPairSync, randomBytes, sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {createServer} from 'node:https';

const origin = 'https://idp.test:8443';
const routes = new Map();
const b64 = value => Buffer.from(JSON.stringify(value)).toString('base64url');
for (const [name, path, auth] of [['org', '', 'basic'], ['custom', '/oauth2/default', 'post']]) {
  const issuer = origin + path;
  const prefix = (path || '/oauth2') + '/v1';
  const callback = `https://pw.test/web/sso/${name}/callback`;
  const secret = `synthetic-${name}`;
  const codes = new Map();
  const keys = ['original', 'rotated'].map(label => {
    const {privateKey, publicKey} = generateKeyPairSync('rsa', {modulusLength: 2048});
    return {privateKey, jwk: {...publicKey.export({format:'jwk'}), kid: `${name}-${label}`, use:'sig', alg:'RS256'}};
  });
  const mode = () => readFileSync('/control/mode', 'utf8').trim();
  const key = () => keys[name === 'custom' && mode() !== 'initial' ? 1 : 0];
  routes.set(`GET ${path}/.well-known/openid-configuration`, () => [200, {
    issuer, authorization_endpoint: origin+prefix+'/authorize', token_endpoint: origin+prefix+'/token',
    jwks_uri: origin+prefix+'/keys', token_endpoint_auth_methods_supported: [`client_secret_${auth}`],
  }]);
  routes.set(`GET ${prefix}/keys`, () => [200, {keys:[key().jwk]}]);
  routes.set(`GET ${prefix}/authorize`, (_, q) => {
    if (q.get('redirect_uri') !== callback || q.get('client_id') !== name || q.get('response_type') !== 'code' ||
        !q.get('scope')?.split(' ').includes('openid') || !q.get('state') || !q.get('nonce') ||
        q.get('code_challenge_method') !== 'S256' || !/^[\w-]{43}$/.test(q.get('code_challenge'))) return [400];
    const redirect = new URL(callback);
    if (mode() === 'unassigned') {
      redirect.search = new URLSearchParams({state:q.get('state'), error:'access_denied'});
      return [302, null, {Location: redirect.href}];
    }
    const code = randomBytes(32).toString('hex');
    codes.set(code, {challenge: q.get('code_challenge'), nonce:q.get('nonce')});
    redirect.search = new URLSearchParams({state:q.get('state'), code});
    return [302, null, {Location: redirect.href}];
  });
  routes.set(`POST ${prefix}/token`, async req => {
    let body = '';
    for await (const chunk of req) { body += chunk; if (body.length > 8192) return [413]; }
    const form = new URLSearchParams(body);
    const grant = codes.get(form.get('code'));
    codes.delete(form.get('code'));
    const authorized = auth === 'basic' ? req.headers.authorization === `Basic ${Buffer.from(`${name}:${secret}`).toString('base64')}` && !form.has('client_id') && !form.has('client_secret') :
      !req.headers.authorization && form.get('client_id') === name && form.get('client_secret') === secret;
    if (!authorized || !grant || form.get('grant_type') !== 'authorization_code' || form.get('redirect_uri') !== callback ||
        createHash('sha256').update(form.get('code_verifier') || '').digest('base64url') !== grant.challenge) return [401];
    const fault = mode();
    const signer = key();
    const now = Math.floor(Date.now()/1000);
    const jwt = b64({typ:'JWT',alg:'RS256',kid:signer.jwk.kid}) + '.' + b64({
      iss:fault === 'wrong-issuer' ? origin : issuer, aud:fault === 'wrong-audience' ? 'other-app' : name,
      sub:`00u-${name}`, preferred_username:`synthetic.${name}`, exp:now+120, iat:now,
      groups:fault === 'unmapped' ? ['other-group'] : ['workforce'],
      acr:fault === 'wrong-class' ? 'urn:offline:other' : 'urn:offline:assigned',
      nonce:fault === 'wrong-nonce' ? 'other-transaction' : grant.nonce,
    });
    return [200, {id_token:jwt+'.'+sign('RSA-SHA256',Buffer.from(jwt),signer.privateKey).toString('base64url'), token_type:'Bearer'}];
  });
}
createServer({key:readFileSync('/tls/idp.key'),cert:readFileSync('/tls/idp.crt')}, async (req,res) => {
  try {
    const url = new URL(req.url, origin);
    const route = routes.get(`${req.method} ${url.pathname}`);
    const [status, body, headers] = route && req.headers.host === 'idp.test:8443' ? await route(req,url.searchParams) : [404];
    res.writeHead(status, {'Content-Type':'application/json','Cache-Control':'no-store', ...headers});
    res.end(body ? JSON.stringify(body) : undefined);
  } catch { res.writeHead(500); res.end(); }
}).listen(8443);
