"""Provision scoped fixture accounts over the real web API, with fixture CA verification."""
import http.client
import http.cookies
import json
import os
import ssl
import time
import uuid

ctx = ssl.create_default_context(cafile='/cluster-ca.pem')
ctx.set_alpn_protocols(['http/1.1'])
cookies = http.cookies.SimpleCookie()

host = os.environ.get('CHECK_REPLICA', 'pw-a.test')
if host not in ('pw-a.test','pw-b.test'):
    raise SystemExit('not a fixture replica')

def request(method, path, data=None):
    conn = http.client.HTTPSConnection(host, context=ctx, timeout=15)
    headers = {'Content-Type': 'application/json', 'Origin': 'https://' + host,
               'Idempotency-Key': str(uuid.uuid4()),
               'Cookie': '; '.join(m.key + '=' + m.value for m in cookies.values())}
    if 'csrf' in cookies:
        headers['X-CSRF-Token'] = cookies['csrf'].value
    try:
        conn.request(method, path, None if data is None else json.dumps(data), headers)
        res = conn.getresponse()
        if not 200 <= res.status < 300:
            raise SystemExit(f'Fixture operator setup {path}: HTTP {res.status}')
        for key, value in res.getheaders():
            if key.lower() == 'set-cookie':
                cookies.load(value)
        return res.read()
    finally:
        conn.close()

cli = 'DEVICE_ID' in os.environ
user = 'fixture.cli.operator' if cli else 'synthetic.okta.operator'
password = 'synthetic-cli-password' if cli else 'synthetic-okta-password'
role = 'okta-cli-enroll' if cli else 'okta-enrollment-scoped'
integration = 'cli-workforce' if cli else 'workforce'
request('POST', '/web/auth/login', {'username': 'fixture-admin', 'password': 'synthetic-password-offline'})
request('GET', '/admin/v1/session')
if 'SAML_PILOT_APPS' in os.environ:
    request('POST', '/admin/v1/relays', {
        'node_name': 'pilot-relay', 'roles': ['node'],
        'apps': [{'name': name, 'uri': 'http://127.0.0.1:3000', 'required_roles': [role]}
                 for name, role in [('pilot-console', 'admin'), ('pilot-restricted', 'parity-status')]],
    })
    raise SystemExit(0)
if 'SAML_NAMED' in os.environ:
    expected = os.environ['SAML_NAMED'] == '1'
    deadline = time.monotonic() + 30
    while True:
        rows = json.loads(request('GET', '/web/auth/connectors'))
        matches = [r for r in rows if r['name'] == 'test-saml']
        if len(matches) == int(expected) and not any(r['default'] for r in matches):
            break
        if time.monotonic() >= deadline:
            raise SystemExit(host + ': unexpected named SAML publication')
        time.sleep(0.25)
    print(host + ': independent local login; named SAML connector ' + ('published, non-default' if expected else 'withdrawn'))
    raise SystemExit(0)
if 'CHECK_REPLICA' in os.environ:
    rows = {r['connector']: r for r in json.loads(request('GET','/admin/v1/connectors/health'))['connectors']}
    if rows['offline-issuer']['available'] or rows['offline-issuer']['failed_stage'] != 'provider_build' or not rows['okta']['available']:
        raise SystemExit('issuer outage not contained')
    print(host + ': independent local login and healthy issuer available; offline issuer withdrawn')
    raise SystemExit(0)
if 'CANDIDATE_ROLE_CHANGE' in os.environ:
    request('POST', '/admin/v1/roles', {'name':'candidate-policy-change', 'allow':[{'resources':['cluster'], 'actions':['read']}]})
    print('local recovery operator: changed the role catalog independently of SSO')
    raise SystemExit(0)
if 'PARITY_LOCK_SUBJECT' in os.environ:
    request('POST', '/admin/v1/locks', {'target': os.environ['PARITY_LOCK_SUBJECT'],
                                         'reason': 'offline parity revocation'})
    print('local recovery: authenticated independently; locked scoped subject')
    raise SystemExit(0)
bootstrap = os.environ.get('ROLE_BOOTSTRAP') == '1'
if bootstrap:
    request('POST', '/admin/v1/roles', {
        'name': 'okta-publisher-scoped',
        'allow': [{'resources': ['okta_integration'],
                   'actions': ['okta_test', 'okta_publish'],
                   'labels': {'tenant': 'offline', 'integration': 'assured-workforce'}}],
    })
    request('POST', '/admin/v1/roles', {
        'name': 'parity-status',
        'session_ttl': 40,
        'allow': [{'resources': ['okta_integration'], 'actions': ['okta_test'],
                   'labels': {'tenant': '{{external.department}}', 'integration': 'parity'}}],
    })
    if os.environ.get('PATHWARD_OKTA_SCENARIO') == 'cross-provider':
        labels = {'tenant': 'engineering', 'integration': 'parity'}
        request('POST', '/admin/v1/roles', {
            'name': 'parity-enroll', 'allow': [{'resources': ['okta_integration'],
                'actions': ['okta_publish'], 'labels': labels}]})
        local = {'username': 'fixture.parity.owner', 'password': 'synthetic-enroll-only'}
        request('POST', '/admin/v1/webusers', {**local, 'roles': ['admin', 'parity-enroll']})
        request('POST', '/web/auth/logout')
        cookies.clear()
        request('POST', '/web/auth/login', local)
        request('GET', '/admin/v1/session')
        request('POST', '/admin/v1/okta/engineering/parity', {
            'org_id': 'offline-org', 'org_origin': 'https://provider.test:9443',
            'workforce_app_id': '0oa-workforce'})
    raise SystemExit(0)
allow = [{'resources': ['okta_integration'], 'actions': ['okta_test', 'okta_publish'],
          'labels': {'tenant': 'offline', 'integration': integration}}]
if cli:
    allow.append({'resources': ['okta_integration'], 'actions': ['okta_test', 'okta_publish', 'okta_cleanup'],
                  'labels': {'tenant': 'offline', 'integration': 'workforce'}})
request('POST', '/admin/v1/roles', {'name': role, 'allow': allow})
login = {'username': user, 'password': password}
request('POST', '/admin/v1/webusers', {**login, 'roles': ['admin', role]})
request('POST', '/web/auth/logout')
if cli:
    cookies.clear()
    request('POST', '/web/auth/login', {**login, 'login_token_id': os.environ['DEVICE_ID']})
