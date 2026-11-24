"""Provision scoped fixture accounts over the real web API, with fixture CA verification."""
import http.client
import http.cookies
import json
import os
import ssl
import uuid

ctx = ssl.create_default_context(cafile='/cluster-ca.pem')
ctx.set_alpn_protocols(['http/1.1'])
cookies = http.cookies.SimpleCookie()

def request(method, path, data=None):
    conn = http.client.HTTPSConnection('pw-a.test', context=ctx, timeout=15)
    headers = {'Content-Type': 'application/json', 'Origin': 'https://pw-a.test',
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
        res.read()
    finally:
        conn.close()

cli = 'DEVICE_ID' in os.environ
user = 'fixture.cli.operator' if cli else 'synthetic.okta.operator'
password = 'synthetic-cli-password' if cli else 'synthetic-okta-password'
role = 'okta-cli-enroll' if cli else 'okta-enrollment-scoped'
integration = 'cli-workforce' if cli else 'workforce'
request('POST', '/web/auth/login', {'username': 'fixture-admin', 'password': 'synthetic-password-offline'})
request('GET', '/admin/v1/session')
bootstrap = os.environ.get('ROLE_BOOTSTRAP') == '1'
if bootstrap:
    request('POST', '/admin/v1/roles', {
        'name': 'okta-publisher-scoped',
        'allow': [{'resources': ['okta_integration'],
                   'actions': ['okta_test', 'okta_publish'],
                   'labels': {'tenant': 'offline', 'integration': 'assured-workforce'}}],
    })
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
