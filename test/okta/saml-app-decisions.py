"""Probe the auth listener with the native SAML pilot's own device certificate."""
import http.client
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
import time
import uuid

profile = Path('/home/.pathward/keys/okta-offline')
ca = '/cluster-ca.pem'
ctx = ssl.create_default_context(cafile=ca)
ctx.set_alpn_protocols(['pathward-auth'])
ctx.load_cert_chain(profile / 'tls-cert.pem', profile / 'tls-key.pem')


def issue(name, expected):
    conn = http.client.HTTPSConnection('pw-b.test', context=ctx, timeout=15)
    try:
        conn.request('POST', '/auth/v1/issue/tls/app', json.dumps({'app_name': name, 'ttl_secs': 60}),
                     {'Content-Type': 'application/json', 'Idempotency-Key': str(uuid.uuid4())})
        res = conn.getresponse()
        if res.status != expected:
            raise SystemExit(f'{name}: expected HTTP {expected}, got {res.status}')
        print(f'SAML device: {name} HTTP {res.status}')
        if expected == 200:
            return json.load(res)['cert_pem']  # Never export or print private response material.
    finally:
        conn.close()


def expiry(cert):
    return int(ssl.cert_time_to_seconds(ssl._ssl._test_decode_cert(str(cert))['notAfter']))


issue('pilot-restricted', 403)
started = int(time.time())
with tempfile.NamedTemporaryFile(mode='w') as public:
    public.write(issue('pilot-console', 200))
    public.flush()
    end = expiry(public.name)
    if not started < end <= min(int(time.time()) + 60, expiry(profile / 'tls-cert.pem')):
        raise SystemExit('app credential exceeds requested or parent lifetime')
    verify = ['openssl', 'verify', '-CAfile', ca, '-attime']
    subprocess.run([*verify, str(end - 1), public.name], check=True, stdout=subprocess.DEVNULL)
    expired = subprocess.run([*verify, str(end + 1), public.name], capture_output=True)
    if expired.returncode == 0 or b'certificate has expired' not in expired.stderr:
        raise SystemExit('app certificate was not rejected for expiry')
print('SAML app credential: valid before expiry; expired immediately afterward (verification clock advanced)')
