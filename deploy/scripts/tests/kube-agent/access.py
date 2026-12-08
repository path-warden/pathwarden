"""Exercise local device login, app admission and HTTP over the native application ALPN."""
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import uuid

host, port, ca, allowed_password, denied_password, a, marker_a, b, marker_b = sys.argv[1:]


def request(alpn, path, status, *, payload=None, identity=None, headers=None):
    # Forward the TCP port locally, retaining the real service's SNI and hostname check.
    context = ssl.create_default_context(cafile=ca)
    context.set_alpn_protocols([alpn])
    if identity:
        context.load_cert_chain(*identity)
    connection = http.client.HTTPConnection(host, timeout=15)
    try:
        with socket.create_connection(('127.0.0.1', int(port)), timeout=15) as sock:
            connection.sock = context.wrap_socket(sock, server_hostname=host)
            if connection.sock.selected_alpn_protocol() != alpn:
                raise RuntimeError(f'{alpn}: ALPN negotiation failed')
            connection.request('GET' if payload is None else 'POST', path,
                               body=None if payload is None else json.dumps(payload),
                               headers={'Content-Type': 'application/json', **(headers or {})})
            response = connection.getresponse()
            if response.status != status:
                # Neither device URLs, response bodies nor request headers are safe to log.
                raise RuntimeError(f'{alpn} {path.rsplit("/", 1)[0]}: expected {status}, got {response.status}')
            return response.read()
    finally:
        connection.close()


def login(directory, username, password):
    cert, key, csr = (directory / (username + ext) for ext in ('.pem', '.key', '.csr'))
    subprocess.run(['openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                    '-nodes', '-keyout', key, '-out', csr, '-subj', '/CN=device'],
                   check=True, stderr=subprocess.DEVNULL)
    pending = json.loads(request('pathward-auth', '/auth/v1/login_tokens', 200, payload={
        'connector': 'local', 'client_csr_pem': csr.read_text()}))
    token = pending['token_id']
    request('http/1.1', '/web/auth/login', 204, payload={'username': username,
            'password': Path(password).read_text().strip(), 'login_token_id': token})
    device = json.loads(request('pathward-auth', f'/auth/v1/login_tokens/{token}', 200,
                                headers={'Authorization': 'Bearer ' + pending['poll_secret']}))
    if device['status'] != 'fulfilled' or device.get('key_pem'):
        raise RuntimeError('device login did not release a CSR-bound certificate')
    cert.write_text(device['cert_pem'])
    return cert, key


os.umask(0o077)
with tempfile.TemporaryDirectory() as private:
    d = Path(private)
    allowed = login(d, 'wp5-allowed', allowed_password)
    denied = login(d, 'wp5-denied', denied_password)
    for app, marker in [(a, marker_a), (b, marker_b)]:
        def issue(identity, status):
            return request('pathward-auth', '/auth/v1/issue/tls/app', status, identity=identity,
                           payload={'app_name': app, 'ttl_secs': 60},
                           headers={'Idempotency-Key': str(uuid.uuid4())})

        issue(denied, 403)
        issued = json.loads(issue(allowed, 200))
        app_cert, app_key = d / 'app.pem', d / 'app.key'
        app_cert.write_text(issued['cert_pem'])
        app_key.write_text(issued['key_pem'])
        body = request('pathward-proxy-app', '/', 200, identity=(app_cert, app_key))
        if body.strip() != marker.encode():
            raise RuntimeError(f'{app}: wrong upstream answered')
        print(f'{app}: assigned user reached expected upstream; unassigned user denied (403)')
