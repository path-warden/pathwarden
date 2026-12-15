"""WP7 runtime drill: two disposable Kubernetes signers, kubelet projections, real relay.

Pass two explicit kubeconfig paths for distinct disposable clusters with the same issuer
and different signing keys; preload busybox:1.37.0. Never uses the default kubeconfig.
Only ephemeral namespaces created by this run are removed. Run against local fixtures only.
"""
import argparse
from contextlib import ExitStack, contextmanager
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import tempfile
import time
import uuid


def run(*args, **kw):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, **kw).stdout


@contextmanager
def projections(config, namespace):
    kube = ['kubectl', '--kubeconfig', config]
    if not Path(config).is_file():
        raise ValueError('an explicit fixture kubeconfig is required')
    issuer = json.loads(run(*kube, 'get', '--raw', '/.well-known/openid-configuration'))['issuer']
    keys = json.loads(run(*kube, 'get', '--raw', '/openid/v1/jwks'))['keys']
    run(*kube, 'create', 'namespace', namespace)
    ns = [*kube, '-n', namespace]
    try:
        docs = []
        for name in ['assigned', 'unassigned', 'old-overlap', 'new-overlap', 'post-retirement']:
            docs.append(dict(apiVersion='v1', kind='ServiceAccount', metadata={'name': name}))
            docs.append(dict(apiVersion='v1', kind='Pod', metadata={'name': name}, spec={
                'serviceAccountName': name, 'automountServiceAccountToken': False,
                'containers': [{'name': 'reader', 'image': 'busybox:1.37.0', 'imagePullPolicy': 'Never',
                                'command': ['sleep', '3600'], 'volumeMounts': [{'name': 'tokens',
                                'mountPath': '/tokens', 'readOnly': True}]}],
                'volumes': [{'name': 'tokens', 'projected': {'sources': [{'serviceAccountToken':
                    {'audience': aud, 'path': aud, 'expirationSeconds': 600}} for aud in ['wp7', 'other']]}}]}))
        run(*ns, 'create', '-f', '-', input=json.dumps({'apiVersion': 'v1', 'kind': 'List', 'items': docs}).encode())
        run(*ns, 'wait', '--for=condition=Ready', '--timeout=90s', 'pods', '--all')
        def token(sa, audience):
            return run(*ns, 'exec', sa, '--', 'cat', '/tokens/' + audience).decode().strip()
        yield issuer, keys, token
    finally:
        run(*kube, 'delete', 'namespace', namespace, '--wait=false')


@contextmanager
def process(args, env, log):
    with log.open('ab') as out, subprocess.Popen(args, env=env, stdout=out, stderr=out) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()


def wait_ready(child, probe):
    for _ in range(150):
        if child.poll() is not None:
            raise RuntimeError(f'{Path(child.args[0]).name} exited before readiness ({child.returncode})')
        try:
            if probe():
                return
        except OSError:
            pass
        time.sleep(.1)
    raise RuntimeError(f'{Path(child.args[0]).name} readiness timed out')


def qualify(d, bins, namespace, first, second):
    issuer, old, token = first
    other_issuer, new, token2 = second
    if issuer != other_issuer or {k['kid'] for k in old} & {k['kid'] for k in new}:
        raise ValueError('rotation requires two distinct signers with the same issuer')
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(3)]
        for sock in sockets:
            sock.bind(('127.0.0.1', 0))
        port, debug, ready = [sock.getsockname()[1] for sock in sockets]
    admin = d / 'admin'
    ca = admin / 'bootstrap-ca.pem'
    cfg = d / 'relay.yaml'
    bindings = {f'{namespace}:{name}': target for name, target in (
        ('assigned', 'wp7-relay'), ('old-overlap', 'wp7-old'), ('new-overlap', 'wp7-new'),
        ('post-retirement', 'wp7-retired'))}
    env = {'PATH': os.environ['PATH'], 'HOME': str(d)}
    server_env = {**env, 'PATHWARD_CLUSTER_NAME': 'wp7', 'PATHWARD_PROXY_DATA_DIR': str(d / 'data'),
                  'PATHWARD_AUTH_WORKLOAD_ISSUER_ENABLED': 'false',
                  'PATHWARD_PROXY_LISTEN_ADDR': f'127.0.0.1:{port}', 'PATHWARD_PROXY_PUBLIC_ADDR': f'localhost:{port}',
                  'PATHWARD_DEBUG_LISTEN_ADDR': f'127.0.0.1:{debug}', 'PATHWARD_BOOTSTRAP_ADMIN_DIR': str(admin),
                  'PATHWARD_ENCRYPTION_KEY': secrets.token_hex(32), 'PATHWARD_JOIN_TOKEN': secrets.token_hex(32),
                  'PATHWARD_WEB_ADMIN_USER': 'wp7', 'PATHWARD_WEB_ADMIN_PASSWORD': secrets.token_hex(32),
                  'PATHWARD_JOIN_K8S_ISSUER': issuer, 'PATHWARD_JOIN_K8S_AUDIENCES': 'wp7',
                  'PATHWARD_JOIN_K8S_SUBJECTS': ','.join(bindings), 'PATHWARD_JOIN_K8S_ROLES': 'node,app',
                  'PATHWARD_JOIN_K8S_RELAY_BINDINGS': json.dumps(bindings)}
    cfg.write_text(f'version: v2\npathwarden:\n  nodename: wp7-relay\n  proxy_server: localhost:{port}\n  proxy_sni: localhost\napp_service:\n  apps:\n    - name: wp7-app\n      uri: http://127.0.0.1:1\n')

    def request(alpn, path, payload=None):
        ctx = ssl.create_default_context(cafile=ca)
        ctx.set_alpn_protocols([alpn])
        conn = http.client.HTTPSConnection('localhost', port, context=ctx, timeout=3)
        try:
            conn.connect()
            if conn.sock.selected_alpn_protocol() != alpn:
                raise RuntimeError('ALPN mismatch')
            conn.request('POST' if payload else 'GET', path, json.dumps(payload) if payload else None,
                         headers={'content-type': 'application/json', 'idempotency-key': str(uuid.uuid4())})
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def join(jwt, target, allow):
        status, body = request('pathward-auth', '/auth/v1/join', {'method': 'kubernetes', 'token': jwt,
                               'target': {'kind': 'kubernetes_service_account', 'name': target}})
        if allow:
            if status != 200 or not json.loads(body).get('cert_pem'):
                # Error bodies may be text or JSON. Never log successful credential responses.
                reason = body[:300].decode(errors='replace') if status >= 400 and b'PRIVATE KEY' not in body else ''
                raise RuntimeError(f'phase {phase}: expected issued certificate, HTTP {status}: {reason}')
        elif status not in (401, 403) or b'cert_pem' in body:
            raise RuntimeError(f'expected enrollment denial, got HTTP {status}')

    def relay_ready():
        conn = http.client.HTTPConnection('127.0.0.1', ready, timeout=1)
        try:
            conn.request('GET', '/readyz')
            return conn.getresponse().status == 200
        finally:
            conn.close()

    token_file = d / 'projected'
    identity = d / 'identity'
    relay_args = [bins / 'relay', '--config', cfg, '--ca', ca, '--identity-dir', identity,
                  '--readiness-addr', f'127.0.0.1:{ready}']
    relay_env = {**env, 'PATHWARD_JOIN_K8S_TOKEN_FILE': str(token_file)}
    fingerprints = []
    for phase, keys in enumerate([old, old + new, new]):
        jwks = d / 'jwks.json'
        jwks.write_text(json.dumps({'keys': keys}))
        with process([bins / 'pathward-server'], {**server_env, 'PATHWARD_JOIN_K8S_JWKS': str(jwks)}, d/'server.log') as server:
            wait_ready(server, lambda: ca.is_file() and request('http/1.1', '/readyz')[0] == 200)
            if phase == 0:
                # Even a valid JWT and exact target binding cannot create its own relay definition.
                join(token('assigned', 'wp7'), 'wp7-relay', False)
                # Each native initial join creates a distinct durable subject. A second initial
                # join to an already-enrolled subject is correctly rejected, regardless of signer.
                for target in bindings.values():
                    registration = d / f'{target}.yaml'
                    registration.write_text(cfg.read_text().replace('wp7-relay', target).replace('wp7-app', f'{target}-app'))
                    run(bins/'pathwardctl', '--proxy-addr', f'localhost:{port}', '--cert', admin/'admin-cert.pem',
                        '--key', admin/'admin-key.pem', '--trust', admin/'trust.json', 'relay', 'create',
                        '--config', cfg if target == 'wp7-relay' else registration, '--role', 'node,app', env=env)
                token_file.write_text(token('assigned', 'wp7'))
            join(token('unassigned', 'wp7'), 'wp7-relay', False)
            join(token('assigned', 'other'), 'wp7-relay', False)
            join(token('assigned', 'wp7'), 'another-relay', False)
            if phase == 0:
                join(token2('new-overlap', 'wp7'), 'wp7-new', False)
            elif phase == 1:
                join(token('old-overlap', 'wp7'), 'wp7-old', True)
                join(token2('new-overlap', 'wp7'), 'wp7-new', True)
            else:
                join(token('post-retirement', 'wp7'), 'wp7-retired', False)
                join(token2('post-retirement', 'wp7'), 'wp7-retired', True)
            with process(relay_args, relay_env, d/'relay.log') as relay:
                try:
                    wait_ready(relay, relay_ready)
                except RuntimeError as error:
                    diagnostic = (d/'relay.log').read_text().splitlines()[-1:]
                    raise RuntimeError(f'phase {phase}: {error}; {diagnostic}') from error
                pem = run(bins/'relay', '--identity-dir', identity, 'identity-cert', env=env)
                fingerprints.append(ssl.PEM_cert_to_DER_cert(pem.decode()))
            token_file.unlink(missing_ok=True)  # restart with durable identity and NO bootstrap credential
    if len(set(fingerprints)) != 1:
        raise RuntimeError('relay did not reuse the durable certificate across restart')


if __name__ == '__main__':
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('old_kubeconfig'); p.add_argument('new_kubeconfig'); p.add_argument('binary_directory', type=Path)
    args = p.parse_args()
    name = 'wp7-' + secrets.token_hex(6)
    with tempfile.TemporaryDirectory() as private, projections(args.old_kubeconfig, name) as old, projections(args.new_kubeconfig, name) as new:
        qualify(Path(private), args.binary_directory.resolve(), name, old, new)
    print('PASS: mounted pod tokens, registered relay, durable restart, wrong subject/audience/target denied, both overlap signers accepted, retired signer denied')
