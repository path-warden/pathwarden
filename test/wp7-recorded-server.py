"""Kill the real SSH recording server in a private Docker PID namespace. No host login/DB.
Run: python3 test/wp7-recorded-server.py /absolute/path/to/pathward-server
Build pathwardctl alongside the server and `cargo build --locked -p pathward-server --example qualification_login`.
Requires preloaded postgres:16-alpine and debian:bookworm-slim, Linux host /usr (runtime ABI).
"""
import argparse
import contextlib
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
import time
import uuid


def until(what, predicate, seconds=25):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            value = predicate()
            if value:
                return value
        except (ConnectionError, TimeoutError, ssl.SSLEOFError):
            pass
        time.sleep(.15)
    raise RuntimeError(f'deadline waiting for {what}')


def qualify(binary, work, cleanup):
    docker = ['docker', '--host', 'unix:///var/run/docker.sock']
    def run(*args, env=None):
        return subprocess.check_output(args, env=env, text=True).strip()

    def container(image, options, *args, env=None):
        name = 'wp7-record-' + secrets.token_hex(8)
        run(*docker, 'run', '-d', '--name', name, '--pull=never', *options, image, *args, env=env)
        cleanup.callback(subprocess.run, [*docker, 'rm', '-fv', name], stdout=subprocess.DEVNULL)
        return name

    password = secrets.token_hex(24)
    pg = container('postgres:16-alpine', ['-e', 'POSTGRES_PASSWORD', '--tmpfs', '/var/lib/postgresql/data',
        *[arg for port in (8443, 8444, 3022) for arg in ('-p', f'127.0.0.1::{port}')]],
        env={**os.environ, 'POSTGRES_PASSWORD': password})
    until('private PostgreSQL', lambda: subprocess.run([*docker, 'exec', pg, 'pg_isready', '-q'],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0)
    def port(container_port):
        return int(run(*docker, 'port', pg, f'{container_port}/tcp').rsplit(':', 1)[1])
    a_port, b_port, ssh_port = map(port, (8443, 8444, 3022))
    (work/'passwd').write_text('root:x:0:0:root:/root:/bin/sh\nadmin:x:1001:1001:SSH fixture:/home/admin:/bin/sh\n')
    (work/'group').write_text('root:x:0:\nadmin:x:1001:\n')
    shared = {'PATHWARD_CLUSTER_NAME': 'wp7-record', 'PATHWARD_MULTI_INSTANCE': 'true',
        'PATHWARD_AUTH_WORKLOAD_ISSUER_ENABLED': 'false',
        'PATHWARD_PROXY_ADMIN_UI_ENABLED': 'true', 'PATHWARD_PG_URL': f'postgres://postgres:{password}@127.0.0.1:5432/postgres',
        'PATHWARD_ENCRYPTION_KEY': secrets.token_hex(32), 'PATHWARD_JOIN_TOKEN': secrets.token_hex(32),
        'PATHWARD_WEB_ADMIN_USER': 'reviewer', 'PATHWARD_WEB_ADMIN_PASSWORD': secrets.token_hex(32),
        'PATHWARD_RECORDING_ENABLED': 'true', 'PATHWARD_PROXY_DATA_DIR': '/state/data'}
    def server(is_a):
        p = 8443 if is_a else 8444
        env = {**shared, 'PATHWARD_PROXY_LISTEN_ADDR': f'0.0.0.0:{p}', 'PATHWARD_PROXY_PUBLIC_ADDR': f'localhost:{p}',
               'PATHWARD_DEBUG_LISTEN_ADDR': f'127.0.0.1:{3001 if is_a else 3002}'}
        if is_a:
            env.update(PATHWARD_BOOTSTRAP_ADMIN_DIR='/state/admin', PATHWARD_SSHACCESS_LISTEN='0.0.0.0:3022',
                       PATHWARD_SSHACCESS_NODE='record-a', PATHWARD_SSHACCESS_HOSTKEY_DIR='/state/ssh')
        return container('debian:bookworm-slim', ['--network', 'container:'+pg, '--read-only', '--user', '0',
            '--cap-drop', 'ALL', *[x for cap in ('CHOWN','DAC_OVERRIDE','SETUID','SETGID','SETPCAP','KILL') for x in ('--cap-add', cap)],
            *(['-v', f'{binary.parent}/examples/qualification_login:/issue-test-identity:ro'] if is_a else []),
            '--security-opt', 'no-new-privileges', '--tmpfs', '/state:mode=0700', '--tmpfs', '/home', '--tmpfs', '/tmp',
            '-v', '/usr:/usr:ro', '-v', f'{binary}:/server:ro', '-v', f'{work}/passwd:/etc/passwd:ro',
            '-v', f'{work}/group:/etc/group:ro', *[x for k in env for x in ('-e', k)], '--entrypoint', '/bin/sh'],
            '-ec', 'mkdir -p /home/admin; chown 1001:1001 /home/admin; exec /server', env={**os.environ, **env})
    a = server(True)
    def bootstrapped():
        if run(*docker, 'inspect', '-f', '{{.State.Running}}', a) != 'true':
            raise RuntimeError('private recording server exited: ' + run(*docker, 'logs', '--tail=3', a))
        return subprocess.run([*docker, 'exec', a, 'test', '-s', '/state/admin/admin-cert.pem']).returncode == 0
    until('A administrator bootstrap', bootstrapped)
    for filename in ('admin-cert.pem', 'admin-key.pem', 'bootstrap-ca.pem', 'trust.json'):
        (work/filename).write_text(run(*docker, 'exec', a, 'cat', '/state/admin/'+filename)+'\n')
    roots = work/'bootstrap-ca.pem'
    def http(port, path, data=None, cookie=None, native=False, user=False):
        ctx = ssl.create_default_context(cafile=roots)
        ctx.set_alpn_protocols(['pathward-auth' if native else 'http/1.1'])
        if native:
            ctx.load_cert_chain(work/'tls-cert.pem' if user else work/'admin-cert.pem',
                                work/'tls-key.pem' if user else work/'admin-key.pem')
        conn = HTTPSConnection('localhost', port, context=ctx, timeout=4)
        headers = {'content-type':'application/json', 'idempotency-key':str(uuid.uuid4())}
        if cookie: headers['cookie'] = cookie
        try:
            conn.request('POST' if data is not None else 'GET', path, json.dumps(data) if data is not None else None, headers)
            resp = conn.getresponse()
            return resp.status, resp.read(), '; '.join(v.split(';',1)[0] for k,v in resp.getheaders() if k.lower() == 'set-cookie')
        finally:
            conn.close()
    def authorized(port, path, cookie):
        status, data, _ = http(port, path, cookie=cookie)
        if status != 200: raise RuntimeError(f'{path}: HTTP {status}')
        return data
    def login(port):
        code, _, cookie = http(port, '/web/auth/login', {'username':'reviewer','password':shared['PATHWARD_WEB_ADMIN_PASSWORD']})
        if code != 204 or not cookie: raise RuntimeError(f'reviewer login HTTP {code}')
        return cookie
    until('A readiness', lambda: http(a_port, '/readyz')[0] == 200)
    request = {'principals':['admin'],'ttl_secs':180}
    denied, _, _ = http(a_port, '/auth/v1/issue/ssh', request, native=True)
    if denied != 403: raise RuntimeError(f'unmapped bootstrap SSH login: expected 403, got {denied}')
    run(binary.parent/'pathwardctl', '--proxy-addr', f'localhost:{a_port}', '--cert', work/'admin-cert.pem',
        '--key', work/'admin-key.pem', '--trust', work/'trust.json', 'role', 'create', 'wp7-ssh', '--allow', 'node:ssh')
    run(*docker, 'exec', a, '/issue-test-identity', '--wp7-private-pg', '/state/ssh-client', 'wp7-record', 'operator', 'admin')
    for filename in ('tls-cert.pem', 'tls-key.pem'):
        (work/filename).write_text(run(*docker, 'exec', a, 'cat', '/state/ssh-client/'+filename)+'\n')
    code, creds, _ = http(a_port, '/auth/v1/issue/ssh', request, native=True, user=True)
    if code != 200: raise RuntimeError(f'SSH credential issuance HTTP {code}')
    pair = json.loads(creds)
    (work/'ssh').write_text(pair['key']); (work/'ssh-cert.pub').write_text(pair['cert'])
    hostkey = run(*docker, 'exec', a, 'ssh-keygen', '-y', '-f', '/state/ssh/ssh_host_key')
    (work/'known_hosts').write_text(f'[127.0.0.1]:{ssh_port} {hostkey}\n')
    marker = secrets.token_hex(16)
    expected = ('1001\n'+marker+'-first\n'+marker+'-second\n').encode()
    complete = expected + b''.join(f'{n}\n'.encode() for n in range(1, 24001))
    observed = work/'client-output'
    # Drive enough output through the normal buffering policy to commit the markers before SIGKILL.
    command = f"id -u; printf '%s\\n' {marker}-first {marker}-second; seq 1 24000; sleep 120"
    ssh = subprocess.Popen(['ssh','-F','/dev/null','-T','-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','StrictHostKeyChecking=yes',
        '-o','UserKnownHostsFile='+str(work/'known_hosts'),'-o','ConnectTimeout=5','-o','CertificateFile='+str(work/'ssh-cert.pub'),
        '-i',str(work/'ssh'),'-p',str(ssh_port),'admin@127.0.0.1',command], stdout=cleanup.enter_context(observed.open('wb')))
    def stop_ssh():
        if ssh.poll() is None: ssh.kill()
        ssh.wait(timeout=5)
    cleanup.callback(stop_ssh)
    cookie_a = login(a_port)
    def find_live():
        if ssh.poll() is not None: raise RuntimeError(f'SSH command exited early ({ssh.returncode})')
        rows = json.loads(authorized(a_port, '/admin/v1/recordings?kind=ssh-exec', cookie_a))
        return next((r['session_id'] for r in rows if r['state'].lower() == 'active'), None)
    sid = until('server-owned active SSH recording', find_live)
    path = '/admin/v1/recordings/'+sid
    def replay(port, cookie, mode='stream'):
        lines = authorized(port, path+'/'+mode, cookie).splitlines()
        return ''.join(row[2] for row in map(json.loads, lines[1:]) if row[1]=='o').encode()
    until('A committed output markers', lambda: replay(a_port, cookie_a).startswith(expected))
    until('full output at SSH client', lambda: observed.stat().st_size >= len(complete))
    if observed.read_bytes() != complete:
        raise RuntimeError('SSH client did not receive the ordered transcript as UID 1001')
    server(False)
    until('B readiness during live recording', lambda: http(b_port, '/readyz')[0] == 200)
    cookie_b = login(b_port)
    before = replay(b_port, cookie_b)
    if (not before.startswith(expected) or ssh.poll() is not None or
        json.loads(authorized(b_port, path, cookie_b))['state'].lower() != 'active'):
        raise RuntimeError('B fenced a live SSH writer or lost committed output')
    killed = time.monotonic()
    run(*docker, 'kill', '--signal=KILL', a)
    until('interrupted recording on surviving B', lambda: json.loads(authorized(b_port,path,cookie_b))['state'].lower() == 'interrupted')
    after = replay(b_port, cookie_b, 'export')
    elapsed_ms = int((time.monotonic()-killed)*1000)
    if not after.startswith(before) or not complete.startswith(after) or ssh.wait(timeout=5) == 0:
        raise RuntimeError('SSH did not disconnect or authorized export lost/reordered committed output')
    events = json.loads(authorized(b_port, '/admin/v1/audit?kind=recording.viewed', cookie_b))
    if not any(e['fields'].get('session_id') == sid and e['fields'].get('mode') == 'export' for e in events):
        raise RuntimeError('surviving replica lacks recording export audit event')
    print(f'PASS: B joined during live non-root SSH recording; after killing A, B exported {len(after)} bytes '
          f'in {elapsed_ms} ms; {len(before)} confirmed committed before crash, {len(complete)-len(after)} '
          'client-observed bytes not recovered; export audited.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('server', type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='wp7-record-') as directory, contextlib.ExitStack() as cleanup:
        qualify(args.server.resolve(strict=True), Path(directory), cleanup)
