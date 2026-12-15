#!/usr/bin/env python3
"""HA1 negative startup check. Native release binary, temporary loopback PostgreSQL; no Kubernetes/signing keys."""
import argparse
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time

import yaml

ROOT = Path(__file__).resolve().parents[3]


def run(*cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=25, check=True, **kwargs).stdout.strip()


def probe(binary, work, pg_url):
    with socket.socket() as a, socket.socket() as b:
        a.bind(('127.0.0.1', 0))
        b.bind(('127.0.0.1', 0))
        run(sys.executable, ROOT / 'test/wp7-replica-routing.py', 'configure', work,
            str(a.getsockname()[1]), str(b.getsockname()[1]))
    values = ('credentials.existingSecret=authority,clusterName=wp7,publicAddr=ha.example.test:443,'
              'backend.type=postgres,backend.existingSecret=pg,qualification.twoPod.enabled=true,'
              'qualification.twoPod.peerSecrets.a.existingSecret=pa,qualification.twoPod.peerSecrets.b.existingSecret=pb,'
              'qualification.twoPod.admission.enabled=true,qualification.twoPod.admission.a.existingConfigMap=qa-v1,'
              'qualification.twoPod.admission.b.existingConfigMap=qb-v1,workloadIssuer.enabled=false')
    manifests = [m for m in yaml.safe_load_all(run('helm', 'template', 'probe', ROOT / 'deploy/helm/pathwarden-cluster', '--set', values)) if m]
    config = work / 'server.yaml'
    config.write_text(next(m['data']['server.yaml'] for m in manifests if m['kind'] == 'ConfigMap'))
    credentials = {key: secrets.token_hex(32) for key in ('PATHWARD_ENCRYPTION_KEY', 'PATHWARD_JOIN_TOKEN', 'PATHWARD_WEB_ADMIN_PASSWORD')}
    replicas = set()
    for deployment in [m for m in manifests if m['kind'] == 'Deployment']:
        pod = deployment['spec']['template']
        replica = pod['metadata']['labels']['pathwarden.io/replica']
        env = {e['name']: e['value'] for e in pod['spec']['containers'][0]['env'] if 'value' in e}
        # Substitute temporary mounts/ephemeral credentials; never launch a public listener.
        for key in [k for k in env if k.startswith('PATHWARD_QUALIFICATION_')]:
            env[key] = str(work / (replica + '-' + Path(env[key]).name))
        env.update(credentials, PATH=os.defpath, PATHWARD_PG_URL=pg_url, PATHWARD_PROXY_LISTEN_ADDR='127.0.0.1:18443',
                   PATHWARD_PUBLIC_CA_FILE=str(work / 'public.pem'), PATHWARD_REPLICA_PEER_CONFIG=str(work / (replica + '.json')))
        cmd = [binary, '--config', config]
        assert 'pathways-configuration-sha256=' in run(*cmd, '--pathways-inspect', env=env)
        for missing in (True, False):
            if not missing:
                Path(env['PATHWARD_QUALIFICATION_PROFILE']).write_text('{}')
            result = subprocess.run(cmd, env=env, capture_output=True, timeout=20, text=True)
            logs = result.stdout + result.stderr
            diagnosis = 'cannot securely open protected input' if missing else 'invalid capability profile'
            assert result.returncode != 0 and 'session recording enabled (policy Strict)' in logs and diagnosis in logs, logs[-900:]
        replicas.add(replica)
    assert replicas == {'a', 'b'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', type=Path, required=True)
    parser.add_argument('--pg-image', default='postgres:16-alpine', help='local disposable database image')
    args = parser.parse_args()
    password = secrets.token_hex(32)
    with tempfile.TemporaryDirectory(prefix='.wp7-admission-', dir=Path.home()) as temp:
        container = run('docker', 'run', '-d', '--rm', '--pull=never', '--tmpfs', '/var/lib/postgresql/data',
                        '-e', 'POSTGRES_PASSWORD', '-p', '127.0.0.1::5432', args.pg_image,
                        env={**os.environ, 'POSTGRES_PASSWORD': password})
        try:
            port = run('docker', 'port', container, '5432/tcp')
            deadline = time.monotonic() + 15
            while subprocess.run(['docker', 'exec', container, 'pg_isready', '-qh', '127.0.0.1']).returncode:
                if time.monotonic() >= deadline:
                    raise TimeoutError('temporary PostgreSQL failed readiness')
                time.sleep(.1)
            probe(args.server.resolve(), Path(temp), f'postgres://postgres:{password}@{port}/postgres')
        finally:
            run('docker', 'rm', '-fv', container)
    print('HA1: both rendered replicas enabled strict recording and refused missing and malformed admission evidence')
