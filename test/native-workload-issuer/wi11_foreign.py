"""Qualify the unfederated ledger receiver, without changing issuer or application trust."""
import json
import subprocess
import time


def run(lab, access, sql, context):
    started = time.monotonic()
    rejection = 'no X.509 bundle for trust domain "foreign.test"'

    def rejections():
        return sum('TLS handshake error' in line and rejection in line
                   for line in lab.k('logs', 'deploy/ledger', '-c', 'consumer').splitlines())

    before = rejections()
    try:
        output = lab.k('exec', 'deploy/payments-api', '-c', 'consumer', '--', 'env',
                       'WI11_PEER_MODE=foreign', 'probe', '-test.v', '-test.run=^TestDeployedForeignDomain$')
    except subprocess.CalledProcessError as error:
        raise RuntimeError(f'foreign-domain probe failed: {error.stdout}') from error
    if '--- PASS: TestDeployedForeignDomain' not in output or rejections() != before + 1:
        raise RuntimeError('missing probe result or matching TLS rejection from ledger')
    [pod] = json.loads(lab.k('get', 'pods', '-l', 'app=payments-api', '-o', 'json'))['items']
    probe = next(c for c in pod['status']['containerStatuses'] if c['name'] == 'consumer')
    return dict(foreign_subject='spiffe://foreign.test/payments-api', audience='ledger',
                foreign_home_verification=['x509', 'jwt'], foreign_tls_rejection=rejection,
                foreign_jwt_http=401, local_http_before_and_after=200, probe_image=probe['imageID'],
                elapsed_seconds=round(time.monotonic() - started, 3))
