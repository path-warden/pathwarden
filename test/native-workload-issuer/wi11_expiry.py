"""Confirm offline acceptance and expiry on ledger across a durable issuer drain."""
import json
import re
import subprocess

from workload_apps import exercise_apps


def run(lab, access, sql, context):
    def control(port, **payload):
        return json.loads(access.success(port, 'pathward-auth', '/auth/v1/workload/control', payload,
                                         identity=access.device['wi11-manager']))

    ledger_ip = lab.k('get', 'pods', '-l', 'app=ledger', '-o', 'jsonpath={.items[0].status.podIP}')
    probe = ['probe', '-test.run=^TestDeployedExpiry$', '-test.timeout=85s']
    cmd = ['kubectl', '-n', lab.ns, 'exec', '-i', 'deploy/ledger', '-c', 'consumer', '--', 'env', 'WI11_EXPIRY=1', *probe]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as receiver:
        def expect(marker):
            line = receiver.stdout.readline().strip()
            if line != marker:
                raise RuntimeError(f'ledger did not report {marker}: {line}')

        expect('expiry-listening')
        out = lab.k('exec', 'deploy/payments-api', '-c', 'consumer', '--', 'env', 'WI11_EXPIRY=1',
                    'WI11_LEDGER_IP='+ledger_ip, *probe)
        if 'PASS' not in out.splitlines():
            raise RuntimeError('missing authenticated payments presentation')
        expect('expiry-captured')
        revision = control(lab.a, action='drain')['revision']
        status = control(context['b'], action='status', purpose='jwt')
        if status['drain_revision'] != revision:
            raise RuntimeError('Auth B did not observe the drain committed through A')
        out = lab.k('exec', 'deploy/payments-api', '-c', 'consumer', '--', 'env', 'WI11_PEER_MODE=drained',
                    'probe', '-test.v', '-test.run=^TestDeployedPeer$')
        if '--- PASS: TestDeployedPeer' not in out:
            raise RuntimeError('missing fresh credential denial during drain')
        result, _ = receiver.communicate('drained\n', timeout=60)
        timing = re.search(r'^expiry-result jwt_wait_ms=(\d+) x509_wait_ms=(\d+)$', result, re.M)
        if receiver.returncode or not timing or 'PASS' not in result.splitlines():
            raise RuntimeError('offline verifier did not qualify expiry: '+result)
    control(context['b'], action='resume', **{k: status[k] for k in
            ('drain_revision', 'drain_operation', 'checkpoint', 'bundle_sha256')})
    exercise_apps(lab)
    return {'drain_revision': revision, 'drain_operation': status['drain_operation'],
            'bundle_sha256': status['bundle_sha256'], 'jwt_wait_ms': int(timing[1]), 'x509_wait_ms': int(timing[2])}
