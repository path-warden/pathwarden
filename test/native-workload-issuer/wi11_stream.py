"""Withdraw the sidecars' Auth route without terminating a pod or changing its clock."""
import json
import subprocess
import time

from workload_apps import exercise_apps


def run(lab, access, sql, context):
    path = '/auth/v1/workload/identities/payments-api'
    manager = access.device['wi11-manager']
    stored = json.loads(access.success(context['b'], 'pathward-auth', path, identity=manager))
    definition = stored['definition']
    original = definition['spec']['jwt']['audiences']
    if stored['revision'] != context['revisions']['payments-api'] or set(original) != {'ledger', 'other'}:
        raise RuntimeError('unexpected initial payments authority')

    def replace(revision, audiences):
        definition['spec']['jwt']['audiences'] = audiences
        return json.loads(access.success(context['b'], 'pathward-auth', path, {
            'expected_revision': revision, 'definition': definition,
        }, identity=manager, method='PUT'))['revision']

    def endpoints():
        slices = json.loads(lab.k('get', 'endpointslices', '-l', 'kubernetes.io/service-name=control', '-o', 'json'))
        return {e['targetRef']['uid'] for s in slices['items'] for e in (s['endpoints'] or [])
                if e['conditions']['ready']}

    def route(cut):
        lab.k('patch', 'service/control', '--type=merge', '-p', json.dumps({
            'spec': {'selector': {'wi11-stream-partition': 'isolated' if cut else None}}}))

    replicas = {lab.pod(r)['metadata']['uid'] for r in ('a', 'b')}
    if endpoints() != replicas:
        raise RuntimeError('expected both Auth endpoints before partition')
    cmd = ['kubectl', '-n', lab.ns, 'exec', 'deploy/payments-api', '-c', 'consumer', '--', 'env',
           'WI11_STREAM=payments-api', 'probe', '-test.run=^TestDeployedStream$', '-test.timeout=100s']
    with subprocess.Popen(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as probe:
        def receive(expected):
            line = probe.stdout.readline().strip()
            if line != expected:
                raise RuntimeError(f'expected {expected}: {line} {probe.stdout.read()}')

        receive('stream-ready')
        cut = time.monotonic()
        route(True)
        try:
            receive('stream-lost')
            elapsed = time.monotonic() - cut
            if elapsed > 30 or endpoints():
                raise RuntimeError(f'watch loss outside confirmed partition or 30s bound: {elapsed:.3f}s')
            receive('fresh-credentials-withheld')
            narrowed = replace(stored['revision'], ['ledger'])
        finally:
            route(False)
        output, _ = probe.communicate(timeout=55)
        if probe.returncode or 'PASS' not in output.splitlines():
            raise RuntimeError(f'same-client reauthorization failed: {output}')
    if endpoints() != replicas:
        raise RuntimeError('did not recover both original Auth endpoints')
    restored = replace(narrowed, original)
    exercise_apps(lab)
    return {'loss_seconds_from_route_withdrawal': round(elapsed, 3), 'bound_seconds': 30,
            'payments_definition_revisions': [stored['revision'], narrowed, restored],
            'auth_pod_uids': sorted(replicas), 'withdrawn_audience': 'other', 'permitted_audience': 'ledger'}
