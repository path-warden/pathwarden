"""Install two application-owned deployments using the shipped workload-sidecar patch."""
import json
from pathlib import Path
from string import Template
import subprocess
import time


def restart_apps(lab):
    """Restart both peers and wait until each Service routes to its new Pod."""
    for name, _ in APPS:
        pods = json.loads(lab.k('get', 'pods', '-l', 'app='+name, '-o', 'json'))['items']
        if len(pods) != 1:
            raise RuntimeError(f'{name}: expected one application pod before restart')
        previous = pods[0]['metadata']['uid']
        lab.k('rollout', 'restart', 'deploy/'+name)
        lab.k('rollout', 'status', 'deploy/'+name, '--timeout=100s', timeout=105)
        # Rollout completion does not wait for the old Pod's termination grace
        # period. Start the EndpointSlice propagation deadline after its removal.
        lab.k('wait', '--for=delete', 'pod/'+pods[0]['metadata']['name'],
              '--timeout=90s', timeout=95)
        pods = json.loads(lab.k('get', 'pods', '-l', 'app='+name, '-o', 'json'))['items']
        ready = [p for p in pods if not p['metadata'].get('deletionTimestamp')
                 and p.get('status', {}).get('containerStatuses')
                 and all(c.get('ready') for c in p['status']['containerStatuses'])]
        if len(ready) != 1 or ready[0]['metadata']['uid'] == previous:
            raise RuntimeError(f'{name}: restart did not produce one fresh ready Pod')
        pod_uid = ready[0]['metadata']['uid']
        deadline = time.monotonic() + 30
        last_endpoints = []
        while time.monotonic() < deadline:
            slices = json.loads(lab.k('get', 'endpointslices',
                                       '-l', 'kubernetes.io/service-name='+name, '-o', 'json'))['items']
            endpoints = [endpoint for sl in slices for endpoint in sl.get('endpoints', [])]
            last_endpoints = [
                {'uid': endpoint.get('targetRef', {}).get('uid'),
                 'conditions': endpoint.get('conditions', {})}
                for endpoint in endpoints
            ]
            routed = [endpoint for endpoint in endpoints
                      if endpoint.get('targetRef', {}).get('uid') == pod_uid
                      and endpoint.get('conditions', {}).get('ready') is True
                      and endpoint.get('conditions', {}).get('serving', True) is True
                      and endpoint.get('conditions', {}).get('terminating', False) is not True]
            if len(endpoints) == 1 and len(routed) == 1:
                break
            time.sleep(.2)
        else:
            raise RuntimeError(f'{name}: Service did not route only to fresh ready Pod '
                               f'{pod_uid}; endpoints={json.dumps(last_endpoints, sort_keys=True)}')

CHART = Path(__file__).resolve().parents[2] / 'deploy/helm/pathwarden-connector'
APPS = [('payments-api', 10001), ('ledger', 10002)]


def provision_manager(access, *, edit_payments=False):
    rules = [{'resources': ['workload_identity'], 'actions': ['create', 'read'], 'labels': {'team': name}}
             for name, _ in APPS]
    if edit_payments:
        rules.append({'resources': ['workload_identity'], 'actions': ['write'], 'labels': {'team': 'payments-api'}})
    access.manage('/admin/v1/roles', {'name': 'definition-manager', 'allow': rules})
    access.enroll('wi11-manager', roles=('admin', 'definition-manager'))


def deploy_apps(lab, access, connector, probe, *, expiry=False, wrong_peer=False):
    lab.k('create', 'configmap', 'native-ca', '--from-file=ca.pem=' + str(lab.ca))
    template = Template((CHART / 'examples/workload-sidecar-patch.yaml').read_text())
    revisions = {}
    for name, uid in APPS:
        audiences = ['ledger', 'other'] if name == 'payments-api' else ['ledger']
        definition = {'kind': 'workload_identity', 'version': 'v1', 'metadata': {'name': name, 'labels': {'team': name}},
                      'spec': {'spiffe_id': 'spiffe://wi11.test/' + name, 'recipient': {
                          'kubernetes': {'issuer_profile': name, 'namespace': lab.ns, 'service_account': name},
                          'unix_uid': uid}, 'x509': {'max_ttl': '15m'}, 'jwt': {'max_ttl': '5m', 'audiences': audiences}}}
        if expiry and name == 'payments-api':
            # Distinct real deadlines let ledger observe JWT expiry while X.509 is still valid.
            definition['spec']['jwt']['max_ttl'] = '25s'
            definition['spec']['x509']['max_ttl'] = '45s'
        result = access.success(lab.a, 'pathward-auth', '/auth/v1/workload/identities', definition,
                                identity=access.device['wi11-manager'])
        revisions[name] = json.loads(result)['revision']
        config = name + '-config'
        values = dict(enabled=True, proxyAddr=lab.host + ':443', caConfigMap='native-ca', configMap=config,
                      serviceAccount=name, binding=name, trustDomain='wi11.test', delegatedRole=name+'-issuer',
                      peerUID=uid, peerQueryName=name, validateAudiences=audiences)
        subprocess.run(['helm', '-n', lab.ns, 'install', name, CHART, '-f', '-'], check=True,
                       input=json.dumps({'workloadSidecar': values}), text=True, stdout=subprocess.DEVNULL)
        patch = template.substitute(CONNECTOR_IMAGE=connector, WORKLOAD_SERVICE_ACCOUNT=name,
                                    WORKLOAD_CONFIGMAP=config, CA_CONFIGMAP='native-ca', PEER_UID=uid)
        pod = {'metadata': {'labels': {'app': name}}, 'spec': {'containers': [{'name': 'consumer', 'image': probe,
               'command': ['probe', '-test.run=^TestDeployedPeer$', '-test.timeout=30m'],
               'env': [{'name': 'WI11_APP', 'value': name}, {'name': 'WI11_PEER_MODE', 'value': 'serve'}],
               'readinessProbe': {'tcpSocket': {'port': 9443}, 'periodSeconds': 1}}]}}
        deployment = {'apiVersion': 'apps/v1', 'kind': 'Deployment', 'metadata': {'name': name},
                      'spec': {'selector': {'matchLabels': {'app': name}}, 'template': pod}}
        patched = lab.k('patch', '--local', '-f', '-', '--type=strategic', '-p', patch, '-o', 'json',
                        input=json.dumps(deployment))
        manifest = json.loads(patched)
        if wrong_peer:
            # Give the test peer exactly the consumer's socket mount and Pod fsGroup,
            # not the connector's credentials. Only its Linux UID is unlisted.
            containers = manifest['spec']['template']['spec']['containers']
            consumer = next(c for c in containers if c['name'] == 'consumer')
            containers.append({'name': 'wrong-peer', 'image': probe, 'command': ['sleep', '1800'],
                               'env': consumer['env'], 'volumeMounts': consumer['volumeMounts'],
                               'securityContext': {**consumer['securityContext'], 'runAsUser': 10003}})
        lab.manifest(manifest)
        lab.k('expose', 'deploy', name, '--port=9443')
    for name, _ in APPS:
        lab.k('rollout', 'status', 'deploy/'+name, '--timeout=90s', timeout=95)
    return revisions


def exercise_apps(lab):
    for name, _ in APPS:
        try:
            output = lab.k('exec', 'deploy/'+name, '-c', 'consumer', '--', 'env', 'WI11_PEER_MODE=call',
                           'probe', '-test.v', '-test.run=^TestDeployedPeer$', '-test.timeout=50s')
        except subprocess.CalledProcessError as error:
            # The probe emits only test names, status codes and transport errors.
            raise RuntimeError(f'{name} peer traffic failed: {error.stdout}') from error
        if '--- PASS: TestDeployedPeer' not in output:
            raise RuntimeError('missing application traffic proof for '+name)
