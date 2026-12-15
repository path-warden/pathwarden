#!/usr/bin/env python3
"""Qualify two distinct Kubernetes recipients and audited enrollment replay on two Auth replicas."""
import argparse
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

TOOLS = Path(__file__).resolve().parents[2] / 'deploy/scripts/tests'
sys.path.insert(0, str(TOOLS))
from ha_access import Access
from workload_apps import deploy_apps, exercise_apps, provision_manager
from workload_issue import WorkloadIssuer

spec = importlib.util.spec_from_file_location('cluster_ha', TOOLS / 'cluster-ha-install.py')
cluster = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cluster)
AUD = 'pathwarden-workload-enroll-v1'


def recipient(lab, name, uid, service_account=None):
    if service_account is None:
        service_account = name
        lab.k('create', 'sa', service_account)
    lab.manifest({'apiVersion': 'v1', 'kind': 'Pod', 'metadata': {'name': name}, 'spec': {
        'serviceAccountName': service_account, 'automountServiceAccountToken': False,
        'securityContext': {'runAsNonRoot': True, 'runAsUser': uid, 'runAsGroup': uid, 'fsGroup': uid},
        'containers': [{'name': 'enrollment-probe', 'image': lab.server_image, 'command': ['sleep', '1800'],
                        'volumeMounts': [{'name': 'proof', 'mountPath': '/proof', 'readOnly': True}]}],
        'volumes': [{'name': 'proof', 'projected': {'defaultMode': 0o440, 'sources': [
            {'serviceAccountToken': {'path': 'join', 'audience': AUD, 'expirationSeconds': 600}},
            {'serviceAccountToken': {'path': 'issue', 'audience': 'pathwarden-workload-issue-v1',
                                     'expirationSeconds': 600}}]}}]}})
    lab.k('wait', '--for=condition=Ready', 'pod/' + name, '--timeout=45s')
    key = lab.work / (name + '.key')
    csr = subprocess.check_output(['openssl', 'req', '-new', '-newkey', 'ML-DSA-87', '-noenc', '-subj', '/', '-keyout', key], text=True, stderr=subprocess.DEVNULL)
    uid_sa = lab.k('get', 'sa', service_account, '-o', 'jsonpath={.metadata.uid}')
    proof = lab.k('exec', name, '--', 'cat', '/proof/join').strip()
    return uid_sa, {'binding': service_account, 'operation_id': str(uuid.uuid4()), 'assertion_jwt': proof, 'csr_pem': csr}


def qualify(args, work, stack):
    lab = cluster.Lab(args, work, stack)
    lab.prepare(client_bridge=False, workload_trust_domain='wi11.test')
    payments_uid, payments = recipient(lab, 'payments-api', 10001)
    ledger_uid, ledger = recipient(lab, 'ledger', 10002)
    if payments_uid == ledger_uid:
        raise RuntimeError('application ServiceAccounts not distinct')
    jwks = work / 'jwks.json'
    jwks.write_text(lab.k('get', '--raw', '/openid/v1/jwks'))
    lab.k('create', 'configmap', 'jwks', '--from-file=jwks.json=' + str(jwks))
    issuer = json.loads(lab.k('get', '--raw', '/.well-known/openid-configuration'))['issuer']
    profiles = [dict(name=name, revision='1', namespace=lab.ns, serviceAccount=name,
                     serviceAccountUID=uid, bot=name, role=name+'-issuer')
                for name, uid in [('payments-api', payments_uid), ('ledger', ledger_uid)]]
    profile = dict(issuer=issuer, existingConfigMap='jwks', profiles=profiles, maxFreshnessSecs=600)
    values = work / 'workload.json'
    initial_issuer = {'trustDomain': 'wi11.test'}
    if args.lane != 'fresh-default':
        initial_issuer['kubernetes'] = profile
        values.write_text(json.dumps({'workloadIssuer': initial_issuer}))
        cluster.run('helm', '-n', lab.ns, 'upgrade', 'control',
                    TOOLS.parent.parent / 'helm/pathwarden-cluster',
                    '--reuse-values', '-f', values, '--wait',
                    '--timeout=120s', timeout=125)
    else:
        values.write_text(json.dumps({'workloadIssuer': initial_issuer}))
    a, b = [lab.pod(r) for r in ('a', 'b')]
    lab.a, port_b = [lab.forward(p['metadata']['name'], 8443) for p in (a, b)]
    access = Access(lab)
    access.login_admin(lab.a)

    def enroll(port, payload):
        code, raw = access.request(port, 'pathward-auth', '/auth/v1/workload/enroll', payload)
        if code != 200 and (b'-----BEGIN CERTIFICATE-----' in raw or b'"cert_pem"' in raw):
            raise RuntimeError(f'credential material present in HTTP {code} enrollment error')
        return code, json.loads(raw) if code == 200 else None
    if args.lane == 'fresh-default':
        for port in (lab.a, port_b):
            for payload in (payments, ledger):
                code, body = enroll(port, payload)
                if code != 403 or body is not None:
                    raise RuntimeError(f'fresh default granted an unprovisioned workload: HTTP {code}')
        values.write_text(json.dumps({'workloadIssuer': {
            'trustDomain': 'wi11.test', 'kubernetes': profile}}))
        cluster.run('helm', '-n', lab.ns, 'upgrade', 'control',
                    TOOLS.parent.parent / 'helm/pathwarden-cluster',
                    '--reuse-values', '-f', values, '--wait',
                    '--timeout=120s', timeout=125)
        a, b = [lab.pod(r) for r in ('a', 'b')]
        lab.a, port_b = [lab.forward(p['metadata']['name'], 8443) for p in (a, b)]
    for p in profiles:
        role = {'name': p['role'], 'allow': [
            {'resources': ['workload_identity'], 'actions': ['read', 'issue'],
             'labels': {'team': p['name']}}]}
        if args.lane in ('role', 'policy') and p['name'] == 'payments-api':
            role['deny'] = [{'resources': ['workload_identity'], 'actions': ['issue'],
                             'labels': {'issuance': 'blocked'}}]
        access.manage('/admin/v1/roles', role)
    # Enrollment records the RBAC authority revision. Finish policy changes before testing replay.
    provision_manager(access, edit_payments=args.lane in ('stream', 'role', 'policy'))
    if args.lane == 'fresh-default':
        published = json.loads(access.success(lab.a, 'pathward-auth',
                                              '/auth/v1/workload/bundles/wi11.test',
                                              identity=access.device['wi11-manager']))
        replica_bundle = json.loads(access.success(port_b, 'pathward-auth',
                                                    '/auth/v1/workload/bundles/wi11.test',
                                                    identity=access.device['wi11-manager']))
        if published != replica_bundle:
            raise RuntimeError('fresh replicas disagreed on pinned workload bundle')
        if {key.get('use') for key in published.get('keys', [])} != {'x509-svid', 'jwt-svid'}:
            raise RuntimeError('fresh bundle did not publish both workload signing purposes')

    def sql(statement, *variables):
        return lab.k('exec', '-i', 'pg', '--', 'psql', '-XAtq', '-U', 'postgres', '-v', 'ON_ERROR_STOP=1',
                     *variables, input=statement).strip()

    def fresh_issuer(name, pod):
        _, payload = recipient(lab, pod, 10001 if name == 'payments-api' else 10002,
                               service_account=name)
        code, enrollment = enroll(lab.a, payload)
        if code != 200 or not enrollment.get('cert_pem') or not enrollment.get('instance_id'):
            raise RuntimeError(f'{pod}: fresh {name} enrollment HTTP {code}')
        return WorkloadIssuer(lab, {}, name, accepted=enrollment, workload=payload, pod=pod)

    code, accepted = enroll(lab.a, payments)
    if code != 200 or not accepted.get('cert_pem') or not accepted.get('instance_id'):
        raise RuntimeError(f'configured binding failed positive control: HTTP {code}')
    if args.lane == 'fresh-default':
        code, second = enroll(port_b, ledger)
        if code != 200 or second['instance_id'] == accepted['instance_id']:
            raise RuntimeError(f'independent reviewed workload failed enrollment: HTTP {code}')
        _, unbound = recipient(lab, 'unprovisioned', 10003)
        for port in (lab.a, port_b):
            if enroll(port, unbound)[0] != 403:
                raise RuntimeError('an unprovisioned workload gained authority after provisioning')
        revisions = deploy_apps(lab, access, args.connector, args.probe)
        exercise_apps(lab)
        print(json.dumps({'lane': 'fresh-default', 'domain': 'wi11.test',
                          'auth_images': [p['status']['containerStatuses'][0]['imageID'] for p in (a, b)],
                          'denied_before_provisioning': True, 'unbound_after_provisioning_http': 403,
                          'definition_revisions': revisions, 'published_purposes': ['x509-svid', 'jwt-svid'],
                          'authorized_exchange': 'verified'}, sort_keys=True))
        return 0
    _, audit_probe = recipient(lab, 'audit-probe', 10001, service_account='payments-api')
    # Fail the actual durable publication. A prepared intent or provisional
    # state must not be confused with an accepted event or a returned credential.
    count_sql = """WITH events AS MATERIALIZED (
        SELECT convert_from(value,'UTF8')::jsonb AS e FROM kv WHERE key LIKE '/audit/events/%')
        SELECT count(*) FROM events WHERE e->>'type'='workload.bot.claim';"""
    if sql(count_sql) != '1':
        raise RuntimeError('missing positive-control accepted claim')
    sql("""CREATE FUNCTION wi11_refuse_publication() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN RAISE EXCEPTION 'WI11 audit publication unavailable'; END $$;
           CREATE TRIGGER wi11_audit BEFORE INSERT OR UPDATE ON kv FOR EACH ROW
           WHEN (NEW.key LIKE '/audit/events/%') EXECUTE FUNCTION wi11_refuse_publication();""")
    try:
        code, _ = enroll(lab.a, audit_probe)
        if not 500 <= code < 600 or sql(count_sql) != '1':
            raise RuntimeError(f'audit failure did not withhold publication: HTTP {code}')
    finally:
        sql("DROP TRIGGER wi11_audit ON kv; DROP FUNCTION wi11_refuse_publication();")

    # A retry in the same second can hide dependence on the time of the first request.
    time.sleep(1.1)
    code, _ = enroll(port_b, {**audit_probe, 'csr_pem': payments['csr_pem']})
    if code not in (403, 409) or sql(count_sql) != '1':
        raise RuntimeError(f'changed CSR consumed interrupted claim: HTTP {code}')
    code, recovered = enroll(port_b, audit_probe)
    if code != 200 or not recovered.get('cert_pem') or sql(count_sql) != '2':
        raise RuntimeError(f'exact cross-replica retry after audit restoration: HTTP {code}')
    code, again = enroll(lab.a, audit_probe)
    if code != 200 or recovered != again or sql(count_sql) != '2':
        raise RuntimeError('retry produced a different result or a duplicate claim')
    denied = {}
    for name, port in [('a', lab.a), ('b', port_b)]:
        for request, target in [(ledger, 'payments-api'), (payments, 'ledger')]:
            code, _ = enroll(port, {**request, 'binding': target})
            if code != 403:
                raise RuntimeError(f'{name}: cross-binding enrollment returned HTTP {code}')
            denied[name + ':' + target] = code
    code, second = enroll(port_b, ledger)
    if code != 200 or second['instance_id'] == accepted['instance_id'] or sql(count_sql) != '3':
        raise RuntimeError(f'ledger did not independently enroll: HTTP {code}')
    revisions = deploy_apps(lab, access, args.connector, args.probe,
                            expiry=args.lane == 'expiry', wrong_peer=args.lane == 'peer')
    exercise_apps(lab)
    if args.lane != 'bindings':
        # Each lane gets its own namespace, PostgreSQL and issuer keys.
        module = importlib.import_module('wi11_' + args.lane)
        result = module.run(lab, access, sql, {
            'b': port_b, 'payments': payments, 'ledger': ledger,
            'accepted': accepted, 'ledger_accepted': second,
            'revisions': revisions, 'fresh_issuer': fresh_issuer,
            'auth_pods': {'a': a['metadata']['name'], 'b': b['metadata']['name']},
        })
        print(json.dumps({'lane': args.lane, 'auth_images': [
            p['status']['containerStatuses'][0]['imageID'] for p in (a, b)],
            'definition_revisions': revisions, 'result': result}, sort_keys=True), flush=True)
        return 0
    lab.scale('a', 0)
    lab.k('wait', '--for=delete', 'pod/' + a['metadata']['name'], '--timeout=75s', timeout=80)
    code, replay = enroll(port_b, payments)
    if code != 200 or any(replay[k] != accepted[k] for k in ['cert_pem', 'instance_id', 'generation']):
        raise RuntimeError(f'survivor failed exact enrollment replay: HTTP {code}')
    claim = sql("""WITH events AS MATERIALIZED (
                     SELECT convert_from(value,'UTF8')::jsonb AS e FROM kv WHERE key LIKE '/audit/events/%')
                   SELECT e->>'operation_id' FROM events WHERE e->>'type'='workload.bot.claim'
                     AND e->'fields'->>'instance'=:'instance';""", '-v', 'instance=' + replay['instance_id'])
    if not claim.startswith('wi-enroll:') or len(claim.splitlines()) != 1:
        raise RuntimeError('expected exactly one durable accepted enrollment claim')
    exercise_apps(lab)
    old = lab.k('get', 'pod', '-l', 'app=payments-api', '-o', 'jsonpath={.items[0].metadata.uid}')
    lab.k('delete', 'pod', '-l', 'app=payments-api', '--wait=true')
    lab.k('rollout', 'status', 'deploy/payments-api', '--timeout=90s', timeout=95)
    new = lab.k('get', 'pod', '-l', 'app=payments-api', '-o', 'jsonpath={.items[0].metadata.uid}')
    if not new or new == old:
        raise RuntimeError('fresh recipient pod did not replace its predecessor')
    exercise_apps(lab)
    print(json.dumps({'binding_revisions': {p['name']: p['revision'] for p in profiles},
                      'definition_revisions': revisions, 'operation_id': payments['operation_id'],
                      'accepted_claim': claim, 'audit_publication_failure_withheld': True,
                      'audit_probe_exact_retry_after_outage_http': 200, 'audit_probe_claims': 1,
                      'auth_pod_uids': [p['metadata']['uid'] for p in (a, b)],
                      'image_ids': [p['status']['containerStatuses'][0]['imageID'] for p in (a, b)],
                      'payments_pod_uids': [old, new],
                      'enrollment_survived_pod_loss': True, 'cross_binding_denials': denied,
                      'direct_peer_exchange': 'verified before and after pod loss'}, sort_keys=True))
    return 0


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('server', 'connector', 'probe', 'python'):
        parser.add_argument('--' + key, required=True)
    parser.add_argument('--postgres', default='postgres:16-alpine')
    parser.add_argument('--lane', choices=('bindings', 'fresh-default', 'crash', 'rotate', 'restore', 'stream', 'expiry', 'replace', 'foreign', 'peer', 'lock', 'role', 'policy'), default='bindings')
    args = parser.parse_args()
    args.relay = None  # No relay is installed for direct workload qualification.
    if not Path(os.environ.get('KUBECONFIG', '')).is_file():
        parser.error('set KUBECONFIG to an explicit disposable cluster')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='wi11-bindings-') as directory, contextlib.ExitStack() as stack:
        sys.exit(qualify(args, Path(directory), stack))
