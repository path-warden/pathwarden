"""Qualify sequential policy enforcement on both deployed Auth replicas."""
import base64
import copy
import datetime
import json
import re
import subprocess
import time

from policy_diagnostics import failure_diagnostic
from workload_issue import PaymentsIssuer, WorkloadIssuer, journal
def credential_matches(body, purpose, expected):
    credentials = json.loads(body).get('credentials', [])
    if len(credentials) != 1 or credentials[0].get('spiffe_id') != expected:
        return False
    material = credentials[0].get('credential', '')
    if purpose == 'x509':
        san = subprocess.run(['openssl', 'x509', '-noout', '-ext', 'subjectAltName'],
                             input=material, text=True, capture_output=True)
        return san.returncode == 0 and san.stdout.splitlines()[-1].strip() == 'URI:' + expected
    parts = material.split('.')
    if len(parts) != 3 or not all(parts):
        return False
    claims = json.loads(base64.urlsafe_b64decode(parts[1] + '=' * (-len(parts[1]) % 4)))
    return claims.get('sub') == expected

def run(lab, access, sql, context):
    manager = access.device['wi11-manager']
    path = '/auth/v1/workload/identities/payments-api'
    definition_key = '/workload/identities/payments-api'
    role_key = '/roles/payments-api-issuer'
    payments = PaymentsIssuer(lab, context)
    ledger = WorkloadIssuer(lab, context, 'ledger', accepted=context['ledger_accepted'],
                            workload=context['ledger'])
    definition = json.loads(access.success(lab.a, 'pathward-auth', path, identity=manager))
    if definition['revision'] != context['revisions']['payments-api']:
        raise RuntimeError('unexpected initial payments definition revision')
    original_labels = copy.deepcopy(definition['definition']['metadata']['labels'])
    records = []

    def revision(key):
        return sql("SELECT revision FROM kv WHERE key=:'policy';", '-v', 'policy='+key)

    def observe(key, expected, deny=None):
        if revision(key) != str(expected):
            raise RuntimeError(f'{key}: revision changed before replica observation')
        for replica, port in [('a', lab.a), ('b', context['b'])]:
            if key == definition_key:
                value = json.loads(access.success(port, 'pathward-auth', path, identity=manager))
                if str(value['revision']) != str(expected):
                    raise RuntimeError(f'{key}: replica {replica} did not observe revision {expected}')
            else:
                value = json.loads(access.success(port, 'http/1.1',
                                                  '/admin/v1/roles/payments-api-issuer', admin=True))
                expected_deny = ({'resources': ['workload_identity'], 'actions': ['issue'],
                                  'labels': {'team': 'payments-api'}} if deny else
                                 {'resources': ['workload_identity'], 'actions': ['issue'],
                                  'labels': {'issuance': 'blocked'}})
                if value.get('name') != 'payments-api-issuer' or value.get('allow') != [{
                        'resources': ['workload_identity'], 'actions': ['read', 'issue'],
                        'labels': {'team': 'payments-api'}}] or value.get('deny') != [expected_deny]:
                    raise RuntimeError(f'{key}: replica {replica} observed unexpected role payload')
            actual = revision(key)
            if str(actual) != str(expected):
                raise RuntimeError(f'{key}: replica {replica} committed revision {actual}, expected {expected}')

    def edit_definition(labels):
        payload = copy.deepcopy(definition['definition'])
        payload['metadata']['labels'] = labels
        return json.loads(access.success(context['b'], 'pathward-auth', path,
                                         {'expected_revision': definition['revision'], 'definition': payload},
                                         identity=manager, method='PUT'))['revision']

    def edit_role(deny):
        rule = {'resources': ['workload_identity'], 'actions': ['read', 'issue'],
                'labels': {'team': 'payments-api'}}
        payload = {'name': 'payments-api-issuer', 'allow': [rule]}
        if deny:
            payload['deny'] = [{'resources': ['workload_identity'], 'actions': ['issue'],
                                'labels': {'team': 'payments-api'}}]
        else:
            payload['deny'] = [{'resources': ['workload_identity'], 'actions': ['issue'],
                                'labels': {'issuance': 'blocked'}}]
        return json.loads(access.success(lab.a, 'http/1.1', '/admin/v1/roles/payments-api-issuer',
                                         payload, admin=True, method='PUT')).get('revision')

    def control(issuer, replica, port, purpose, phase, expected, allowed, *, stale=False):
        op, request = issuer.request(issuer.profiles[purpose])
        status, body = issuer.issue(port, request)
        counts = journal(sql, op)
        key = '/workload/identities/ledger' if issuer.name == 'ledger' else (
            role_key if phase.startswith('role-') else definition_key)
        diagnostic = None
        if status == 409 or 500 <= status < 600:
            diagnostic = failure_diagnostic(lab, context['auth_pods'][replica], op)
        passed = (status == 200 and counts == (1, 1) and
                  credential_matches(body, purpose, 'spiffe://wi11.test/' + issuer.name)) if allowed else (
                      status == 403 and counts == (0, 0) and
                      re.fullmatch(rb'access denied: workload identity not available \([0-9a-f-]{36}\)', body) is not None)
        if stale:
            passed = (status == 409 and counts == (0, 0) and
                      body == b'already exists: conditional batch check failed: /authority/generation/roles' and
                      diagnostic is not None and diagnostic.get('class') == 'already_exists')
        row = {'phase': phase, 'policy_key': key, 'replica': replica, 'profile': purpose,
               'operation_id': op, 'policy_revision': str(expected), 'http_status': status,
               'release_events': counts[0], 'stored_results': counts[1], 'passed': passed,
               'timestamp': datetime.datetime.now(datetime.timezone.utc).isoformat(),
               'pod_name': context['auth_pods'][replica]}
        if diagnostic is not None:
            row['diagnostic'] = diagnostic
        records.append(row)
        print('WI11_CONTROL ' + json.dumps(row, sort_keys=True), flush=True)
        return op

    def probe_ledger(phase, stale=False):
        for replica, port in [('a', lab.a), ('b', context['b'])]:
            for purpose in ledger.profiles:
                control(ledger, replica, port, purpose, phase, context['revisions']['ledger'],
                        not stale, stale=stale)

    def probe_all(phase, expected, allowed, payments_issuer, *, include_ledger=True):
        for replica, port in [('a', lab.a), ('b', context['b'])]:
            for purpose in ('jwt', 'x509'):
                control(payments_issuer, replica, port, purpose, phase, expected, allowed)
        if include_ledger:
            probe_ledger(phase + '-ledger')

    started = time.monotonic()
    for case in ('definition', 'role'):
        key = definition_key if case == 'definition' else role_key
        before = revision(key)
        probe_all(case + '-allowed-before', before, True, payments)
        if case == 'definition':
            blocked_labels = copy.deepcopy(original_labels)
            blocked_labels['issuance'] = 'blocked'
            changed = edit_definition(blocked_labels)
            observe(key, changed)
            definition = json.loads(access.success(lab.a, 'pathward-auth', path, identity=manager))
        else:
            changed = edit_role(True) or revision(key)
            if str(changed) == str(before):
                raise RuntimeError('role edit did not advance committed revision')
            observe(key, changed, True)
        if str(changed) == str(before):
            raise RuntimeError(f'{case}: edit did not advance committed revision')
        if case == 'role':
            payments = context['fresh_issuer']('payments-api', 'payments-policy-denied')
            probe_all(case + '-denied-after', changed, False, payments, include_ledger=False)
            probe_ledger(case + '-stale-after', stale=True)
            ledger = context['fresh_issuer']('ledger', 'ledger-policy-denied')
            probe_ledger(case + '-fresh-after')
        else:
            probe_all(case + '-denied-after', changed, False, payments)
        if case == 'definition':
            restored = edit_definition(original_labels)
            observe(key, restored)
        else:
            restored = edit_role(False) or revision(key)
            if str(restored) == str(changed):
                raise RuntimeError('role restore did not advance committed revision')
            observe(key, restored, False)
            payments = context['fresh_issuer']('payments-api', 'payments-policy-recovery')
            probe_ledger(case + '-stale-restored', stale=True)
            ledger = context['fresh_issuer']('ledger', 'ledger-policy-recovery')
            probe_ledger(case + '-fresh-restored')
        if str(restored) == str(changed):
            raise RuntimeError(f'{case}: restore did not advance committed revision')
        probe_all(case + '-allowed-after', restored, True, payments, include_ledger=case != 'role')
        definition = json.loads(access.success(lab.a, 'pathward-auth', path, identity=manager))
        records.append({'case': case, 'before_revision': before, 'changed_revision': changed,
                        'restored_revision': restored,
                        'timestamp': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                        'pod_name': context['auth_pods']['a']})
    if not all(row.get('passed', True) for row in records):
        raise RuntimeError(json.dumps({'policy_controls': records}, sort_keys=True))
    return {'policy_controls': records, 'elapsed_seconds': round(time.monotonic() - started, 3)}
