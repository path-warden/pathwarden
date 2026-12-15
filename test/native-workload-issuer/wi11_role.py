"""Isolate an explicit role deny from recipient, audience, signer and transport failures."""
import json
import re
import time

from workload_apps import exercise_apps
from workload_issue import PaymentsIssuer, journal


def run(lab, access, sql, context):
    issuer = PaymentsIssuer(lab, context)
    manager = access.device['wi11-manager']
    path = '/auth/v1/workload/identities/payments-api'
    stored = json.loads(access.success(lab.a, 'pathward-auth', path, identity=manager))
    definition = stored['definition']
    labels = definition['metadata']['labels']
    if stored['revision'] != context['revisions']['payments-api'] or labels != {'team': 'payments-api'}:
        raise RuntimeError('unexpected initial payments definition')

    def update(revision):
        return json.loads(access.success(context['b'], 'pathward-auth', path,
                          {'expected_revision': revision, 'definition': definition},
                          identity=manager, method='PUT'))['revision']

    def probe(deny):
        events = {}
        for replica, port in [('a', lab.a), ('b', context['b'])]:
            for purpose, profile in issuer.profiles.items():
                op, payload = issuer.request(profile)
                status, body = issuer.issue(port, payload)
                counts = journal(sql, op)
                case = replica+':'+purpose
                if not deny:
                    if status != 200 or counts != (1, 1):
                        raise RuntimeError(f'{case}: permitted request HTTP {status}, event/result counts {counts}')
                    credential, = json.loads(body)['credentials']
                    if credential['spiffe_id'] != 'spiffe://wi11.test/payments-api' or not credential['credential']:
                        raise RuntimeError(f'{case}: wrong positive-control credential')
                    continue
                match = re.fullmatch(rb'access denied: workload identity not available \(([0-9a-f-]{36})\)', body)
                if status != 403 or counts != (0, 0) or not match:
                    raise RuntimeError(f'{case}: expected opaque HTTP 403 without release; HTTP {status}, counts {counts}')
                event = match[1].decode('ascii')
                accepted = sql("""WITH events AS MATERIALIZED (SELECT convert_from(value,'UTF8')::jsonb AS e
                    FROM kv WHERE key LIKE '/audit/events/%') SELECT count(*) FROM events WHERE
                    e->>'type'='workload.issue_denied' AND e->>'event_id'=:'id'
                    AND e->'fields'->>'issuer_fingerprint'=:'fp';""",
                    '-v', 'id='+event, '-v', 'fp='+issuer.fingerprint)
                if accepted != '1' or event in events.values():
                    raise RuntimeError(f'{case}: missing or reused denial audit event')
                events[case] = event
        return events

    started = time.monotonic()
    probe(False)
    # The delegated role already denies issue (not read) for this label. Only its match changes.
    labels['issuance'] = 'blocked'
    blocked = update(stored['revision'])
    try:
        denied = probe(True)
        ledger = lab.k('exec', 'deploy/ledger', '-c', 'consumer', '--', 'env', 'WI11_PEER_MODE=fresh-credentials',
                       'probe', '-test.run=^TestDeployedPeer$')
        if 'PASS' not in ledger.splitlines() or 'public-key-sha256=' not in ledger:
            raise RuntimeError('unaffected ledger failed its X.509/JWT control')
    finally:
        del labels['issuance']
        restored = update(blocked)
    probe(False)
    exercise_apps(lab)
    return {'payments_revisions': [stored['revision'], blocked, restored], 'denial_events': denied,
            'elapsed_seconds': round(time.monotonic()-started, 3)}
