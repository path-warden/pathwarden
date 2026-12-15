"""Replace each workload pod without interrupting Auth or its peer's enrollment."""
import json
import re
import time

from workload_apps import APPS, exercise_apps


def run(lab, access, sql, context):
    def auth_replicas():
        result = {}
        for replica in ('a', 'b'):
            pod = lab.pod(replica)
            containers = pod['status']['containerStatuses']
            if not all(c['ready'] for c in containers):
                raise RuntimeError(f'Auth {replica} is not ready')
            result[replica] = (pod['metadata']['uid'], {c['name']: c['restartCount'] for c in containers})
        return result

    def enrollment(app):
        pod, = json.loads(lab.k('get', 'pods', '-l', 'app='+app, '-o', 'json'))['items']
        uid = pod['metadata']['uid']
        sa = lab.k('get', 'sa', app, '-o', 'jsonpath={.metadata.uid}')
        # Return only the identity and its matching committed audit operation, never credential material.
        row = sql("""WITH enrollment AS (
                       SELECT convert_from(value,'UTF8')::jsonb AS r FROM kv
                       WHERE key='/workload/enrollments/' || :'app' || '/' || :'pod'),
                     events AS MATERIALIZED (SELECT convert_from(value,'UTF8')::jsonb AS e
                       FROM kv WHERE key LIKE '/audit/events/%')
                     SELECT jsonb_build_object('instance',r->>'instance_id','generation',r->'generation',
                       'claim',r->>'ca_operation') FROM enrollment
                     WHERE r->>'pod_uid'=:'pod' AND r->>'namespace'=:'ns' AND r->>'binding'=:'app'
                       AND r->>'service_account_uid'=:'sa' AND r->>'service_account'=:'app'
                       AND r->>'bot_name'=:'app' AND r->>'role'=:'app' || '-issuer'
                       AND (SELECT count(*) FROM events WHERE e->>'type'='workload.bot.claim'
                         AND e->>'operation_id'=r->>'ca_operation' AND e->'fields'->>'bot'=:'app'
                         AND e->'fields'->>'instance'=r->>'instance_id')=1;""",
                  '-v', 'app='+app, '-v', 'pod='+uid, '-v', 'ns='+lab.ns, '-v', 'sa='+sa)
        if not row or pod['spec']['serviceAccountName'] != app:
            raise RuntimeError(f'{app}: no matching pod-bound, audited enrollment')
        record = json.loads(row)
        if record['generation'] != 1 or not record['instance'].startswith('wi-') or not record['claim'].startswith('wi-enroll:'):
            raise RuntimeError(f'{app}: not a fresh first-generation enrollment')
        return dict(record, name=pod['metadata']['name'], uid=uid, service_account_uid=sa)

    def public_key(pod):
        out = lab.k('exec', 'pod/'+pod['name'], '-c', 'consumer', '--', 'env', 'WI11_PEER_MODE=fresh-credentials',
                    'probe', '-test.run=^TestDeployedPeer$')
        match = re.search(r'^public-key-sha256=([0-9a-f]{64})$', out, re.M)
        if not match or 'PASS' not in out.splitlines():
            raise RuntimeError('missing freshly issued workload credentials')
        return match[1]

    auth = auth_replicas()
    current = {app: enrollment(app) for app, _ in APPS}
    results = {}
    for app, _ in APPS:
        other, = (name for name in current if name != app)
        old = current[app]
        old_key = public_key(old)
        start = time.monotonic()
        lab.k('scale', 'deploy/'+app, '--replicas=0')
        lab.k('wait', '--for=delete', 'pod/'+old['name'], '--timeout=90s', timeout=95)
        public_key(current[other])  # Fresh X.509 and JWT on the survivor while its peer is absent.
        lab.k('scale', 'deploy/'+app, '--replicas=1')
        lab.k('rollout', 'status', 'deploy/'+app, '--timeout=90s', timeout=95)
        new = enrollment(app)
        new_key = public_key(new)
        if (any(new[k] == old[k] for k in ('uid', 'instance', 'claim')) or new_key == old_key
                or new['service_account_uid'] != old['service_account_uid']):
            raise RuntimeError(f'{app}: replacement inherited identity state or changed ServiceAccount')
        exercise_apps(lab)
        elapsed = round(time.monotonic() - start, 3)
        if enrollment(other) != current[other] or auth_replicas() != auth:
            raise RuntimeError('unrelated workload enrollment or Auth replica changed')
        results[app] = {'old': dict(old, public_key_sha256=old_key), 'new': dict(new, public_key_sha256=new_key),
                        'scale_down_to_verified_traffic_seconds': elapsed}
        current[app] = new
    return {'replacements': results, 'auth_pods_and_restarts': auth}
