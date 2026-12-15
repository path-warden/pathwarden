"""Check a running client's refresh across a committed subject lock, without disrupting Auth."""
import json
import subprocess


def run(lab, access, sql, context):
    target = 'payments-api'
    reason = 'WI11 post-lock refresh'
    path = '/admin/v1/locks'

    def auth_state():
        pods = [lab.pod(r) for r in ('a', 'b')]
        return [(p['metadata']['uid'], [c['restartCount'] for c in p['status']['containerStatuses']]) for p in pods]

    ledger_cmd = ['kubectl', '-n', lab.ns, 'exec', 'deploy/ledger', '-c', 'consumer', '--', 'env',
                  'WI11_PEER_MODE=lock-control', 'probe', '-test.run=^TestDeployedLockControl$', '-test.timeout=15s']
    subprocess.run(ledger_cmd, check=True, timeout=20)
    auth = auth_state()
    proc_cmd = ['kubectl', '-n', lab.ns, 'exec', '-i', 'deploy/'+target, '-c', 'consumer', '--', 'env',
                'WI11_PEER_MODE=lock', 'probe', '-test.run=^TestDeployedLockedRefresh$', '-test.timeout=60s']
    with subprocess.Popen(proc_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True) as probe:
        try:
            for line in probe.stdout:
                if line.strip() == 'payments-ready':
                    break
            else:
                raise RuntimeError('payments client did not obtain both pre-lock credentials')
            access.manage(path, dict(target=target, reason=reason))
            for port in (lab.a, context['b']):
                locks = json.loads(access.success(port, 'http/1.1', path, admin=True))
                if not any(row['target'] == target and row['reason'] == reason for row in locks):
                    raise RuntimeError('subject lock not visible on both replicas')
            out, _ = probe.communicate('locked\n', timeout=45)
            if probe.returncode or 'PASS' not in out.splitlines():
                raise RuntimeError('payments refresh probe failed: '+out)
        finally:
            if probe.poll() is None:
                probe.kill()  # Local kubectl process, not the pod.

    control = subprocess.run(ledger_cmd, capture_output=True, text=True, timeout=20)

    # Use the ordered PostgreSQL change log, not timestamps or a before/after count of expiring rows.
    # If a result disappeared before we could attribute it, or the lock rolled out of history, fail closed.
    row = sql("""WITH cutoff AS (SELECT sequence FROM backend_changes WHERE key='/locks/payments-api' AND NOT deleted),
        releases AS MATERIALIZED (SELECT b.sequence,convert_from(k.value,'UTF8')::jsonb->'checks' AS guards
          FROM backend_changes b LEFT JOIN kv k ON (k.key,k.revision)=(b.key,b.revision)
          WHERE b.key LIKE '/workload/issuer/results/%' AND NOT b.deleted),
        counts AS (SELECT c.sequence,
          count(*) FILTER (WHERE r.sequence<c.sequence AND r.guards @> '[{"Absent":{"key":"/locks/payments-api"}}]') AS before,
          count(*) FILTER (WHERE r.sequence>c.sequence AND r.guards @> '[{"Absent":{"key":"/locks/payments-api"}}]') AS forbidden,
          count(*) FILTER (WHERE r.sequence>c.sequence AND r.guards @> '[{"Absent":{"key":"/locks/ledger"}}]') AS ledger,
          count(*) FILTER (WHERE r.sequence>c.sequence AND NOT COALESCE(r.guards @> '[{"Absent":{"key":"/locks/ledger"}}]',false)) AS other
          FROM cutoff c CROSS JOIN releases r GROUP BY c.sequence)
        SELECT row_to_json(counts) FROM counts;""")
    counts = json.loads(row)
    result = dict(lock=target, auth_pods_and_restarts=auth, releases=counts,
                  payments=dict(line.split('=', 1) for line in out.splitlines() if '=' in line))
    if auth_state() != auth:
        raise RuntimeError('Auth restarted during qualification')
    if (counts['before'] < 2 or counts['forbidden'] or counts['ledger'] < 2 or counts['other']
            or control.returncode or 'PASS' not in control.stdout.splitlines()):
        raise RuntimeError(f'post-lock qualification failed: {result}; ledger: {control.stdout.strip()}')
    return result
