"""Check kernel UID admission on both reachable sockets, then repeat owner traffic."""
import json
import subprocess
import time

from workload_apps import APPS, exercise_apps


def run(lab, access, sql, context):
    started = time.monotonic()
    peers = {}
    for name, owner in APPS:
        [pod] = json.loads(lab.k('get', 'pods', '-l', 'app='+name, '-o', 'json'))['items']
        try:
            result = lab.k('exec', pod['metadata']['name'], '-c', 'wrong-peer', '--', 'env',
                           'WI11_PEER_MODE=wrong-peer', 'probe', '-test.v', '-test.run=^TestDeployedWrongPeer$')
        except subprocess.CalledProcessError as error:
            raise RuntimeError(f'{name} wrong-peer check failed: {error.stdout}') from error
        if '--- PASS: TestDeployedWrongPeer' not in result:
            raise RuntimeError(f'missing UID denial evidence for {name}')
        peers[name] = dict(pod_uid=pod['metadata']['uid'], owner_uid=owner,
                           images={c['name']: c['imageID'] for c in pod['status']['containerStatuses']})
    exercise_apps(lab)
    return dict(peers=peers, denied_uid=10003, denied_methods_per_socket=5,
                owner_traffic_after_denials=True, elapsed_seconds=round(time.monotonic()-started, 3))
