#!/usr/bin/env python3
"""Exercise the operator-facing chart contract (Helm 3 and PyYAML)."""
import json
from pathlib import Path
import subprocess
import unittest

import yaml

CHART = Path(__file__).resolve().parents[2] / 'helm/pathwarden-connector'
EXAMPLE = CHART / 'examples/standalone.yaml'
APPS = [dict(name='Web_A', port=9100, roles=['web-reader'], consumerMatchLabels={'client': 'web'}),
        dict(name='Metrics', port=9101, roles=['metrics-reader'], consumerMatchLabels={'client': 'metrics'})]


def render(apps, *args):
    return subprocess.run(['helm', 'template', 'caller', str(CHART), '-f', str(EXAMPLE),
                           '--set-json', 'apps=' + json.dumps(apps), *args], text=True, capture_output=True)


class ConnectorChart(unittest.TestCase):
    def test_independent_forwards(self):
        for apps in (APPS[:1], APPS):
            with self.subTest(apps=apps):
                proc = render(apps)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                docs = [d for d in yaml.safe_load_all(proc.stdout) if d]
                cfg = yaml.safe_load(next(d['data']['connector.yaml'] for d in docs if d['kind'] == 'ConfigMap'))
                self.assertEqual(cfg['apps'], [{k: app[k] for k in ('name', 'roles')} for app in apps])
                self.assertEqual(cfg['forwards'], [dict(app=a['name'], port=a['port']) for a in apps])
                svc = next(d for d in docs if d['kind'] == 'Service')
                self.assertEqual(svc['metadata']['name'], 'caller')
                self.assertEqual(svc['spec']['type'], 'ClusterIP')
                self.assertEqual([(p['port'], p['targetPort']) for p in svc['spec']['ports']],
                                 [(a['port'], a['port']) for a in apps])
                ingress = [rule for d in docs if d['kind'] == 'NetworkPolicy' for rule in d['spec']['ingress']]
                self.assertCountEqual(ingress, [{'ports': [{'protocol': 'TCP', 'port': a['port']}],
                    'from': [{'podSelector': {'matchLabels': a['consumerMatchLabels']}}]} for a in apps])

    def test_rejects_invalid_values(self):
        for apps, args in [([], []), ([APPS[0], {**APPS[1], 'name': 'Web_A'}], []),
                           ([APPS[0], {**APPS[1], 'port': 9100}], []),
                           ([{**APPS[0], 'consumerMatchLabels': {}}], []),
                           ([{**APPS[0], 'roles': []}], []), ([{**APPS[0], 'port': 80}], []),
                           (APPS, ['--set-string', 'tokenSecret.name=']),
                           (APPS, ['--set-string', 'caConfigMap.name=']),
                           (APPS, ['--set-string', 'token=not-a-secret'])]:
            with self.subTest(apps=apps, args=args):
                self.assertNotEqual(render(apps, *args).returncode, 0)


if __name__ == '__main__':
    unittest.main()
