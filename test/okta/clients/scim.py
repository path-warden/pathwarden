"""Runs mutating SCIM conformance checks against the disposable replica only."""
from pathlib import Path
import ssl

from httpx2 import Client
from scim2_client.engines.httpx2 import SyncSCIMClient
from scim2_tester import Outcome, iter_check_server


def main():
    token = Path('/run/scim/token').read_text().strip()
    if not token:
        raise SystemExit('missing disposable SCIM bearer')
    ca = ssl.create_default_context(cafile='/run/scim/ca.pem')
    passed = failed = 0
    with Client(base_url='https://pw-a.test/scim/v2/', trust_env=False,
                follow_redirects=False, verify=ca, headers={'Authorization': f'Bearer {token}'}) as transport:
        for result in iter_check_server(SyncSCIMClient(transport), resource_types=['User', 'Group'], seed=1):
            outcome = result.status.outcome
            print(outcome.name, result.title, flush=True)
            passed += outcome == Outcome.PASSED
            failed += outcome == Outcome.FAILED
    return 1 if failed or not passed else 0


if __name__ == '__main__':
    raise SystemExit(main())
