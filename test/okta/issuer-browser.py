"""One fresh Chromium profile per OIDC decision; talk only to loopback ChromeDriver."""
import json
import os
import subprocess
import sys
import time
from urllib.request import Request, urlopen

name, outcome = sys.argv[1:]
base = 'https://pw.test'
wd = 'http://127.0.0.1:9515'

def call(path, data=None, method='POST'):
    req = Request(wd + path, method=method, headers={'Content-Type': 'application/json'},
                  data=json.dumps(data).encode() if data is not None else None)
    with urlopen(req, timeout=25) as response:
        return json.load(response)['value']

with subprocess.Popen(['chromedriver', '--port=9515'], stdout=subprocess.DEVNULL) as driver:
    try:
        for _ in range(60):
            try:
                if call('/status', method='GET')['ready']: break
            except OSError: pass
            time.sleep(.1)
        session = call('/session', {'capabilities': {'alwaysMatch': {'browserName':'chrome',
            'acceptInsecureCerts':False, 'goog:chromeOptions': {'binary':'/usr/bin/chromium',
                'args':['--headless', '--disable-dev-shm-usage', '--no-sandbox']}}}})['sessionId']
        route = '/session/' + session
        try:
            def observe():
                return call(route + '/execute/async', {'script': '''const done = arguments[0];
                  if (location.origin !== 'https://pw.test') return done(null);
                  Promise.all([fetch('/admin/v1/session').then(async r => [r.status,r.ok?(await r.json()).username:null]),
                    fetch('/admin/v1/overview').then(r=>r.status)]).then(done).catch(()=>done(null));''', 'args':[]})
            call(route+'/url', {'url':base+'/web/login'})
            if observe() != [[401,None],401]: raise RuntimeError('fresh browser was not anonymous')
            call(route+'/url', {'url':os.environ.get('DEVICE_URL', f'{base}/web/sso/{name}/login')})
            expected = [[200,'synthetic.'+name],200] if outcome == 'allow' else [[401,None],401]
            if observe() != expected: raise RuntimeError(f'{name}: session or protected overview did not {outcome}')
            if outcome == 'deny' and not call(route+'/execute/sync', {'script':
                "return location.pathname.endsWith('/callback') && document.body.innerText.includes('sso authentication failed')", 'args':[]}):
                raise RuntimeError('expected an authentication rejection at the callback')
        finally:
            call(route, method='DELETE')
    finally:
        driver.terminate()
