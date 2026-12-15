"""Drive native device, application, relay and lock APIs against the disposable WP7 release."""
import contextlib
import http.client
import http.cookies
import json
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import time
import uuid


ORIGIN = '''import socketserver
class Echo(socketserver.StreamRequestHandler):
 def handle(self):
  marker=self.rfile.readline(128)
  if marker:
   print("open",marker.hex(),flush=True)
   self.wfile.write(marker)
   self.rfile.read(1)
   print("close",marker.hex(),flush=True)
socketserver.ThreadingTCPServer(("0.0.0.0",8080),Echo).serve_forever()
'''


class Access:
    def __init__(self, lab):
        self.lab = lab
        self.cookies = http.cookies.SimpleCookie()
        self.device = {}
        self.app = {}

    @contextlib.contextmanager
    def stream(self, port, alpn, identity=None):
        tls = ssl.create_default_context(cafile=self.lab.web_ca if alpn == 'http/1.1' else self.lab.ca)
        tls.set_alpn_protocols([alpn])
        if identity:
            tls.load_cert_chain(*identity)
        with socket.create_connection(('127.0.0.1', port), timeout=3) as sock:
            with tls.wrap_socket(sock, server_hostname=self.lab.host) as conn:
                if conn.selected_alpn_protocol() != alpn:
                    raise RuntimeError('native ALPN not negotiated: ' + alpn)
                yield conn

    def request(self, port, alpn, path, payload=None, *, identity=None, admin=False, headers=None, method=None):
        hdr = {'Content-Type': 'application/json', 'Idempotency-Key': str(uuid.uuid4()), **(headers or {})}
        if admin:
            hdr['Cookie'] = '; '.join(k+'='+v.value for k,v in self.cookies.items())
            if 'csrf' in self.cookies:
                hdr['X-CSRF-Token'] = self.cookies['csrf'].value
        with self.stream(port, alpn, identity) as stream, contextlib.closing(http.client.HTTPConnection(self.lab.host)) as client:
            # Device fulfillment includes a password hash; it is outside the recovery interval.
            stream.settimeout(15)
            client.sock = stream
            client.request(method or ('GET' if payload is None else 'POST'), path,
                           None if payload is None else json.dumps(payload), hdr)
            res = client.getresponse()
            if admin:
                for k,v in res.getheaders():
                    if k.lower() == 'set-cookie':
                        self.cookies.load(v)
            return res.status, res.read()

    def success(self, *args, **kwargs):
        status, body = self.request(*args, **kwargs)
        if not 200 <= status < 300:
            raise RuntimeError(f'{args[1]} request failed: {status}')  # Never log token URLs or bodies.
        return body

    def login_admin(self, port):
        self.cookies.clear()
        self.success(port, 'http/1.1', '/web/auth/login',
                     {'username': 'admin', 'password': self.lab.password.read_text()}, admin=True)
        self.success(port, 'http/1.1', '/admin/v1/session', admin=True)

    def manage(self, path, payload=None):
        return self.success(self.lab.a, 'http/1.1', path, payload, admin=True)

    def enroll(self, user, *, roles=('wp7-access',)):
        password = secrets.token_hex(24)
        self.manage('/admin/v1/webusers', {'username': user, 'password': password, 'roles': list(roles)})
        key, csr, cert = (self.lab.work/(user+ext) for ext in ('.key','.csr','.crt'))
        subprocess.run(['openssl','req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-subj','/CN=device',
                        '-keyout',key,'-out',csr], check=True, stderr=subprocess.DEVNULL)
        pending = json.loads(self.success(self.lab.a,'pathward-auth','/auth/v1/login_tokens',{'connector':'local','client_csr_pem':csr.read_text()}))
        self.success(self.lab.a,'http/1.1','/web/auth/login',{'username':user,'password':password,'login_token_id':pending['token_id']})
        fulfilled = json.loads(self.success(self.lab.a,'pathward-auth','/auth/v1/login_tokens/'+pending['token_id'],
                                           headers={'Authorization':'Bearer '+pending['poll_secret']}))
        if fulfilled['status'] != 'fulfilled' or fulfilled.get('key_pem'):
            raise RuntimeError('CSR-bound local login failed')
        cert.write_text(fulfilled['cert_pem'])
        self.device[user] = cert, key

    def issue(self, port, user):
        return self.request(port,'pathward-auth','/auth/v1/issue/tls/app',{'app_name':'wp7-app','ttl_secs':600},identity=self.device[user])

    def provision_relay(self):
        lab = self.lab
        lab.manifest({'apiVersion':'v1','kind':'Pod','metadata':{'name':'origin','labels':{'fixture':'origin'}},
                      'spec':{'automountServiceAccountToken':False,'securityContext':{'runAsUser':65532,'runAsNonRoot':True},
                              'containers':[{'name':'echo','image':lab.python_image,'command':['python3','-c',ORIGIN],
                                             'readinessProbe':{'tcpSocket':{'port':8080},'periodSeconds':1}}]}})
        lab.k('expose','pod','origin','--port=8080')
        lab.k('wait','--for=condition=Ready','pod/origin','--timeout=120s',timeout=125)
        apps = [{'name':'wp7-app','uri':'tcp://origin.'+lab.ns+'.svc.cluster.local:8080'}]
        config = {'version':'v2','pathwarden':{'nodename':'wp7-relay','proxy_server':lab.host+':443','proxy_sni':lab.host},
                  'app_service':{'apps':apps}}
        token = json.loads(self.manage('/admin/v1/relays', {'node_name':'wp7-relay','roles':['node','app'],
                             'apps':[{**apps[0],'required_roles':['wp7-access']}],'ttl_secs':3600}))['token']
        path = lab.work/'relay-token'
        path.write_text(token); lab.secret('join',{'token':path})
        lab.k('create','configmap','relay-config','--from-literal=relay.yaml='+json.dumps(config))
        lab.k('create','configmap','trust','--from-file=ca.pem='+str(lab.ca))
        chart = Path(__file__).resolve().parents[2]/'helm/pathwarden-kube-agent'
        subprocess.run(['helm','-n',lab.ns,'install','agent',chart,'--set-string','image.ref='+lab.relay_image,
                        '--set','roles=app,joinParams.existingSecret=join,ca.existingConfigMap=trust,relay.config.existingConfigMap=relay-config',
                        '--set-string','proxyAddr='+lab.host+':443','--wait','--timeout=90s'],check=True,stdout=subprocess.DEVNULL)

    @contextlib.contextmanager
    def echo(self, port, user):
        marker = secrets.token_hex(20).encode()+b'\n'
        with self.stream(port,'pathward-proxy-app',self.app[user]) as stream, stream.makefile('rb') as response:
            stream.sendall(marker)
            if response.readline(128) != marker:
                raise ConnectionError('origin did not echo unique marker')
            yield marker, response

    def start(self):
        self.login_admin(self.lab.a)
        self.manage('/admin/v1/roles',{'name':'wp7-access','allow':[{'resources':['app'],'actions':['read','connect']}]})
        self.provision_relay()
        for user in ('allowed','revoked'):
            self.enroll(user)
            status, body = self.issue(self.lab.a,user)
            if status != 200:
                raise RuntimeError(f'initial app issuance for {user}: {status}')
            issued = json.loads(body)
            cert,key = (self.lab.work/(user+ext) for ext in ('-app.crt','-app.key'))
            cert.write_text(issued['cert_pem']); key.write_text(issued['key_pem'])
            self.app[user] = cert,key
            with self.echo(self.lab.a,user): pass

    def through_b(self):
        # Only one relay: registered through the shared Service before B existed.
        with self.echo(self.lab.b,'revoked') as (marker, response):
            self.manage('/admin/v1/locks',{'target':'revoked','reason':'wp7 isolated revocation'})
            try:
                if response.read(1):
                    raise RuntimeError('locked application stream still delivered bytes')
            except (ConnectionResetError, ssl.SSLEOFError):
                pass  # Reset is terminal. Timeout is not.
            deadline = time.monotonic()+5
            while 'close '+marker.hex() not in self.lab.k('logs','origin').splitlines():
                if time.monotonic() >= deadline:
                    raise TimeoutError('origin did not observe locked stream closure')
                time.sleep(.1)

    def after_loss(self, deadline):
        while time.monotonic()<deadline:
            try:
                with self.echo(self.lab.service,'allowed'): break
            except (ConnectionError, TimeoutError, ssl.SSLEOFError):
                time.sleep(.1)
        else: raise TimeoutError('survivor did not route allowed user')
        status,_ = self.issue(self.lab.service,'revoked')
        if status != 403:
            raise RuntimeError(f'survivor did not reject fresh issuance: {status}')
        attempt = secrets.token_hex(20).encode()+b'\n'
        with self.stream(self.lab.service,'pathward-proxy-app',self.app['revoked']) as s:
            try:
                s.sendall(attempt)
                if s.recv(1):
                    raise RuntimeError('revoked credential carried application bytes')
            except (ConnectionResetError, ssl.SSLEOFError):
                pass
        with self.echo(self.lab.service,'allowed'): pass
        if 'open '+attempt.hex() in self.lab.k('logs','origin').splitlines():
            raise RuntimeError('revoked credential reached origin')

    def after_replace(self):
        with self.echo(self.lab.a,'allowed'): pass
