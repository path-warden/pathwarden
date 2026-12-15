"""Qualify the experimental two-pod access and replacement profile; not a recording/HA release gate.

Requires a disposable Kubernetes cluster, an explicit KUBECONFIG, a default StorageClass,
Helm 3, kubectl, OpenSSL, and preloaded/pullable current server, relay, Python and PostgreSQL images.
Only the newly created namespace is mutated. Never use a production context.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time

from ha_access import Access

ROOT = Path(__file__).resolve().parents[3]
BRIDGE = '''import select,socket,socketserver,sys
class Forward(socketserver.BaseRequestHandler):
 def handle(self):
  with socket.create_connection((sys.argv[1],443),3) as peer:
   peer.settimeout(None)
   pairs={peer:self.request,self.request:peer}
   while True:
    for src in select.select(list(pairs),[],[])[0]:
     data=src.recv(32768)
     if not data:return
     pairs[src].sendall(data)
class Server(socketserver.ThreadingTCPServer):daemon_threads=True
Server(('0.0.0.0',8443),Forward).serve_forever()
'''


def run(*args, input=None, timeout=60):
    return subprocess.run(args, text=True, stdout=subprocess.PIPE, input=input, check=True, timeout=timeout).stdout


class Lab:
    def __init__(self, images, work, stack, workload_trust_domain=None):
        self.work, self.stack = work, stack
        self.workload_trust_domain = workload_trust_domain
        self.ns = 'wp7-ha-' + secrets.token_hex(5)
        self.host = 'control.' + self.ns + '.svc.cluster.local'
        self.relay_image, self.python_image = images.relay, images.python
        self.server_image, self.pg_image = images.server, images.postgres
        self.ca, self.password = work/'native-ca.pem', work/'admin-password'
        self.web_ca = work/'web.crt'

    def k(self, *args, input=None, timeout=60):
        return run('kubectl', '-n', self.ns, *args, input=input, timeout=timeout)

    def manifest(self, obj):
        self.k('create','-f','-',input=json.dumps(obj))

    def secret(self, name, files):
        self.k('create','secret','generic',name,*[f'--from-file={k}={p}' for k,p in files.items()])

    def pod(self, replica):
        pods=json.loads(self.k('get','po','-l',f'pathwarden.io/replica={replica}','-o','json'))['items']
        [pod]=[p for p in pods if not p['metadata'].get('deletionTimestamp')]
        return pod

    def scale(self, replica, count):
        self.k('scale','deploy/control-'+replica,'--replicas='+str(count))

    def ready(self, replica, seconds):
        self.k('rollout','status','deploy/control-'+replica,f'--timeout={seconds}s',timeout=seconds+4)

    def forward(self, pod, dest):
        log=self.stack.enter_context(tempfile.TemporaryFile(mode='w+b'))
        proc=subprocess.Popen(['kubectl','-n',self.ns,'port-forward','--address=127.0.0.1','pod/'+pod,':'+str(dest)],stdout=log,stderr=subprocess.STDOUT)
        def stop():
            if proc.poll() is None: proc.terminate()
            proc.wait(timeout=5)
        self.stack.callback(stop)
        for _ in range(100):
            m=re.search(rb'Forwarding from 127\.0\.0\.1:(\d+) ->',os.pread(log.fileno(),4096,0))
            if m: return int(m[1])
            if proc.poll() is not None: break
            time.sleep(.08)
        raise RuntimeError('port-forward failed for '+pod)

    def prepare(self, *, client_bridge=True, workload_trust_domain=None):
        run('kubectl','create','namespace',self.ns)
        self.stack.callback(run,'kubectl','delete','namespace',self.ns,'--wait=false')
        for field in ('sealing-key','join-token','admin-password','pg-password'):
            (self.work/field).write_text(secrets.token_hex(32))
        self.secret('authority',{k:self.work/k for k in ('sealing-key','join-token','admin-password')})
        (self.work/'pg-url').write_text('postgres://postgres:'+(self.work/'pg-password').read_text()+'@pg:5432/postgres')
        self.secret('pg',{'password':self.work/'pg-password','url':self.work/'pg-url'})
        self.manifest({'apiVersion':'v1','kind':'Pod','metadata':{'name':'pg','labels':{'fixture':'pg'}},'spec':{
            'automountServiceAccountToken':False,'containers':[{'name':'pg','image':self.pg_image,'env':[{'name':'POSTGRES_PASSWORD','valueFrom':{'secretKeyRef':{'name':'pg','key':'password'}}}],
            'readinessProbe':{'exec':{'command':['pg_isready','-q','-h','127.0.0.1']},'periodSeconds':1}}]}})
        self.k('expose','pod','pg','--port=5432')
        self.k('wait','--for=condition=Ready','pod/pg','--timeout=120s',timeout=125)
        run(sys.executable,ROOT/'test/wp7-replica-routing.py','configure',self.work,'3025','3025')
        for me,other in [('a','b'),('b','a')]:
            path=self.work/(me+'.json'); config=json.loads(path.read_text())
            config.update(listen_addr='0.0.0.0:3025',cert_pem='/run/pathwarden/peer/tls.crt',key_pem='/run/pathwarden/peer/tls.key',ca_pem='/run/pathwarden/peer/ca.crt')
            config['peers'][other]['address']=f'control-peer-{other}.{self.ns}.svc.cluster.local:3025'
            path.write_text(json.dumps(config)); self.secret('peer-'+me,{'peer.json':path,'tls.crt':self.work/(me+'.pem'),'tls.key':self.work/(me+'.key'),'ca.crt':self.work/'peer-ca.pem'})
        # Kubelet's HTTPS probe and the browser listener need a conventional TLS
        # certificate. Native ALPN continues to authenticate against the native CA.
        subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes',
                        '-subj','/CN='+self.host,'-addext','subjectAltName=DNS:'+self.host,'-days','1',
                        '-keyout',self.work/'web.key','-out',self.web_ca],check=True,stderr=subprocess.DEVNULL)
        self.secret('web-tls',{'tls.crt':self.web_ca,'tls.key':self.work/'web.key'})
        domain = self.workload_trust_domain if workload_trust_domain is None else workload_trust_domain
        issuer_args = (['--set-string', 'workloadIssuer.trustDomain='+domain]
                       if domain is not None
                       else ['--set', 'workloadIssuer.enabled=false'])
        run('helm','-n',self.ns,'install','control',ROOT/'deploy/helm/pathwarden-cluster','--wait','--timeout=3m',
            '--set-string','image.ref='+self.server_image,'--set','clusterName=wp7','--set-string','publicAddr='+self.host+':443',
            '--set','tls.existingSecret=web-tls',*issuer_args,
            '--set','credentials.existingSecret=authority,backend.type=postgres,backend.existingSecret=pg,qualification.twoPod.enabled=true,qualification.twoPod.peerSecrets.a.existingSecret=peer-a,qualification.twoPod.peerSecrets.b.existingSecret=peer-b',timeout=190)
        self.ca.write_text(self.k('exec','deploy/control-a','--','/usr/local/bin/pathward-server','--print-public-ca'))
        if self.ca.read_text()!=self.k('exec','deploy/control-b','--','/usr/local/bin/pathward-server','--print-public-ca'):
            raise RuntimeError('replicas disagree on native CA')
        if not client_bridge:
            return
        self.manifest({'apiVersion':'v1','kind':'Pod','metadata':{'name':'tcp-client'},'spec':{'automountServiceAccountToken':False,
            'securityContext':{'runAsNonRoot':True,'runAsUser':65532},'containers':[{'name':'client','image':self.python_image,
            'securityContext':{'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True,'capabilities':{'drop':['ALL']}},
            'command':['python3','-c',BRIDGE,self.host],'readinessProbe':{'tcpSocket':{'port':8443},'periodSeconds':1}}]}})
        self.k('wait','--for=condition=Ready','pod/tcp-client','--timeout=90s',timeout=95)
        self.service=self.forward('tcp-client',8443)

    def observe_a(self):
        pod=self.pod('a'); name=pod['metadata']['name']
        vols={v['name']:v for v in pod['spec']['volumes']}
        claim=vols['data']['persistentVolumeClaim']['claimName']
        pvc=json.loads(self.k('get','pvc',claim,'-o','json'))
        if claim==next(v['persistentVolumeClaim']['claimName'] for v in self.pod('b')['spec']['volumes'] if v['name']=='data'):
            raise RuntimeError('replicas share a claim')
        ctx=ssl.create_default_context(cafile=self.work/'peer-ca.pem'); ctx.set_alpn_protocols(['pathward-replica-peer'])
        ctx.load_cert_chain(self.work/'b.pem',self.work/'b.key')
        with socket.create_connection(('127.0.0.1',self.forward(name,3025)),4) as raw, ctx.wrap_socket(raw,server_hostname='wp7-a') as peer:
            fingerprint=hashlib.sha256(peer.getpeercert(binary_form=True)).hexdigest()
            if peer.selected_alpn_protocol()!='pathward-replica-peer' or fingerprint!=json.loads((self.work/'b.json').read_text())['peers']['a']['leaf_sha256']:
                raise RuntimeError('A is not serving its assigned pinned peer identity')
        return pod['metadata']['uid'],(pvc['metadata']['uid'],pvc['spec']['volumeName'],fingerprint)

    def connected_relays(self, replica):
        # The server exposes this metric on pod loopback, not on the client Service.
        import http.client
        port=self.forward(self.pod(replica)['metadata']['name'],3434)
        with contextlib.closing(http.client.HTTPConnection('127.0.0.1',port,timeout=3)) as conn:
            conn.request('GET','/metrics')
            response=conn.getresponse()
            if response.status!=200: raise RuntimeError('relay metrics unavailable')
            for line in response.read().splitlines():
                if line.startswith(b'pathwarden_relays_connected '):
                    return float(line.split()[1])
        raise RuntimeError('missing local relay ownership metric')

    def relay_container(self):
        [pod]=json.loads(self.k('get','pods','-l','app.kubernetes.io/instance=agent','-o','json'))['items']
        [status]=pod['status']['containerStatuses']
        return pod['metadata']['uid'],status['containerID']

    def qualify(self):
        self.prepare()
        original,identity=self.observe_a()
        bname=self.pod('b')['metadata']['name']; self.scale('b',0)
        self.k('wait','--for=delete','pod/'+bname,'--timeout=70s',timeout=75)
        self.a=self.forward(self.pod('a')['metadata']['name'],8443)
        access=Access(self); access.start()
        self.scale('b',1); self.ready('b',120); self.b=self.forward(self.pod('b')['metadata']['name'],8443)
        relay=self.relay_container()
        if (self.connected_relays('a'), self.connected_relays('b'))!=(1,0):
            raise RuntimeError('initial relay connection is not exclusively on A')
        access.through_b()
        survivor=self.pod('b')['metadata']['uid']
        start=time.monotonic(); self.scale('a',0)
        while time.monotonic()<start+30:
            slices=json.loads(self.k('get','endpointslices','-l','kubernetes.io/service-name=control','-o','json'))
            ready={ep['targetRef']['uid'] for item in slices['items'] for ep in item['endpoints'] if ep['conditions'].get('ready')}
            if ready=={survivor}: break
            time.sleep(.1)
        else: raise TimeoutError('B was not the only ready client endpoint')
        access.after_loss(start+30)
        service_time=time.monotonic()-start
        if self.connected_relays('b')!=1 or self.relay_container()!=relay:
            raise RuntimeError('same live relay did not reconnect to B')
        if service_time>30: raise RuntimeError('access recovery exceeded 30 seconds')
        self.k('wait','--for=delete','pod','-l','pathwarden.io/replica=a','--timeout=75s',timeout=80)
        start=time.monotonic(); self.scale('a',1); self.ready('a',119)
        replacement,reused=self.observe_a(); replace_time=time.monotonic()-start
        if original==replacement or reused!=identity or replace_time>120:
            raise RuntimeError('replacement UID, volume, identity or deadline failed')
        if self.connected_relays('a')!=0 or self.connected_relays('b')!=1:
            raise RuntimeError('replacement must route to the relay on B')
        self.a=self.forward(self.pod('a')['metadata']['name'],8443); access.after_replace()
        print(f'PASS access/replacement: survivor allowed and revoked denied in {service_time:.3f}s; new pod UID, original PVC/PV and peer pin in {replace_time:.3f}s. Kubernetes recording NOT qualified.')


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for key in ('server','relay','python'): cli.add_argument('--'+key,required=True)
    cli.add_argument('--postgres',default='postgres:16-alpine')
    cli.add_argument('--workload-trust-domain', help='enable the native workload issuer with this pinned trust domain')
    args=cli.parse_args()
    if not os.environ.get('KUBECONFIG') or not Path(os.environ['KUBECONFIG']).is_file():
        cli.error('select a disposable cluster with an explicit KUBECONFIG file')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='wp7-two-pod-') as directory, contextlib.ExitStack() as stack:
        Lab(args,Path(directory),stack,args.workload_trust_domain).qualify()
