"""Exercise the native Auth issuer with the fixture's enrolled payments recipient."""
import hashlib
import http.client
import io
import json
import ssl
import subprocess
import time
import uuid


def digest(data):
    return hashlib.sha256(data).hexdigest()


def post(lab, port, cert, key, endpoint, payload):
    # The fixture's ML-DSA certificates need the pinned OpenSSL provider.
    body = json.dumps(payload).encode()
    wire = (f'POST /auth/v1/workload/{endpoint} HTTP/1.1\r\nHost: {lab.host}\r\n'
            f'Content-Type: application/json\r\nConnection: close\r\nContent-Length: {len(body)}\r\n\r\n').encode() + body
    result = subprocess.run(['openssl', 's_client', '-quiet', '-ign_eof', '-alpn', 'pathward-auth',
                             '-connect', f'127.0.0.1:{port}', '-servername', lab.host, '-verify_hostname', lab.host,
                             '-CAfile', lab.ca, '-verify_return_error', '-cert', cert, '-key', key],
                            input=wire, capture_output=True, timeout=40)
    class Socket:
        def makefile(self, mode):
            return io.BytesIO(result.stdout)
    response = http.client.HTTPResponse(Socket())
    response.begin()
    body = response.read()
    if response.status != 200 and (b'"credentials"' in body or b'-----BEGIN CERTIFICATE' in body):
        raise RuntimeError('denial contained credential material')
    return response.status, body


def journal(sql, op):
    row = sql("""WITH e AS MATERIALIZED (
          SELECT convert_from(value,'UTF8')::jsonb j FROM kv WHERE key LIKE '/audit/events/%')
          SELECT (SELECT count(*) FROM e WHERE j->>'operation_id'=:'op' AND
                  j->>'type'='workload.issuer_result_released'),
                 (SELECT count(*) FROM kv WHERE key=:'key');""",
              '-v', 'op='+op, '-v', 'key=/workload/issuer/results/'+digest(op.encode()))
    return tuple(map(int, row.split('|')))


class WorkloadIssuer:
    """Create a delegated issuer for one enrolled workload fixture."""
    def __init__(self, lab, context, name, *, accepted=None, workload=None, pod=None):
        self.lab = lab
        self.name = name
        self.peer_uid = 10001 if name == 'payments-api' else 10002
        accepted = accepted or context['accepted']
        workload = workload or context['payments']
        pod = pod or name
        parent = lab.work / (pod + '-parent.pem')
        parent.write_text(accepted['cert_pem'])
        self.key = lab.work / (pod + '-child.key')
        csr = subprocess.check_output(['openssl', 'req', '-new', '-newkey', 'ML-DSA-87', '-noenc',
                                       '-subj', '/', '-keyout', self.key], text=True,
                                      stderr=subprocess.DEVNULL)
        self.uid = lab.k('get', 'pod', pod, '-o', 'jsonpath={.metadata.uid}')
        role = name + '-issuer'
        code, raw = post(lab, lab.a, parent, lab.work/(pod + '.key'), 'delegate',
                         dict(binding=name, pod_uid=self.uid, delegated_role=role,
                              csr_pem=csr, operation_id=str(uuid.uuid4())))
        if code != 200:
            raise RuntimeError(f'{name} issuer delegation: HTTP {code}')
        pem = json.loads(raw)['cert_pem']
        self.cert = lab.work / (pod + '-child.pem')
        self.cert.write_text(pem)
        self.fingerprint = digest(ssl.PEM_cert_to_DER_cert(pem))
        self.assertion = lab.k('exec', 'pod/'+pod, '--', 'cat', '/proof/issue').strip()
        self.profiles = {'x509': {'x509': {'csr_pem': workload['csr_pem']}},
                         'jwt': {'jwt': {'audiences': ['ledger']}}}

    def request(self, profile):
        op = str(uuid.uuid4())
        release = 'wi-issue:'+digest(json.dumps([self.fingerprint, op], separators=(',', ':')).encode())
        return release, dict(operation_id=op, query={'name': self.name}, profile=profile,
                        assertion_jwt=self.assertion, local_peer_uid=self.peer_uid,
                        requested_expiry=dict(secs_since_epoch=int(time.time())+240, nanos_since_epoch=0))

    def issue(self, port, payload):
        return post(self.lab, port, self.cert, self.key, 'issue', payload)


class PaymentsIssuer(WorkloadIssuer):
    def __init__(self, lab, context, *, pod='payments-api'):
        super().__init__(lab, context, 'payments-api', pod=pod)
