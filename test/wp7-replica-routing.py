"""Private helpers for wp7-postgres-control.sh; never target an operator deployment."""
import contextlib
import errno
import http.client
import json
import os
from pathlib import Path
import secrets
import select
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
import uuid


def run(*args, **kw):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, **kw).stdout


def configure(d, ports):
    def openssl(*args):
        return run('openssl', *args, cwd=d, stderr=subprocess.DEVNULL)
    openssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
            '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
            '-subj', '/CN=wp7-peer-ca', '-days', '1', '-keyout', 'peer-ca.key', '-out', 'peer-ca.pem')
    pins = {}
    for name in ports:
        openssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
                '-subj', '/CN=wp7-' + name, '-keyout', name + '.key', '-out', name + '.csr')
        (d/'ext').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
                             'extendedKeyUsage=clientAuth,serverAuth\nsubjectAltName=DNS:wp7-' + name + '\n')
        openssl('x509', '-req', '-in', name + '.csr', '-CA', 'peer-ca.pem', '-CAkey', 'peer-ca.key',
                '-CAcreateserial', '-days', '1', '-extfile', 'ext', '-out', name + '.pem')
        import hashlib
        pins[name] = hashlib.sha256(openssl('x509', '-in', name + '.pem', '-outform', 'der')).hexdigest()
    for me, other in [('a', 'b'), ('b', 'a')]:
        (d/(me + '.json')).write_text(json.dumps({'replica_id': me, 'listen_addr': '127.0.0.1:' + ports[me],
            'cert_pem': str(d/(me + '.pem')), 'key_pem': str(d/(me + '.key')), 'ca_pem': str(d/'peer-ca.pem'),
            'peers': {other: {'address': '127.0.0.1:' + ports[other], 'server_name': 'wp7-' + other,
                              'leaf_sha256': pins[other]}}}))


def access(d, bins, a, b, debug_a, debug_b):
    admin = d/'admin'
    ca = admin/'bootstrap-ca.pem'
    env = {'PATH': os.environ['PATH'], 'HOME': str(d)}
    def ctl(port, *args):
        return run(bins/'pathwardctl', '--proxy-addr', 'localhost:' + port, '--cert', admin/'admin-cert.pem',
                   '--key', admin/'admin-key.pem', '--trust', admin/'trust.json', *args, env=env)

    def tls_connection(port, alpn, cert, key):
        ctx = ssl.create_default_context(cafile=ca)
        ctx.set_alpn_protocols([alpn]); ctx.load_cert_chain(cert, key)
        with socket.create_connection(('127.0.0.1', int(port)), timeout=6) as sock:
            stream = ctx.wrap_socket(sock, server_hostname='localhost')
        if stream.selected_alpn_protocol() != alpn:
            stream.close(); raise RuntimeError('native ALPN not selected')
        return stream

    def connected(port):
        conn = http.client.HTTPConnection('127.0.0.1', int(port), timeout=2)
        try:
            conn.request('GET', '/metrics')
            for line in conn.getresponse().read().splitlines():
                if line.startswith(b'pathwarden_relays_connected '):
                    return int(float(line.split()[1]))
            raise RuntimeError('relay metric missing')
        finally:
            conn.close()

    def metric(port):
        try:
            return connected(port)
        except OSError:
            return None

    class Ingress(socketserver.BaseRequestHandler):
        """One TCP address for the relay. Pass native TLS through; never terminate it."""
        def handle(self):
            try:
                upstream = socket.create_connection(('127.0.0.1', int(a)), timeout=2)
            except ConnectionRefusedError:
                upstream = socket.create_connection(('127.0.0.1', int(b)), timeout=2)
            with upstream:
                upstream.settimeout(None)
                peers = {self.request: upstream, upstream: self.request}
                while peers:
                    for src in select.select(list(peers), [], [])[0]:
                        try:
                            data = src.recv(16384)
                            if data:
                                peers[src].sendall(data)
                            else:
                                peers.pop(src).shutdown(socket.SHUT_WR)
                        except ConnectionError:
                            return
                        except OSError as error:
                            if error.errno != errno.ENOTCONN:
                                raise
                            return
    reached, stopped = threading.Event(), threading.Event()
    marker = secrets.token_bytes(32)
    class Echo(socketserver.BaseRequestHandler):
        def handle(self):
            reached.set()
            try:
                while data := self.request.recv(4096):
                    self.request.sendall(data)
            finally:
                stopped.set()
    with socketserver.ThreadingTCPServer(('127.0.0.1', 0), Echo) as server, contextlib.ExitStack() as stack:
        ingress = stack.enter_context(socketserver.ThreadingTCPServer(('127.0.0.1', 0), Ingress))
        for listener in (server, ingress):
            listener.daemon_threads = True
            threading.Thread(target=listener.serve_forever, daemon=True).start()
            stack.callback(listener.shutdown)
        cfg = d/'agent.yaml'
        cfg.write_text(f'version: v2\npathwarden:\n  nodename: wp7-relay\n  proxy_server: localhost:{ingress.server_address[1]}\n  proxy_sni: localhost\napp_service:\n  apps:\n    - name: wp7-app\n      uri: tcp://127.0.0.1:{server.server_address[1]}\n')
        token = json.loads(ctl(a, 'relay', 'create', '--config', cfg, '--role', 'node,app'))['token']
        log = stack.enter_context((d/'relay.log').open('wb'))
        relay = stack.enter_context(subprocess.Popen([bins/'relay', '--config', cfg, '--ca', ca, '--identity-dir', d/'identity'],
            env={**env, 'PATHWARD_JOIN_TOKEN': token}, stdout=log, stderr=log))
        stack.callback(relay.terminate)
        for _ in range(100):
            if metric(debug_a) == 1:
                break
            if relay.poll() is not None:
                raise RuntimeError('relay exited before registration')
            time.sleep(.1)
        else:
            raise RuntimeError('A did not register relay')
        for _ in range(20):
            count = metric(debug_b)
            if count is not None:
                break
            time.sleep(.1)
        if count != 0:
            raise RuntimeError('B must not have a relay socket')
        with tls_connection(b, 'pathward-auth', admin/'admin-cert.pem', admin/'admin-key.pem') as sock:
            payload = json.dumps({'app_name': 'wp7-app', 'ttl_secs': 120}).encode()
            hdr = f'POST /auth/v1/issue/tls/app HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nIdempotency-Key: {uuid.uuid4()}\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n'
            sock.sendall(hdr.encode() + payload)
            resp = http.client.HTTPResponse(sock); resp.begin()
            if resp.status != 200:
                raise RuntimeError(f'app certificate issuance returned {resp.status}')
            creds = json.loads(resp.read())
        cert, key = d/'app.pem', d/'app.key'
        cert.write_text(creds['cert_pem']); key.write_text(creds['key_pem'])
        with tls_connection(b, 'pathward-proxy-app', cert, key) as stream:
            stream.sendall(marker)
            with stream.makefile('rb') as response:
                if response.read(len(marker)) != marker or not reached.is_set():
                    raise RuntimeError('B did not reach the unique upstream on A')
                started = time.monotonic()
                ctl(a, 'lock', 'create', '--user', 'admin', '--reason', 'wp7-disposable')
                # No more origin traffic after a successful lock. Socket timeout is not EOF.
                try:
                    if response.read(1):
                        raise RuntimeError('revoked app stream remained live')
                except (ConnectionResetError, ssl.SSLEOFError):
                    pass
                if not stopped.wait(timeout=3):
                    raise RuntimeError('app relay did not release the origin stream')
        print(f'peer: A-only relay reached via B; source lock closed client and origin in {int((time.monotonic()-started)*1000)} ms')
        (d/'ready-for-owner-loss').touch()
        start = time.monotonic()
        while metric(debug_b) != 1:
            if relay.poll() is not None or time.monotonic() - start > 30:
                raise RuntimeError('same relay did not reconnect through stable ingress to B')
            time.sleep(.1)
        print(f'relay registered on B {int((time.monotonic()-start)*1000)} ms after requesting A loss')
        reached.clear()
        with tls_connection(b, 'pathward-proxy-app', cert, key) as retry:
            try:
                retry.sendall(marker)
                if retry.recv(1):
                    raise RuntimeError('revoked app credential reached an origin')
            except (ConnectionResetError, ssl.SSLEOFError):
                pass
        if reached.is_set():
            raise RuntimeError('revoked credential reopened upstream')


if __name__ == '__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    command, work, *args = sys.argv[1:]
    if command == 'configure':
        configure(Path(work), dict(zip(('a', 'b'), args, strict=True)))
    elif command == 'access':
        access(Path(work), Path(args[0]), *args[1:])
    else:
        raise ValueError('expected configure or access')
