"""Test-only TLS ingress. One browser origin; login starts on A, callback finishes on B."""
import http.client
import re
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


# Browser routes use ordinary HTTPS; only the two device endpoints use the auth ALPN.
upstream = ssl.create_default_context(cafile='/trust/cluster-ca.pem')
upstream.set_alpn_protocols(['http/1.1'])
auth_upstream = ssl.create_default_context(cafile='/trust/cluster-ca.pem')
auth_upstream.set_alpn_protocols(['pathward-auth'])
def device_endpoint(path, method):
    return (
        (method == 'POST' and path == '/auth/v1/login_tokens')
        or (method == 'GET' and re.fullmatch(r'/auth/v1/login_tokens/[0-9a-f]{64}', path) is not None)
    )

class Ingress(BaseHTTPRequestHandler):
    def forward(self):
        if self.headers.get('Host') != 'pw.test' or not self.path.startswith('/') or self.path.startswith('//'):
            return self.send_error(400)
        path = urlsplit(self.path).path
        start = re.fullmatch(r'/web/sso/[A-Za-z0-9_.-]+/login', path) is not None
        target = 'pw-a.test' if start or path == '/admin/v1/okta/offline/workforce/candidate/test' else 'pw-b.test'
        protocol = self.connection.selected_alpn_protocol()
        auth = device_endpoint(self.path, self.command)
        if (auth and protocol != 'pathward-auth') or (not auth and
                (protocol != 'http/1.1' or path.startswith('/auth/'))):
            return self.send_error(400)
        size = int(self.headers.get('Content-Length', 0))
        if not 0 <= size <= 2**20 or self.headers.get('Transfer-Encoding'):
            return self.send_error(413)
        skip = {'connection', 'keep-alive', 'proxy-connection', 'transfer-encoding', 'upgrade', 'host'}
        headers = {k: v for k, v in self.headers.items() if k.lower() not in skip}
        headers['Host'] = 'pw.test'  # Preserve the validated public callback authority across replicas.
        conn = http.client.HTTPSConnection(target, 443, context=auth_upstream if auth else upstream, timeout=15)
        try:
            conn.request(self.command, self.path, self.rfile.read(size) if size else None, headers)
            response = conn.getresponse()
            self.send_response_only(response.status)
            for k, v in response.getheaders():
                if k.lower() not in skip:
                    self.send_header(k, v)
            self.send_header('X-Fixture-Replica', target)
            self.end_headers()
            while chunk := response.read(65536):
                self.wfile.write(chunk)
            if auth:
                # The CLI reads to authenticated TLS EOF. Send close_notify
                # rather than letting BaseHTTPRequestHandler drop the socket.
                self.wfile.flush()
                self.connection.settimeout(2)
                try:
                    self.connection.unwrap().close()
                except (ssl.SSLError, TimeoutError, ConnectionError):
                    pass  # the peer can close after receiving our close_notify
        finally:
            conn.close()

    do_GET = do_POST = do_PUT = forward

    def log_message(self, *_):
        pass  # no state, callback parameters or credentials in logs


server = ThreadingHTTPServer(('0.0.0.0', 443), Ingress)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('/tls/pw.crt', '/tls/pw.key')
ctx.set_alpn_protocols(['http/1.1', 'pathward-auth'])
server.socket = ctx.wrap_socket(server.socket, server_side=True)
server.serve_forever()
