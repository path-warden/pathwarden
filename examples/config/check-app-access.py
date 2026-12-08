"""Check two registered HTTP apps using one already-authenticated Pathwarden user."""
import argparse
import http.client
import json
import ssl
import tempfile
import uuid
from contextlib import closing
from pathlib import Path


def context(ca, alpn, cert, key):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.load_verify_locations(cafile=ca)
    tls.set_alpn_protocols([alpn])
    tls.load_cert_chain(cert, key)
    return tls


def request(proxy, tls, alpn, method, path, expected, limit, body=None):
    with closing(http.client.HTTPSConnection(proxy, context=tls, timeout=15)) as conn:
        conn.connect()
        if conn.sock.selected_alpn_protocol() != alpn:
            raise SystemExit(f'{alpn}: required TLS protocol not negotiated')
        headers = {} if body is None else {'Content-Type': 'application/json',
                                            'Idempotency-Key': str(uuid.uuid4())}
        conn.request(method, path, body=body, headers=headers)
        with conn.getresponse() as response:
            if response.status != expected:
                raise SystemExit(f'{alpn}: expected HTTP {expected}, got {response.status}')
            if not limit:
                return b''  # Do not log or retain denial bodies.
            data = response.read(limit + 1)
            if len(data) > limit:
                raise SystemExit(f'{alpn}: response exceeds probe limit')
            return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name, help_text in [('proxy', 'advertised native DNS name and port'),
                            ('ca', 'independently verified native CA PEM'),
                            ('cert', 'mapped user device certificate PEM'),
                            ('key', 'matching private key file'),
                            ('allowed', 'registered HTTP app with an allowed GET /'),
                            ('denied', 'different registered app restricted by policy'),
                            ('marker', 'expected single-line UTF-8 body of GET /')]:
        parser.add_argument('--' + name, required=True, help=help_text)
    args = parser.parse_args()
    if args.allowed == args.denied or not args.marker or '\n' in args.marker or '\r' in args.marker:
        parser.error('use distinct app names and a nonempty single-line upstream marker')
    auth = context(args.ca, 'pathward-auth', args.cert, args.key)

    def issue(app, status, limit):
        return request(args.proxy, auth, 'pathward-auth', 'POST', '/auth/v1/issue/tls/app',
                       status, limit, json.dumps({'app_name': app, 'ttl_secs': 60}))

    issue(args.denied, 403, 0)
    print(f'{args.denied}: HTTP 403 at app issuance')
    issued = json.loads(issue(args.allowed, 200, 1024 * 1024))
    # Keep the route-scoped private key inside a private directory only until OpenSSL loads it.
    with tempfile.TemporaryDirectory() as private:
        cert, key = Path(private) / 'app.pem', Path(private) / 'app.key'
        cert.write_text(issued['cert_pem'])
        key.write_text(issued['key_pem'])
        app = context(args.ca, 'pathward-proxy-app', cert, key)
    marker = args.marker.encode()
    data = request(args.proxy, app, 'pathward-proxy-app', 'GET', '/', 200, len(marker) + 2)
    if data not in (marker, marker + b'\n', marker + b'\r\n'):
        raise SystemExit('HTTP 200 but the expected upstream marker did not match')
    print(f'{args.allowed}: HTTP 200 at issuance; HTTP 200 and expected marker at upstream')


if __name__ == '__main__':
    main()
