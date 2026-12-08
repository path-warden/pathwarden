import base64
import http.client
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import unittest
import urllib.parse
import uuid

from .fixture import ManagementFixture
from .launch import serve


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


class ManagementContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        for role in ("reader", "writer"):
            openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", cls.root / role)
            openssl("pkey", "-in", cls.root / role, "-pubout", "-out", cls.root / (role + ".pem"))
        openssl("req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
                "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                "-keyout", cls.root / "tls.key", "-out", cls.root / "tls.crt")

    def setUp(self):
        self.f = ManagementFixture({r: self.root / (r + ".pem") for r in ("reader", "writer")})
        server = serve(self.f, self.root / "tls.crt", self.root / "tls.key")
        self.port = server.server_port
        self.f.origin = f"https://127.0.0.1:{self.port}"
        self.f.token_audience = self.f.origin + "/oauth2/v1/token"
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, timeout=5,
                context=ssl.create_default_context(cafile=str(self.root / "tls.crt")))
        try:
            conn.request(method, path, body, headers or {})
            res = conn.getresponse()
            raw = res.read()
            return res.status, res.headers, json.loads(raw) if raw else None
        finally:
            conn.close()

    def assertion(self, role, signer=None):
        def enc(b): return base64.urlsafe_b64encode(b).rstrip(b"=")
        claims = {"iss": role, "sub": role, "aud": self.f.token_audience, "exp": self.f.now + 60,
                  "iat": self.f.now, "jti": uuid.uuid4().hex}
        message = enc(json.dumps({"alg": "RS256", "kid": role}, separators=(",", ":")).encode()) + b"." + enc(json.dumps(claims).encode())
        return (message + b"." + enc(openssl("dgst", "-sha256", "-sign", self.root / (signer or role),
                                              data=message))).decode()

    def exchange(self, assertion, scopes):
        return self.request("POST", "/oauth2/v1/token", urllib.parse.urlencode({
            "grant_type": "client_credentials", "scope": scopes, "client_assertion": assertion,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}),
            {"Content-Type": "application/x-www-form-urlencoded"})

    def bearer(self, role, scopes):
        status, _, obj = self.exchange(self.assertion(role), scopes)
        self.assertEqual(status, 200)
        return {"Authorization": "Bearer " + obj["access_token"]}

    def test_registered_keys_scopes_and_replay(self):
        a = self.assertion("reader")
        self.assertEqual(self.exchange(a, "okta.apps.read")[0], 200)
        self.assertEqual(self.exchange(a, "okta.apps.read")[0], 401)
        self.assertEqual(self.exchange(self.assertion("writer", signer="reader"), "okta.apps.manage")[0], 401)
        self.assertEqual(self.exchange(self.assertion("reader"), "okta.apps.manage")[0], 403)
        self.assertEqual(self.f.management_requests, 4)

    def test_assign_page_fault_readback_and_reset(self):
        r = self.bearer("reader", "okta.apps.read")
        w = self.bearer("writer", "okta.apps.manage")
        path = f"/api/v1/apps/{self.f.APP}/users"
        body = '{"id":"00u-carol","scope":"USER"}'
        self.assertEqual(self.request("POST", path, body, r)[0], 403)
        self.f.faults.lose_next_write_response = True
        with self.assertRaises(http.client.RemoteDisconnected):
            self.request("POST", path, body, w)
        status, headers, rows = self.request("GET", path + "?limit=1", headers=r)
        self.assertEqual((status, rows[0]["scope"]), (200, "USER"))
        link = headers["Link"].split(">")[0][1:]
        self.assertTrue(link.startswith(self.f.origin + path + "?"))
        self.f.faults.partial_page = 1
        self.assertEqual(self.request("GET", link.removeprefix(self.f.origin), headers=r)[0], 503)
        self.f.faults.partial_page = None
        rows = self.request("GET", path + "?limit=10", headers=r)[2]
        self.assertEqual({row["id"]: row["scope"] for row in rows},
                         {"00u-bob": "USER", "00u-alice": "GROUP", "00u-carol": "USER"})
        self.assertEqual([e.method for e in self.f.read_journal() if e.operation == "write"], ["POST"])
        self.f.reset()
        self.assertEqual(self.request("GET", path, headers=r)[0], 401)
        self.assertNotIn((self.f.APP, "00u-carol"), self.f.app_direct_edges)
