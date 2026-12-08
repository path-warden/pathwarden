#!/usr/bin/env python3
"""Disposable Entra-shaped OIDC + Graph fixture; binds only on the internal network."""
from __future__ import annotations
import base64, hashlib, html, json, secrets, ssl, subprocess, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
READER = "33333333-2222-3333-4444-555555555555"
CALLBACK = "https://pw.test/web/sso/test-entra/callback"
ISSUER = f"https://login.microsoftonline.com/{TENANT}/v2.0"
OID = "99999999-8888-7777-6666-555555555555"
KEY = "/tls/entra.key"
CERT = "/tls/entra.crt"
GRAPH_TOKEN = secrets.token_urlsafe(32)
ENTITLED = "12345678-1234-1234-1234-123456789abc"
GROUPS = [f"00000000-0000-0000-0000-{i:012d}" for i in range(205)] + [ENTITLED]
TX = {}
COLLECTION = f"/v1.0/users/{OID}/transitiveMemberOf/microsoft.graph.group"
modulus = subprocess.check_output(["openssl", "rsa", "-in", KEY, "-modulus", "-noout"]).strip().split(b"=")[1]


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def sign(payload: dict) -> str:
    head = b64(json.dumps({"alg":"RS256", "typ":"JWT", "kid":"offline-entra"}, separators=(",", ":")).encode())
    body = b64(json.dumps(payload, separators=(",", ":")).encode())
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", KEY], input=f"{head}.{body}".encode(), stdout=subprocess.PIPE, check=True).stdout
    return f"{head}.{body}.{b64(sig)}"


def token(code, verifier):
    challenge, nonce, expiry = TX.pop(code)
    if expiry < time.monotonic() or not verifier or b64(hashlib.sha256(verifier.encode()).digest()) != challenge:
        raise ValueError("invalid authorization code transaction")
    now = int(time.time())
    return sign({"iss": ISSUER, "aud": CLIENT, "sub": OID, "oid": OID, "tid": TENANT,
                 "preferred_username": "entra.operator", "name": "Offline Entra Operator",
                 "_claim_names": {"groups": "src1"}, "_claim_sources": {"src1": {"endpoint": "https://graph.microsoft.com/v1.0/users/%s/transitiveMemberOf/microsoft.graph.group" % OID}},
                 "iat": now, "nbf": now - 1, "exp": now + 300, "nonce": nonce})


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(10)
        self.request = ctx.wrap_socket(self.request, server_side=True)
        super().setup()
    def log_message(self, *_): pass
    def log_request(self, code="-", size="-"):
        path = self.path.partition("?")[0]
        stage = ("discovery" if path.endswith("openid-configuration") else "jwks" if path.endswith("/keys")
                 else "token" if path.endswith("/token") else "groups" if path == COLLECTION else "browser")
        print(f"Entra fixture: {stage} {code}", flush=True)
    def send_json(self, status, value):
        raw = json.dumps(value).encode(); self.send_response(status); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        path, _, query = self.path.partition("?"); q = urllib.parse.parse_qs(query)
        if path == f"/{TENANT}/v2.0/.well-known/openid-configuration":
            return self.send_json(200, {"issuer": ISSUER, "authorization_endpoint": ISSUER + "/authorize", "token_endpoint": f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token", "jwks_uri": ISSUER + "/discovery/v2.0/keys", "userinfo_endpoint": "https://graph.microsoft.com/oidc/userinfo", "token_endpoint_auth_methods_supported": ["client_secret_post"], "code_challenge_methods_supported":["S256"]})
        if path == f"/{TENANT}/v2.0/discovery/v2.0/keys":
            return self.send_json(200, {"keys": [{"kty":"RSA", "use":"sig", "alg":"RS256", "kid":"offline-entra", "e":"AQAB", "n":b64(bytes.fromhex(modulus.decode()))}]})
        if path.endswith("/authorize"):
            required = ("client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method", "nonce")
            if (any(k not in q for k in required) or q["client_id"] != [CLIENT] or q["redirect_uri"] != [CALLBACK]
                    or q["code_challenge_method"] != ["S256"]):
                return self.send_json(400, {"error":"invalid_request"})
            fields = {k: q[k][0] for k in ("client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method", "nonce")}
            body = "<form method='post' action='/login'>" + "".join(f"<input type='hidden' name='{html.escape(k)}' value='{html.escape(v)}'>" for k,v in fields.items()) + "<input name='username' value='entra.operator'><input name='password' value='synthetic-entra-password'><button id='idp-submit'>Sign in</button></form>"
            raw = ("<!doctype html><title>Offline Entra</title>" + body).encode(); self.send_response(200); self.send_header("Content-Type","text/html"); self.send_header("Content-Length",str(len(raw))); self.end_headers(); self.wfile.write(raw); return
        if path == COLLECTION and self.headers.get("Host") == "graph.microsoft.com":
            if self.headers.get("Authorization") != f"Bearer {GRAPH_TOKEN}":
                return self.send_json(401, {"error":"invalid_token"})
            skip = int(q.get("$skiptoken", ["0"])[0])
            out = {"value":[{"id":g,"groupTypes":[],"securityEnabled":True} for g in GROUPS[skip:skip+100]]}
            if skip + 100 < len(GROUPS):
                out["@odata.nextLink"] = f"https://graph.microsoft.com{COLLECTION}?$skiptoken={skip+100}"
            return self.send_json(200, out)
        return self.send_json(404, {"error":"not_found"})
    def do_POST(self):
        path, _, _ = self.path.partition("?"); n = int(self.headers.get("Content-Length", "0")); form = urllib.parse.parse_qs(self.rfile.read(n).decode())
        value = lambda name: form.get(name, [""])[0]
        if path == "/login":
            if (value("client_id") != CLIENT or value("redirect_uri") != CALLBACK or value("code_challenge_method") != "S256"
                    or value("username") != "entra.operator" or value("password") != "synthetic-entra-password"):
                return self.send_json(403, {"error":"access_denied"})
            code = secrets.token_urlsafe(24)
            TX[code] = (value("code_challenge"), value("nonce"), time.monotonic()+120)
            location = CALLBACK + "?" + urllib.parse.urlencode({"code":code, "state":value("state")})
            self.send_response(302); self.send_header("Location", location); self.end_headers(); return
        if path == f"/{TENANT}/oauth2/v2.0/token":
            if value("grant_type") == "client_credentials":
                if (value("client_id"), value("client_secret"), value("scope")) != (READER, "synthetic-graph-reader", "https://graph.microsoft.com/.default"):
                    return self.send_json(403, {"error":"invalid_client"})
                return self.send_json(200, {"token_type":"Bearer", "access_token":GRAPH_TOKEN, "expires_in":300})
            if (value("grant_type"), value("client_id"), value("client_secret"), value("redirect_uri")) != ("authorization_code", CLIENT, "synthetic-entra-login", CALLBACK):
                return self.send_json(403, {"error":"invalid_client"})
            try: signed = token(value("code"), value("code_verifier"))
            except (ValueError, KeyError): return self.send_json(400, {"error":"invalid_grant"})
            return self.send_json(200, {"token_type":"Bearer", "access_token":"not-a-graph-token", "id_token":signed, "expires_in":300})
        return self.send_json(404, {"error":"not_found"})


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERT, KEY)
# Browser preconnects must not block the verifier's concurrent token and directory requests.
server = ThreadingHTTPServer(("0.0.0.0", 443), Handler)
server.serve_forever()
