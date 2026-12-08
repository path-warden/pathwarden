"""HTTPS provider contract for the isolated lab. No upstream URL or proxy."""
import argparse
import json
import pathlib
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from .control import serve_both
from .fixture import FixtureError, ManagementFixture
from . import github_fixture


class Handler(BaseHTTPRequestHandler):
    def parse_request(self):
        if not super().parse_request():
            return False
        path = urlsplit(self.path).path
        membership = self.command == 'GET' and path in ('/api/v3/user', '/api/v3/user/orgs', '/api/v3/user/teams')
        if path.startswith(("/api/", "/oauth2/")) and not membership:
            # Count rejected and unsupported management verbs; GHES membership is read-only login traffic.
            self.server.fixture.management_requests += 1
        return True

    def reply(self, status, value=None, headers=None):
        body = json.dumps(value).encode() if value is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for name, val in (headers or {}).items():
            self.send_header(name, val)
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        length = int(self.headers.get("Content-Length", 0))
        if not 0 < length <= 32768:
            raise ValueError("invalid body length")
        return self.rfile.read(length).decode()

    def page(self, url, rows):
        query = parse_qs(url.query)
        after = int(query.get("after", ["0"])[0])
        limit = int(query.get("limit", ["200"])[0])
        if after < 0 or not 1 <= limit <= 200:
            raise ValueError("invalid page")
        size = 1 if self.server.fixture.faults.single_row_pages else limit
        end = after + size
        link = {"Link": f'<{self.server.fixture.origin}{url.path}?after={end}&limit={limit}>; rel="next"'} if end < len(rows) else {}
        return self.reply(200, rows[after:end], link)

    def dispatch(self):
        f = self.server.fixture
        if self.headers.get("Host") != urlsplit(f.origin).netloc:
            raise FixtureError(403, "origin_denied", "unexpected authority")
        url = urlsplit(self.path)
        if url.path.startswith(("/login/oauth/", "/api/v3/")):
            return github_fixture.dispatch(self, url)
        if self.command == "GET" and url.path == "/saml/metadata" and self.server.saml_metadata is not None:
            body = self.server.saml_metadata.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "application/samlmetadata+xml")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.command == "POST" and url.path == "/oauth2/v1/token":
            form = parse_qs(self.body(), strict_parsing=True)
            if (form.get("grant_type") != ["client_credentials"] or form.get("client_assertion_type") !=
                    ["urn:ietf:params:oauth:client-assertion-type:jwt-bearer"]):
                raise ValueError("unsupported grant")
            token = f.token(form["client_assertion"][0], form["scope"][0])
            return self.reply(200, {"token_type": "Bearer", "access_token": token, "expires_in": 300})
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            raise FixtureError(401, "invalid_token", "missing bearer")
        token = auth[7:]
        match self.command, url.path.strip("/").split("/"):
            case "GET", ["api", "v1", collection] if collection in ("apps", "groups"):
                f._auth(token, f"okta.{collection}.read")
                rows = f.apps if collection == "apps" else f.groups
                f._record("read", "GET", url.path, 200)
                return self.page(url, [rows[key] for key in sorted(rows)])
            case "POST", ["api", "v1", "apps", app, "users"]:
                obj = json.loads(self.body())
                if obj.get("scope", "USER") != "USER":
                    raise ValueError("expected direct assignment")
                f.assign_app_user(token, app, obj["id"])
                return self.reply(200, {"id": obj["id"], "scope": "USER"})
            case "DELETE", ["api", "v1", "apps", app, "users", user]:
                f.remove_app_user(token, app, user)
                return self.reply(204)
            case "GET", ["api", "v1", "apps", app, "users", user]:
                rows = f.effective_app_users(token, app)
                row = next((row for row in rows if row["id"] == user), None)
                if row is None:
                    f._record("read", "GET", url.path, 404)
                    raise FixtureError(404, "E0000007", "assignment not found")
                f._record("read", "GET", url.path, 200)
                return self.reply(200, {"id": row["id"], "scope": row["scope"]})
            case "GET", ["api", "v1", "apps", app, "users"]:
                q = parse_qs(url.query)
                limit = int(q.get("limit", ["2"])[0])
                rows, nxt = f.app_users(token, app, after=int(q.get("after", ["0"])[0]), limit=limit)
                headers = {"Link": f'<{f.origin}{url.path}?after={nxt}&limit={limit}>; rel="next"'} if nxt else {}
                return self.reply(200, [{"id": r["id"], "scope": r["scope"]} for r in rows], headers)
            case "GET", ["api", "v1", "groups", group, "users"]:
                return self.page(url, [f.users[i] for i in f.group_membership(token, group)])
            case "GET", ["api", "v1", "users", user] if user in f.users:
                f._auth(token, "okta.users.read")
                if f.faults.deny_users:
                    raise FixtureError(403, "insufficient_scope", "user reader temporarily denied")
                if f.faults.malformed_user:
                    return self.reply(200, {"id": user})
                if f.faults.mismatch_user:
                    return self.reply(200, {"id": "00u-mismatch", "status": f.users[user]["status"]})
                return self.reply(200, f.user_snapshot(user))
            case "PUT", ["api", "v1", "groups", group, "users", user]:
                f.add_group_member(token, group, user)
                return self.reply(204)
            case "DELETE", ["api", "v1", "groups", group, "users", user]:
                f.remove_group_member(token, group, user)
                return self.reply(204)
        raise FixtureError(404, "E0000007", "resource not found")

    def handle_request(self):
        try:
            self.dispatch()
        except FixtureError as error:
            if error.status != 599:  # Lost response after commit: close without an HTTP reply.
                self.reply(error.status, {"errorCode": error.code, "errorSummary": error.message},
                           {"Retry-After": "1"} if error.status == 429 else {})
        except (KeyError, TypeError, ValueError):
            self.reply(400, {"errorCode": "invalid_request"})

    do_GET = do_POST = do_PUT = do_DELETE = handle_request

    def log_message(self, *_):
        pass  # Do not log assertions or bearer tokens.


def serve(fixture, cert, key, host="127.0.0.1", port=0, *, metadata=None):
    origin = urlsplit(fixture.origin)
    if (origin.scheme != "https" or origin.hostname not in {"127.0.0.1", "provider.test"}
            or origin.username or origin.password or origin.path or origin.query or origin.fragment
            or (host != "127.0.0.1" and (host, origin.hostname) != ("0.0.0.0", "provider.test"))):
        raise ValueError("only local fixture origins supported")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server = ThreadingHTTPServer((host, port), Handler)
    server.fixture = fixture
    server.saml_metadata = pathlib.Path(metadata) if metadata is not None else None
    server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for flag in ("cert", "key", "origin", "reader-public-key", "writer-public-key", "saml-metadata"):
        parser.add_argument("--" + flag, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9443)
    args = parser.parse_args()
    fixture = ManagementFixture({"reader": args.reader_public_key, "writer": args.writer_public_key}, origin=args.origin)
    with serve(fixture, args.cert, args.key, args.host, args.port, metadata=args.saml_metadata) as server:
        serve_both(server, "/tmp/okta-fixture-control.sock")
