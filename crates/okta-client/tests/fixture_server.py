#!/usr/bin/env python3
import base64, json, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "test"))
from okta.management.fixture import ManagementFixture
from okta.management.launch import Handler, serve
from urllib.parse import urlsplit, parse_qs
from datetime import datetime, timezone
from okta.management.control import serve_both

class TelemetryHandler(Handler):
    """Only the fixture's signed OAuth grant and reviewed GETs are accepted."""
    def dispatch(self):
        url = urlsplit(self.path)
        if (self.command, url.path) == ("POST", "/oauth2/v1/token"):
            return super().dispatch()
        if self.command != "GET":
            return self.reply(405)
        f = self.server.fixture
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        if url.path == "/api/v1/logs":
            f._auth(token, "okta.logs.read")
            q = parse_qs(url.query)
            if q.get("after") == ["expired"]:
                return self.reply(410)
            if "after" not in q and (q.get("sortOrder") != ["ASCENDING"] or "T" not in q["since"][0]):
                return self.reply(400)
            rows = [] if "after" in q else [{
                "published": datetime.now(timezone.utc).isoformat(), "actor": {"id": "00u-synthetic", "type": "User", "alternateId": "private@example.test"},
                "uuid": "4c617a9d-717a-4064-bbf9-934600c95acc", "eventType": "user.session.start",
                "debugContext": {"credential": "NEVER-STORE"},
            }]
            return self.reply(200, rows, {"Link": f'<{f.origin}/api/v1/logs?after=opaque>; rel="next"'})
        if url.path.endswith("/roles"):
            f._auth(token, "okta.roles.read")
            return self.reply(200, [{"id":"assignment-1","type":"APP_ADMIN","assignmentType":"USER","status":"ACTIVE"}])
        if url.path == "/api/v1/api-tokens":
            f._auth(token, "okta.apiTokens.read")
            return self.reply(200, [{"id":"token-1","userId":"00u-token-only","name":"NEVER-STORE"}])
        if url.path == f"/api/v1/apps/{f.APP}/users":
            return super().dispatch()
        return self.reply(404)

def run(*args):
    return subprocess.run(args, check=True, capture_output=True).stdout

def jwk(pub, kid):
    text = run("openssl", "rsa", "-pubin", "-in", str(pub), "-text", "-noout").decode()
    lines = text.splitlines(); modulus = []
    reading = False
    exponent = None
    for line in lines:
        s = line.strip()
        if s.startswith("Modulus:"):
            reading = True; continue
        if reading and s.startswith("Exponent:"):
            exponent = int(s.split(":", 1)[1].strip().split()[0]); break
        if reading and s:
            modulus.extend(s.replace(":", "").split())
    raw = bytes.fromhex("".join(modulus)).lstrip(b"\0")
    enc = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    return {"kty": "RSA", "n": enc(raw), "e": enc(exponent.to_bytes((exponent.bit_length()+7)//8, "big")), "kid": kid}

def main(out):
    out = Path(out); out.mkdir(parents=True, exist_ok=True)
    key = out / "reader"; pub = out / "reader.pem"
    run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(key))
    run("openssl", "pkey", "-in", str(key), "-pubout", "-out", str(pub))
    replacement = out / "reader-new"; replacement_pub = out / "reader-new.pem"
    run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(replacement))
    run("openssl", "pkey", "-in", str(replacement), "-pubout", "-out", str(replacement_pub))
    writer = out / "writer"; writer_pub = out / "writer.pem"
    run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(writer))
    run("openssl", "pkey", "-in", str(writer), "-pubout", "-out", str(writer_pub))
    cert = out / "tls.crt"; tlskey = out / "tls.key"
    run("openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1", "-subj", "/CN=localhost", "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", str(tlskey), "-out", str(cert))
    f = ManagementFixture({"reader": [pub, replacement_pub], "writer": writer_pub}, origin="https://127.0.0.1")
    if "--fail-second-page" in sys.argv[2:]:
        f.faults.partial_page = 1
    if "--mismatch-user" in sys.argv[2:]:
        f.faults.mismatch_user = True
    if "--malformed-user" in sys.argv[2:]:
        f.faults.malformed_user = True
    if "--deny-users" in sys.argv[2:]:
        f.faults.deny_users = True
    if "--suspended" in sys.argv[2:]:
        f.users["00u-bob"]["status"] = "SUSPENDED"
    if "--unknown-status" in sys.argv[2:]:
        f.users["00u-bob"]["status"] = "ALIEN"
    server = serve(f, cert, tlskey, port=0)
    if "--telemetry" in sys.argv[2:]:
        f._keys["telemetry"] = replacement_pub
        f.READER_SCOPE = {"okta.logs.read", "okta.roles.read", "okta.apps.read", "okta.apiTokens.read"}
        f.faults.single_row_pages = True
        server.RequestHandlerClass = TelemetryHandler
    f.origin = f"https://127.0.0.1:{server.server_port}"
    f.token_audience = f.origin + "/oauth2/v1/token"
    metadata = {"origin": f.origin, "key": key.read_text(), "replacement_key": replacement.read_text(), "ca": cert.read_text(), "jwk": jwk(pub, "reader"), "replacement_jwk": jwk(replacement_pub, "reader-new"), "app": f.APP, "control_socket": str(out / "control.sock")}
    metadata.update(writer_key=writer.read_text(), writer_jwk=jwk(writer_pub, "writer"))
    tmp = out / "metadata.tmp"
    tmp.write_text(json.dumps(metadata))
    tmp.rename(out / "metadata.json")
    try:
        serve_both(server, str(out / "control.sock"))
    finally:
        server.server_close()

if __name__ == "__main__": main(sys.argv[1])
