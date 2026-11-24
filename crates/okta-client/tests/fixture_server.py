#!/usr/bin/env python3
import base64, json, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "test"))
from okta.management.fixture import ManagementFixture
from okta.management.launch import serve
from okta.management.control import serve_both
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
