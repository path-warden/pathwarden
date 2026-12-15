#!/usr/bin/env python3
"""Disposable TCP connector/relay qualification on the two-pod Helm+Postgres Lab."""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
TESTS = ROOT / "deploy/scripts/tests"
sys.path.insert(0, str(TESTS))
spec = importlib.util.spec_from_file_location("cluster_ha", TESTS / "cluster-ha-install.py")
cluster = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cluster)
from ha_access import Access

CONSUMER = r'''import hashlib,json,socket,sys
body=sys.argv[1].encode()+b"\n"
with socket.create_connection(("connector",9101),timeout=8) as s:
 s.sendall(body)
 with s.makefile("rb") as response: got=response.readline(len(body)+1)
if got!=body: raise SystemExit("TCP response mismatch")
print(json.dumps({"nonce_sha256":hashlib.sha256(body).hexdigest(),"bytes":len(body)}))
'''


def run(*args, env=None, timeout=180):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE, env=env, timeout=timeout)


def mint_token(lab, helper, pg_port):
    env = {**os.environ, "WI11_PG_PASSWORD": (lab.work / "pg-password").read_text()}
    token = run(str(helper), str(pg_port), env=env).stdout.strip()
    if not token or any(c not in "0123456789abcdef" for c in token):
        raise RuntimeError("scoped helper returned malformed token")
    return token


def install_connector(lab, image, token):
    token_path = lab.work / "connector-token"
    token_path.write_text(token)
    lab.secret("connector-token", {"token": token_path})
    lab.k("create", "configmap", "connector-ca", "--from-file=ca.pem=" + str(lab.ca))
    values = {
        "image": {"ref": image, "pullPolicy": "Never"},
        "proxyAddr": lab.host + ":443", "proxySNI": lab.host,
        "botName": "tcp-bot", "tokenSecret": {"name": "connector-token", "key": "token"},
        "caConfigMap": {"name": "connector-ca", "key": "ca.pem"},
        "persistence": {"size": "1Gi"},
        "apps": [{"name": "wp7-app", "roles": ["wp7-access"], "port": 9101,
                  "consumerMatchLabels": {"wi11-client": "tcp"}}],
    }
    values_path = lab.work / "connector-values.json"
    values_path.write_text(json.dumps(values))
    chart = ROOT / "deploy/helm/pathwarden-connector"
    run("helm", "-n", lab.ns, "install", "connector", str(chart), "-f", str(values_path), "--wait", "--timeout=120s")
    lab.k("wait", "--for=condition=Ready", "pod", "-l", "app.kubernetes.io/instance=connector", "--timeout=90s", timeout=95)


def start_consumer(lab):
    lab.manifest({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "tcp-consumer", "labels": {"wi11-client": "tcp"}},
                  "spec": {"automountServiceAccountToken": False, "restartPolicy": "Never",
                           "securityContext": {"runAsNonRoot": True, "runAsUser": 65532},
                           "containers": [{"name": "consumer", "image": lab.python_image,
                                           "command": ["sleep", "1800"]}]}})
    lab.k("wait", "--for=condition=Ready", "pod/tcp-consumer", "--timeout=120s", timeout=125)


def wait_for_forward(lab):
    # Deployment readiness means the connector process started, not that its bot
    # has obtained application credentials. Do not send any application bytes yet.
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            sockets = lab.k("exec", "deploy/connector", "-c", "connector", "--", "cat", "/proc/net/tcp", "/proc/net/tcp6", timeout=5)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            sockets = ""
        if any(len(row) >= 4 and row[1].endswith(":238D") and row[3] == "0A" for row in map(str.split, sockets.splitlines())):
            return
        time.sleep(1)
    raise RuntimeError("scoped connector never opened TCP port 9101")


def consumer_round_trip(lab, label):
    nonce = f"tcp-{label}-{secrets.token_hex(16)}"
    raw = lab.k("exec", "tcp-consumer", "--", "python3", "-c", CONSUMER, nonce)
    body = (nonce + "\n").encode()
    digest = hashlib.sha256(body).hexdigest()
    if json.loads(raw) != {"nonce_sha256": digest, "bytes": len(body)}:
        raise RuntimeError(f"{label} caller response mismatch")
    if lab.k("logs", "origin").splitlines().count("open " + body.hex()) != 1:
        raise RuntimeError(f"{label} expected exactly one matching receiver observation")
    return {"label": label, "nonce_sha256": digest, "bytes": len(body), "receiver_observations": 1}


def container(lab, release):
    [pod] = json.loads(lab.k("get", "pods", "-l", "app.kubernetes.io/instance=" + release, "-o", "json"))["items"]
    [status] = pod["status"]["containerStatuses"]
    return pod["metadata"]["uid"], status["containerID"], status["imageID"]


def qualify(args):
    run("cargo", "build", "--locked", "-p", "pathward-server", "--example", "qualification_bot_token")
    metadata = json.loads(run("cargo", "metadata", "--format-version=1", "--no-deps").stdout)
    helper = Path(metadata["target_directory"]) / "debug/examples/qualification_bot_token"
    with tempfile.TemporaryDirectory(prefix="wi11-tcp-") as directory, contextlib.ExitStack() as stack:
        work = Path(directory)
        lab = cluster.Lab(args, work, stack)
        lab.prepare(client_bridge=False)
        lab.a = lab.forward(lab.pod("a")["metadata"]["name"], 8443)
        access = Access(lab)
        access.login_admin(lab.a)
        access.manage("/admin/v1/roles", {"name": "wp7-access", "allow": [{"resources": ["app"], "actions": ["read", "connect"]}]})
        access.provision_relay()
        pg_port = lab.forward("pg", 5432)
        token = mint_token(lab, helper, pg_port)
        install_connector(lab, args.connector, token)
        start_consumer(lab)
        wait_for_forward(lab)
        before = consumer_round_trip(lab, "before")
        counts = {replica: lab.connected_relays(replica) for replica in ("a", "b")}
        if sorted(counts.values()) != [0, 1]:
            raise RuntimeError(f"no exclusive relay owner: {counts}")
        owner = next(replica for replica, count in counts.items() if count == 1)
        survivor = "b" if owner == "a" else "a"
        original = lab.pod(survivor)
        relay, connector = (container(lab, release) for release in ("agent", "connector"))
        victim = lab.pod(owner)["metadata"]["name"]
        started = time.monotonic()
        lab.scale(owner, 0)
        lab.k("wait", "--for=delete", "pod/" + victim, "--timeout=75s", timeout=80)
        deadline = started + 30
        while time.monotonic() < deadline and lab.connected_relays(survivor) != 1:
            time.sleep(.25)
        if lab.connected_relays(survivor) != 1:
            raise RuntimeError("relay did not reconnect on survivor")
        after = consumer_round_trip(lab, "after-loss")
        elapsed = time.monotonic() - started
        if (lab.pod(survivor)["metadata"]["uid"] != original["metadata"]["uid"] or
                container(lab, "agent") != relay or container(lab, "connector") != connector):
            raise RuntimeError("failover replaced the surviving Auth, connector, or relay")
        result = {"before": before, "after": after, "owner": owner, "survivor": survivor,
                  "loss_to_verified_traffic_seconds": round(elapsed, 3), "connector_image": args.connector,
                  "server_image": args.server, "relay_image": args.relay, "postgres_image": args.postgres,
                  "image_ids": {"relay": relay[2], "connector": connector[2],
                                "auth": original["status"]["containerStatuses"][0]["imageID"]},
                  "scopes": {"bot": "tcp-bot", "role": "wp7-access", "app": "wp7-app"}}
        print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for key in ("server", "relay", "python", "connector"):
        parser.add_argument("--" + key, required=True)
    parser.add_argument("--postgres", default="postgres:16-alpine")
    args = parser.parse_args()
    if not Path(os.environ.get("KUBECONFIG", "")).is_file():
        parser.error("KUBECONFIG must select the disposable cluster")
    os.umask(0o077)
    qualify(args)
