#!/usr/bin/env python3
"""Install the two public charts into a fresh local k3s node; exercise real sidecars.
Requires Linux, Docker (privileged disposable k3s node, NO host mounts), Helm 3, Go,
Cargo, PyYAML, OpenSSL, strip, and the locally cached base images used below. Never uses a host context.
"""

import json
import hashlib
import os
from pathlib import Path
import base64
import secrets
import subprocess as sp
import tempfile
from string import Template
import time


ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "deploy/helm"
NS = "wi10"
HELM = os.environ.get("HELM", "helm")


def run(*args, data=None, quiet=False):
    return sp.run(args, input=data, stdout=sp.PIPE if quiet else None, check=True).stdout


def until(probe, description, seconds=45):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if probe():
            return
        time.sleep(0.5)
    raise RuntimeError(f"timed out: {description}")


def qualify(tmp):
    tag = secrets.token_hex(5)
    image = "localhost/wi10:1." + tag
    pause = "localhost/wi10-pause:1." + tag
    server_image = "localhost/wi10-server:1." + tag
    node = "pw-wi10-" + tag
    docker = ["docker", "exec", "-i", node]
    k = [*docker, "kubectl", "--request-timeout=20s"]
    ns = [*k, "-n", NS]
    admin = "/var/lib/pathwarden/test-admin"
    auth = [*ns, "exec", "-i", "deploy/authority", "--"]
    ctl = [
        *auth,
        "pathwardctl",
        "--proxy-addr",
        "authority.wi10.test:8443",
        "--cert",
        admin + "/admin-cert.pem",
        "--key",
        admin + "/admin-key.pem",
        "--trust",
        admin + "/trust.json",
    ]

    def apply(obj):
        run(*ns, "create", "-f", "-", data=json.dumps(obj).encode(), quiet=True)

    def inspect(*cmd):
        return run(*ns, *cmd, quiet=True).decode().strip()

    def write_in_auth(name, obj):
        path = "/var/lib/pathwarden/" + name + ".json"
        run(
            *auth,
            "sh",
            "-c",
            'cat > "$1"',
            "qualification",
            path,
            data=json.dumps(obj).encode(),
        )
        return path

    def install(release, chart, values):
        run(
            HELM,
            "--kubeconfig",
            str(tmp / "config"),
            "install",
            release,
            str(CHART / chart),
            "-n",
            NS,
            "-f",
            "-",
            data=json.dumps(values).encode(),
            quiet=True,
        )
    def upgrade(release, chart, values):
        run(
            HELM,
            "--kubeconfig",
            str(tmp / "config"),
            "upgrade",
            release,
            str(CHART / chart),
            "-n",
            NS,
            "--reuse-values",
            "-f",
            "-",
            data=json.dumps(values).encode(),
            quiet=True,
        )


    initial = ROOT / "test/native-workload-issuer"
    run(
        "cargo",
        "build",
        "--locked",
        "-p",
        "pw-connector-bin",
        "-p",
        "pathward-server",
        "-p",
        "pathwardctl",
        "-p",
        "pathward",
    )
    target = (
        Path(
            json.loads(run("cargo", "metadata", "--no-deps", "--format-version=1", quiet=True))[
                "target_directory"
            ]
        )
        / "debug"
    )
    context = tmp / "context"
    context.mkdir()
    for binary in ("connector", "pathward", "pathward-server", "pathwardctl"):
        run("strip", "-o", context / binary, target / binary)
    sp.run(
        ["go", "test", "-mod=readonly", "-c", "-o", str(context / "probe")],
        cwd=initial,
        env={**os.environ, "CGO_ENABLED": "0"},
        check=True,
    )
    try:
        # Both fixture images run the freshly built Rust programs. The stock SDK test binary is
        # also present so kubectl can invoke it in each actual UID/mount namespace.
        (context / "Dockerfile").write_text(
            'FROM cgr.dev/chainguard/wolfi-base:latest AS agent\nCOPY --chmod=0555 connector probe /usr/local/bin/\nENTRYPOINT ["/usr/local/bin/connector"]\nFROM agent AS server\nCOPY --chmod=0555 pathward-server pathwardctl pathward /usr/local/bin/\nENTRYPOINT ["/usr/local/bin/pathward-server"]\n'
        )
        for stage, name in [("agent", image), ("server", server_image)]:
            run(
                "docker",
                "build",
                "--network=none",
                "--target",
                stage,
                "-t",
                name,
                str(context),
                quiet=True,
            )
        run(
            "docker",
            "build",
            "--network=none",
            "-t",
            pause,
            "-",
            data=b'FROM busybox:1.37.0\nENTRYPOINT ["sleep","infinity"]\n',
            quiet=True,
        )
        run(
            "docker",
            "run",
            "-d",
            "--pull=never",
            "--privileged",
            "--name",
            node,
            "--tmpfs",
            "/run",
            "--tmpfs",
            "/var/run",
            "--cgroupns=private",
            "-p",
            "127.0.0.1::6443",
            os.environ.get("K3S_IMAGE", "rancher/k3s:v1.36.4-k3s1"),
            "server",
            "--disable=traefik,servicelb,coredns,metrics-server,local-storage",
            "--disable-network-policy",
            "--pause-image=" + pause,
            quiet=True,
        )
        until(
            lambda: (
                sp.run(
                    [*k, "get", "--raw", "/readyz"],
                    stdout=sp.DEVNULL,
                    stderr=sp.DEVNULL,
                ).returncode
                == 0
            ),
            "isolated API",
        )
        port = run("docker", "port", node, "6443/tcp", quiet=True).decode().strip().split(":")[-1]
        (tmp / "config").write_bytes(
            run(*docker, "cat", "/etc/rancher/k3s/k3s.yaml", quiet=True).replace(
                b"127.0.0.1:6443", ("127.0.0.1:" + port).encode()
            )
        )
        until(
            lambda: bool(run(*k, "get", "nodes", "-o", "name", quiet=True).strip()),
            "kubelet registration",
        )
        run(
            *k,
            "wait",
            "node",
            "--all",
            "--for=condition=Ready",
            "--timeout=60s",
            quiet=True,
        )
        with sp.Popen(["docker", "save", image, server_image, pause], stdout=sp.PIPE) as archive:
            sp.run(
                [*docker, "ctr", "-n", "k8s.io", "images", "import", "-"],
                stdin=archive.stdout,
                stdout=sp.DEVNULL,
                check=True,
            )
            if archive.wait():
                raise RuntimeError("node image import failed")
        run(*k, "create", "namespace", NS, quiet=True)
        run(*ns, "create", "sa", "payments", quiet=True)
        # Only the authority volume is node-local. Connector socket and identity use separate emptyDirs.
        run(*docker, "mkdir", "-p", "/wi10-authority")
        run(*docker, "chown", "65532:65532", "/wi10-authority")
        hostname = inspect("get", "nodes", "-o", "jsonpath={.items[0].metadata.name}")
        apply(
            {
                "apiVersion": "v1",
                "kind": "PersistentVolume",
                "metadata": {"name": "wi10-authority"},
                "spec": {
                    "capacity": {"storage": "1Gi"},
                    "accessModes": ["ReadWriteOnce"],
                    "storageClassName": "wi10",
                    "local": {"path": "/wi10-authority"},
                    "nodeAffinity": {
                        "required": {
                            "nodeSelectorTerms": [
                                {
                                    "matchExpressions": [
                                        {
                                            "key": "kubernetes.io/hostname",
                                            "operator": "In",
                                            "values": [hostname],
                                        }
                                    ]
                                }
                            ]
                        }
                    },
                },
            }
        )
        passwords = {
            k: secrets.token_hex(32) for k in ("join-token", "sealing-key", "admin-password")
        }
        apply(
            {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "authority-secrets"},
                "stringData": passwords,
            }
        )
        issuer = json.loads(inspect("get", "--raw", "/.well-known/openid-configuration"))["issuer"]
        apply(
            {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "issuer-jwks"},
                "immutable": True,
                "data": {"jwks.json": inspect("get", "--raw", "/openid/v1/jwks")},
            }
        )
        until(
            lambda: (
                sp.run(
                    [*ns, "get", "cm", "issuer-jwks"],
                    stdout=sp.DEVNULL,
                    stderr=sp.DEVNULL,
                ).returncode
                == 0
            ),
            "issuer JWKS ConfigMap",
        )
        profile = dict(
            existingConfigMap="issuer-jwks",
            profile="payments",
            revision="1",
            issuer=issuer,
            namespace=NS,
            serviceAccount="payments",
            serviceAccountUID=inspect("get", "sa", "payments", "-o", "jsonpath={.metadata.uid}"),
            bot="payments",
            role="payments-issuer",
            maxFreshnessSecs=600,
        )
        web_key = tmp / "web.key"
        web_crt = tmp / "web.crt"
        web_cfg = tmp / "web.cnf"
        web_cfg.write_text(
            "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=authority.wi10.test\n[ext]\nsubjectAltName=DNS:authority.wi10.test\n"
        )
        run(
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "2",
            "-keyout",
            web_key,
            "-out",
            web_crt,
            "-config",
            web_cfg,
            quiet=True,
        )
        apply(
            {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "ingress-tls"},
                "type": "kubernetes.io/tls",
                "data": {
                    "tls.crt": base64.b64encode(web_crt.read_bytes()).decode(),
                    "tls.key": base64.b64encode(web_key.read_bytes()).decode(),
                },
            }
        )
        install(
            "authority",
            "pathwarden-cluster",
            dict(
                image=dict(ref=server_image, pullPolicy="Never"),
                clusterName="wi10",
                publicAddr="authority.wi10.test:443",
                credentials=dict(existingSecret="authority-secrets"),
                tls=dict(existingSecret="ingress-tls"),
                persistence=dict(storageClass="wi10"),
                workloadIssuer=dict(trustDomain="wi10.test"),
            ),
        )
        # Dial loopback using the authority's authenticated native DNS name. This isolated
        # fixture deliberately runs without CoreDNS or ingress and exports no admin files.
        admin_overlay = {
            "spec": {
                "template": {
                    "spec": {
                        "hostAliases": [{"ip": "127.0.0.1", "hostnames": ["authority.wi10.test"]}],
                        "containers": [
                            {
                                "name": "pathward-server",
                                "env": [
                                    {
                                        "name": "PATHWARD_BOOTSTRAP_ADMIN_DIR",
                                        "value": admin,
                                    }
                                ],
                            }
                        ],
                    }
                }
            }
        }
        run(
            *ns,
            "patch",
            "deploy/authority",
            "--type=strategic",
            "-p",
            json.dumps(admin_overlay),
            quiet=True,
        )
        run(*ns, "rollout", "status", "deploy/authority", "--timeout=75s")
        # First boot intentionally supplied only the explicit trust domain.  The
        # issuer must be usable without chart profiles; add scoped enrollment
        # profiles only in a subsequent reviewed upgrade.
        upgrade(
            "authority",
            "pathwarden-cluster",
            {"workloadIssuer": {"trustDomain": "wi10.test", "kubernetes": profile}},
        )
        run(*ns, "rollout", "status", "deploy/authority", "--timeout=75s")
        native_ca = inspect(
            "exec",
            "deploy/authority",
            "--",
            "/usr/local/bin/pathward-server",
            "--print-public-ca",
        )
        apply(
            {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "ca"},
                "immutable": True,
                "data": {"ca.pem": native_ca + "\n"},
            }
        )
        role = dict(
            name="payments-issuer",
            allow=[
                dict(
                    resources=["workload_identity"],
                    actions=["read", "issue"],
                    labels={"team": "payments"},
                )
            ],
            deny=[],
        )
        run(*ctl, "role", "create", "--file", write_in_auth("role", role), quiet=True)
        manager = dict(
            name="payments-definitions",
            allow=[
                dict(
                    resources=["workload_identity"],
                    actions=["create", "read", "list", "write", "delete"],
                    labels={"team": "payments"},
                )
            ],
            deny=[],
        )
        run(
            *ctl,
            "role",
            "create",
            "--file",
            write_in_auth("manager", manager),
            quiet=True,
        )
        # Bootstrap admin alone has no workload resource grant. Obtain an actual operator
        # credential with both admin and the narrow reviewed role via the local login flow.
        home = "/var/lib/pathwarden/qualification-user"
        with sp.Popen(
            [
                *auth,
                "sh",
                "-ec",
                'umask 077; mkdir -p "$1"; HOME="$1" pathward --proxy-addr authority.wi10.test:8443 --cluster wi10 login --browser --auth local --ca /var/lib/pathwarden/test-admin/bootstrap-ca.pem > "$1/device" 2>&1',
                "fixture",
                home,
            ]
        ) as login:
            import re

            def device_id():
                text = sp.run(
                    [*auth, "cat", home + "/device"], stdout=sp.PIPE, stderr=sp.DEVNULL
                ).stdout
                return re.search(rb"login_token=([a-f0-9]{64})", text)

            try:
                until(
                    lambda: login.poll() is not None or device_id(),
                    "local device login",
                    30,
                )
                found = device_id()
                if not found:
                    raise RuntimeError("local device request exited before approval")
                body = dict(
                    Password=passwords["admin-password"],
                    OperatorPassword=secrets.token_hex(32),
                    DeviceID=found[1].decode(),
                    WebCert=web_crt.read_text(),
                )
                run(
                    *auth,
                    "env",
                    "WI10_OPERATOR=yes",
                    "probe",
                    "-test.run",
                    "^TestApproveQualificationOperator$",
                    data=json.dumps(body).encode(),
                )
                if login.wait(timeout=20):
                    raise RuntimeError("scoped operator login failed")
            finally:
                if login.poll() is None:
                    login.terminate()
        operator = home + "/.pathward/keys/wi10"
        ctl = [
            *auth,
            "pathwardctl",
            "--proxy-addr",
            "authority.wi10.test:8443",
            "--cert",
            operator + "/tls-cert.pem",
            "--key",
            operator + "/tls-key.pem",
            "--trust",
            operator + "/trust.json",
        ]
        definition = dict(
            kind="workload_identity",
            version="v1",
            metadata=dict(name="payments", labels={"team": "payments"}),
            spec=dict(
                spiffe_id="spiffe://wi10.test/payments",
                recipient=dict(
                    kubernetes=dict(
                        issuer_profile="payments",
                        namespace=NS,
                        service_account="payments",
                    ),
                    unix_uid=10001,
                ),
                x509=dict(max_ttl="15m"),
                jwt=dict(max_ttl="5m", audiences=["ledger"]),
            ),
        )
        path = write_in_auth("identity", definition)
        run(*ctl, "workload", "identity", "apply", "--file", path, quiet=True)
        inspected = json.loads(
            run(
                *ctl,
                "workload",
                "identity",
                "inspect",
                "--name",
                "payments",
                quiet=True,
            ).decode()
        )
        current_revision = str(
            inspected.get("revision") or inspected.get("definition", {}).get("revision") or ""
        )
        if not current_revision:
            raise RuntimeError("identity inspect did not return a revision")
        definition["metadata"]["labels"]["qualification"] = "replacement"
        path = write_in_auth("identity-replacement", definition)
        replacement = run(
            *ctl,
            "workload",
            "identity",
            "apply",
            "--file",
            path,
            "--revision",
            current_revision,
            quiet=True,
        )
        replaced = json.loads(replacement.decode())
        next_revision = str(
            replaced.get("revision") or replaced.get("definition", {}).get("revision") or ""
        )
        if next_revision == current_revision:
            raise RuntimeError("guarded replacement did not advance revision")
        stale = sp.run(
            [
                *ctl,
                "workload",
                "identity",
                "apply",
                "--file",
                path,
                "--revision",
                current_revision,
            ],
            stdout=sp.PIPE,
            stderr=sp.PIPE,
        )
        stale_error = (stale.stdout + stale.stderr).decode(errors="replace")
        if stale.returncode == 0 or "revision" not in stale_error.lower():
            raise RuntimeError("stale replacement was not rejected with revision mismatch")
        print(
            f"guarded replacement PASS: revision {current_revision} -> {next_revision}; stale repeat rejected ({stale_error.strip()[:160]})",
            flush=True,
        )
        values = dict(
            enabled=True,
            proxyAddr="authority.wi10.test:8443",
            caConfigMap="ca",
            configMap="consumer-config",
            serviceAccount="payments",
            binding="payments",
            trustDomain="wi10.test",
            delegatedRole="payments-issuer",
            peerUID=10001,
            peerQueryName="payments",
            validateAudiences=["ledger"],
        )
        install("sidecar", "pathwarden-connector", dict(workloadSidecar=values))
        config = inspect("get", "cm", "consumer-config", "-o", "jsonpath={.data.config\\.yaml}")
        # Parse the emitted path, don't maintain a second copy of the socket contract.
        import yaml

        socket = yaml.safe_load(config)["workload_enrollment"]["api"]["socket"]
        patch = Template(
            (CHART / "pathwarden-connector/examples/workload-sidecar-patch.yaml").read_text()
        ).substitute(
            CONNECTOR_IMAGE=image,
            WORKLOAD_SERVICE_ACCOUNT="payments",
            WORKLOAD_CONFIGMAP="consumer-config",
            CA_CONFIGMAP="ca",
            PEER_UID="10001",
        )
        ip = inspect(
            "get",
            "endpointslices",
            "-l",
            "kubernetes.io/service-name=authority",
            "-o",
            "jsonpath={.items[0].endpoints[?(@.conditions.ready==true)].addresses[0]}",
        )
        base = {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "payments"},
            "spec": {
                "selector": {"matchLabels": {"app": "payments"}},
                "template": {
                    "metadata": {"labels": {"app": "payments"}},
                    "spec": {
                        "hostAliases": [{"ip": ip, "hostnames": ["authority.wi10.test"]}],
                        "containers": [
                            dict(
                                name=name,
                                image=image,
                                imagePullPolicy="Never",
                                command=["sleep", "infinity"],
                                securityContext=dict(
                                    runAsUser=10001,
                                    runAsGroup=10001,
                                    runAsNonRoot=True,
                                    allowPrivilegeEscalation=False,
                                    capabilities={"drop": ["ALL"]},
                                ),
                            )
                            for name in ["consumer", "sibling"]
                        ],
                    },
                },
            },
        }
        # Apply the shipped strategic merge patch to a consumer-owned Deployment before creation.
        result = run(
            *ns,
            "patch",
            "--local",
            "-f",
            "-",
            "--type=strategic",
            "-p",
            patch,
            "-o",
            "json",
            data=json.dumps(base).encode(),
            quiet=True,
        )
        deployed = json.loads(result)
        deployed["spec"]["replicas"] = 2
        apply(deployed)
        run(*ns, "rollout", "status", "deploy/payments", "--timeout=75s")
        pods = json.loads(inspect("get", "pods", "-l", "app=payments", "-o", "json"))["items"]
        assert len(pods) == 2
        keys = set()
        for pod in pods:
            name = pod["metadata"]["name"]
            uid = pod["metadata"]["uid"]
            run(
                *ns,
                "exec",
                name,
                "-c",
                "consumer",
                "--",
                "sh",
                "-ec",
                'for i in $(seq 1 40); do [ ! -S "$1" ] || exit 0; sleep 1; done; exit 1',
                "probe",
                socket,
            )
            for container, mode in [
                ("pathwarden-connector", "agent"),
                ("consumer", "consumer"),
                ("sibling", "sibling"),
            ]:
                probe = sp.run(
                    [
                        *ns,
                        "exec",
                        name,
                        "-c",
                        container,
                        "--",
                        "env",
                        "WI10_CONTAINER=" + mode,
                        "WI10_POD_UID=" + uid,
                        "WI10_SOCKET=" + socket,
                        "WI10_EXPECT_ID=spiffe://wi10.test/payments",
                        "/usr/local/bin/probe",
                        "-test.v",
                        "-test.run",
                        "^TestSidecarPackaging$",
                    ],
                    stdout=sp.PIPE,
                )
                output = probe.stdout.decode()
                if probe.returncode:
                    raise RuntimeError(mode + ": " + output)
                if "--- PASS: TestSidecarPackaging" not in output:
                    raise RuntimeError("probe skipped: " + mode)
                keys.update(
                    line
                    for line in output.splitlines()
                    if line.startswith("WI10_PUBLIC_KEY_SHA256=")
                )
            print(
                f"{name}: real projections, issued credentials, private socket and same-UID unmounted sibling denial PASS",
                flush=True,
            )
        if len(keys) != 2:
            raise RuntimeError("expected distinct pod keys")
        print("distinct public key hashes PASS: " + ", ".join(sorted(keys)), flush=True)
        bot = [*ctl, "workload", "bot"]
        run(
            *bot,
            "provision",
            "--name",
            "payments",
            "--binding",
            "payments",
            "--role",
            "payments-issuer",
            quiet=True,
        )
        broader = sp.run(
            [
                *bot,
                "provision",
                "--name",
                "payments",
                "--binding",
                "payments",
                "--role",
                "admin",
            ],
            capture_output=True,
        )
        if (
            not broader.returncode
            or b"must match the configured workload profile" not in broader.stderr
        ):
            raise RuntimeError("bot provisioning did not reject unauthorized role")

        def instances():
            return {
                i["instance_id"]: i
                for i in json.loads(run(*bot, "inspect", "--name", "payments", quiet=True))[
                    "instances"
                ]
            }

        old = pods[0]["metadata"]
        instance = (
            "wi-"
            + hashlib.sha256(
                json.dumps(["payments", old["uid"]], separators=(",", ":")).encode()
            ).hexdigest()
        )
        before = instances()
        if len(before) != 2 or before[instance]["retired"]:
            raise RuntimeError("incorrect enrolled instances")
        run(
            *bot,
            "reenroll",
            "--name",
            "payments",
            "--binding",
            "payments",
            "--instance-id",
            instance,
            quiet=True,
        )
        retired = instances()
        if (
            not retired[instance]["retired"]
            or retired[instance]["generation"] != before[instance]["generation"]
        ):
            raise RuntimeError("retirement lost or changed the generation")
        correlation = before[instance]["last_operation_id"]

        # Query public signer data and audit metadata, never the workload credentials.
        def admin_json(*args):
            return json.loads(run(*ctl, "workload", *args, quiet=True))

        published = admin_json("bundle", "--domain", "wi10.test")
        if not published["keys"] or any("d" in key for key in published["keys"]):
            raise RuntimeError("missing or non-public bundle")
        for action in ("signer", "expiry"):
            if not admin_json("diagnostics", action, "--domain", "wi10.test"):
                raise RuntimeError("empty " + action + " diagnostics")
        if not admin_json("diagnostics", "freshness")["ready"]:
            raise RuntimeError("fresh issuer not ready")
        if not admin_json("diagnostics", "audit", "--correlation", correlation):
            raise RuntimeError("enrollment audit correlation not found")
        run(*ns, "delete", "pod", old["name"], "--wait=false", quiet=True)
        until(lambda: len(instances()) == 3, "replacement enrollment", 60)
        after = instances()
        new = set(after) - set(before)
        if (
            len(new) != 1
            or after[new.pop()]["generation"] != 1
            or not after[instance]["retired"]
            or after[instance]["generation"] != before[instance]["generation"]
        ):
            raise RuntimeError("fresh replacement reset retired instance or inherited generation")
        print(
            "bot provisioning, retirement, fresh-pod enrollment and preserved generations PASS",
            flush=True,
        )
        run(*bot, "lock", "--name", "payments", "--reason", "wi10-retirement", quiet=True)
        locked = admin_json("bot", "inspect", "--name", "payments")
        if not any(lock["target"] == "payments" for lock in locked["locks"]):
            raise RuntimeError("bot subject lock not visible")
    except Exception:
        sp.run([*ns, "get", "pods,pvc,events", "-o", "wide"], timeout=10, check=False)
        for dep, container in [
            ("authority", "pathward-server"),
            ("payments", "pathwarden-connector"),
            ("payments", "prepare-workload-runtime"),
        ]:
            sp.run(
                [*ns, "logs", "deploy/" + dep, "-c", container, "--tail=6"],
                timeout=8,
                check=False,
            )
        sp.run(
            [
                *ns,
                "get",
                "pods",
                "-l",
                "app=payments",
                "-o",
                'jsonpath={range .items[*]}{.metadata.name} {.status.containerStatuses[*].lastState}{"\\n"}{end}',
            ],
            timeout=10,
            check=False,
        )
        sp.run(
            [
                *ns,
                "logs",
                "-l",
                "app=payments",
                "-c",
                "pathwarden-connector",
                "--previous",
                "--tail=10",
                "--prefix",
            ],
            timeout=8,
            check=False,
        )
        raise
    finally:
        sp.run(["docker", "rm", "-fv", node], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        sp.run(
            ["docker", "image", "rm", pause, server_image, image],
            stdout=sp.DEVNULL,
            stderr=sp.DEVNULL,
        )


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="pathwarden-wi10-") as tmp:
        qualify(Path(tmp))
