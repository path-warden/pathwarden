"""Disable both bindings, drain, restore to a new database and explicitly resume."""
import json
import subprocess
import time
from workload_apps import APPS, CHART, exercise_apps, restart_apps

CONTROL = "/auth/v1/workload/control"


def _pg_dump_restore(lab):
    # Keep the archive, including its authority state, inside the disposable
    # database Pod. Never pass the backup or Secret through a command argument.
    lab.k("exec", "pg", "--", "sh", "-ec",
          "umask 077; f=$(mktemp); trap 'rm -f \"$f\"' EXIT; "
          "pg_dump -U postgres -Fc -f \"$f\" postgres; "
          "createdb -U postgres -T template0 wi11_restored; "
          "pg_restore -U postgres --exit-on-error -d wi11_restored \"$f\"")
    original = (lab.work / "pg-url").read_text()
    url = original.rsplit("/", 1)[0] + "/wi11_restored"
    lab.k("patch", "secret", "pg", "--type=merge", "--patch-file=/dev/stdin",
          input=json.dumps({"stringData": {"url": url}}))


def _patch_restore_env(lab, checkpoint):
    lab.k("create", "configmap", "wi11-retained-checkpoint",
          "--from-file=checkpoint.json=" + str(checkpoint))
    patch = [
        {"op": "add", "path": "/spec/template/spec/volumes/-",
         "value": {"name": "wi11-retained-checkpoint",
                   "configMap": {"name": "wi11-retained-checkpoint"}}},
        {"op": "add", "path": "/spec/template/spec/containers/0/volumeMounts/-",
         "value": {"name": "wi11-retained-checkpoint",
                   "mountPath": "/run/pathwarden/restore", "readOnly": True}},
        {"op": "add", "path": "/spec/template/spec/containers/0/env/-",
         "value": {"name": "PATHWARD_WORKLOAD_RESTORE_ENV_FILE",
                   "value": "/run/pathwarden/restore/checkpoint.json"}},
    ]
    for replica in ("a", "b"):
        lab.k("patch", "deploy/control-" + replica, "--type=json", "-p", json.dumps(patch))


def _scale_down(lab):
    for replica in ("a", "b"):
        pod = lab.pod(replica)["metadata"]["name"]
        lab.scale(replica, 0)
        lab.k("wait", "--for=delete", "pod/" + pod, "--timeout=90s", timeout=95)


def _scale_up(lab):
    for replica in ("a", "b"):
        lab.scale(replica, 1)
    lab.ready("a", 120)
    lab.ready("b", 120)


def _set_bindings(lab, enabled):
    issuer = json.loads((lab.work / "workload.json").read_text())["workloadIssuer"]
    issuer["enabled"] = enabled
    if enabled:
        # A disabled revision cannot reauthorize its old enrollments.
        for p in issuer["kubernetes"]["profiles"]:
            p["revision"] = str(int(p["revision"]) + 1)
    subprocess.run(["helm", "-n", lab.ns, "upgrade", "control", CHART.with_name("pathwarden-cluster"),
                    "--reuse-values", "-f", "-", "--wait", "--timeout=120s"], check=True, timeout=125,
                   text=True, input=json.dumps({"workloadIssuer": issuer}), stdout=subprocess.DEVNULL)
    return [lab.forward(lab.pod(r)["metadata"]["name"], 8443) for r in ("a", "b")]


def run(lab, access, sql, context):
    identity = access.device["wi11-manager"]

    def control(port, **payload):
        return json.loads(access.success(port, "pathward-auth", CONTROL, payload, identity=identity))

    def bundle(port):
        return json.loads(access.success(port, "pathward-auth", "/auth/v1/workload/bundles/wi11.test", identity=identity))

    def bindings(database, enabled, revision):
        rows = json.loads(sql("""SELECT json_object_agg(split_part(key,'/',4), convert_from(value,'UTF8')::jsonb)
                                 FROM kv WHERE key ~ '^/workload_identity/k8s_profiles/[^/]+$';""", "-d", database))
        if set(rows) != {name for name, _ in APPS} or any(
                row["enabled"] != enabled or row["revision"] != revision for row in rows.values()):
            raise RuntimeError("durable workload bindings do not match the chart transition")
        return {name: row["release"]["operation_id"] for name, row in rows.items()}

    def no_credentials():
        for app, _ in APPS:
            out = lab.k("exec", "deploy/"+app, "-c", "consumer", "--", "env",
                        "WI11_PEER_MODE=drained", "probe", "-test.v", "-test.run=^TestDeployedPeer$")
            if "--- PASS: TestDeployedPeer" not in out:
                raise RuntimeError(f"{app}: missing X.509 and JWT socket denial")

    def drained(ports):
        for port in ports:
            code, raw = access.request(port, "pathward-auth", "/auth/v1/workload/readiness", identity=identity)
            view = json.loads(raw)
            if code != 503 or view["ready"] or "draining" not in view["reason"]:
                raise RuntimeError(f"Auth not fenced by durable drain: HTTP {code}")
            if bundle(port) != published:
                raise RuntimeError("drain changed the published verifier keys")
        no_credentials()

    started = time.monotonic()
    published = bundle(lab.a)
    if {k["use"] for k in published["keys"]} != {"x509-svid", "jwt-svid"} or bundle(context["b"]) != published:
        raise RuntimeError("missing baseline public trust on A or B")
    ports = _set_bindings(lab, False)
    disabled = bindings("postgres", False, "1")
    for port in ports:
        if bundle(port) != published or control(port, action="status", purpose="jwt")["drain_revision"] is not None:
            raise RuntimeError("chart disable lost public trust or was masked by an existing signer drain")
        for payload in (context["payments"], context["ledger"]):
            code, body = access.request(port, "pathward-auth", "/auth/v1/workload/enroll", payload)
            if code != 403 or b'"cert_pem"' in body or b'-----BEGIN' in body:
                raise RuntimeError(f"disabled binding {payload['binding']} returned unexpected HTTP {code} or credentials")
    no_credentials()
    revision = control(ports[0], action="drain")["revision"]
    view = control(ports[1], action="status", purpose="jwt")
    if view["drain_revision"] != revision:
        raise RuntimeError("survivor did not report the committed drain")
    retained = {key: view[key] for key in ("domain", "drain_revision", "drain_operation", "checkpoint", "bundle_sha256")}
    good = lab.work / "checkpoint.json"
    good.write_text(json.dumps(retained))
    bad = lab.work / "tampered.json"
    bad.write_text(json.dumps({**retained, "bundle_sha256": "0"*64}))
    drained(ports)
    _scale_down(lab)
    _pg_dump_restore(lab)
    _patch_restore_env(lab, bad)
    # Prove a specific startup rejection on each process. An arbitrary
    # readiness timeout (scheduling, missing image, etc.) is not evidence.
    for replica in ("a", "b"):
        lab.scale(replica, 1)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            logs = subprocess.run(["kubectl", "-n", lab.ns, "logs", "deploy/control-"+replica,
                                   "--pod-running-timeout=3s"], capture_output=True, text=True)
            if "workload restore public bundle digest does not match retained checkpoint" in logs.stdout:
                break
            time.sleep(.5)
        else:
            raise RuntimeError(f"missing pre-listen bad-checkpoint rejection on Auth {replica}")
    _scale_down(lab)
    lab.k("delete", "configmap", "wi11-retained-checkpoint")
    lab.k("create", "configmap", "wi11-retained-checkpoint", "--from-file=checkpoint.json="+str(good))
    _scale_up(lab)
    ports = [lab.forward(lab.pod(r)["metadata"]["name"], 8443) for r in ("a", "b")]
    clients = set(sql("SELECT DISTINCT host(client_addr) FROM pg_stat_activity"
                      " WHERE datname='wi11_restored' AND client_addr IS NOT NULL;").splitlines())
    if not {lab.pod(r)["status"]["podIP"] for r in ("a", "b")} <= clients:
        raise RuntimeError("both restored Auth processes must use the restored database")
    for port in ports:
        restored = control(port, action="status", purpose="jwt")
        if any(restored[k] != retained[k] for k in ("drain_revision","drain_operation","bundle_sha256")):
            raise RuntimeError("restored Auth lost its drain or public trust")
    drained(ports)
    if bindings("wi11_restored", False, "1") != disabled:
        raise RuntimeError("restore did not retain both disabled binding operations")
    ports = _set_bindings(lab, True)
    enabled = bindings("wi11_restored", True, "2")
    drained(ports)  # Reauthorizing both bindings must not implicitly resume the signer.
    resume = {k:v for k,v in retained.items() if k != "domain"}
    code, _ = access.request(ports[1], "pathward-auth", CONTROL,
                             dict(resume, action="resume", bundle_sha256="0"*64), identity=identity)
    if code != 410:
        raise RuntimeError(f"altered resume checkpoint: expected HTTP 410, received {code}")
    drained(ports)
    control(ports[1], action="resume", **resume)
    for port in ports:
        ready = json.loads(access.success(port, "pathward-auth", "/auth/v1/workload/readiness", identity=identity))
        if not ready["ready"] or bundle(port) != published:
            raise RuntimeError("signer unavailable or public trust changed after authorized resume")
    # Restart only after resume, then prove each Service has converged to the
    # fresh ready Pod before sending any application request.
    restart_apps(lab)
    exercise_apps(lab)
    return dict(checkpoint=retained, restored_database="wi11_restored",
                disabled_revision_1=disabled, reauthorized_revision_2=enabled,
                elapsed_seconds=round(time.monotonic()-started, 3),
                bad_checkpoint_rejected_on=["a","b"], drained_before_and_after_restore=True,
                tampered_resume_http=code, fresh_direct_traffic_after_resume=True)
