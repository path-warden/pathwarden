"""Deployed WI11 signer rotation probe.

This module deliberately waits for the server's durable retirement deadline; it
never changes clocks or shortens the overlap window.
"""
import hashlib
import json
import time
import uuid
from workload_apps import exercise_apps


PURPOSES = ("x509", "jwt")


def _epoch(stamp):
    return stamp["secs_since_epoch"] + stamp["nanos_since_epoch"] / 1e9


def run(lab, access, sql, context):
    manager = access.device["wi11-manager"]
    port = lab.a
    observers = {}
    for app in ("payments-api", "ledger"):
        uid = lab.k("get", "pod", "-l", "app="+app, "-o", "jsonpath={.items[0].metadata.uid}")
        instance = sql("SELECT convert_from(value,'UTF8')::jsonb->>'instance_id' FROM kv"
                       " WHERE key='/workload/enrollments/' || :'app' || '/' || :'pod';",
                       "-v", "app="+app, "-v", "pod="+uid)
        if not instance.startswith("wi-") or instance == context["accepted"]["instance_id"]:
            raise RuntimeError(f"no distinct enrolled {app} sidecar to observe rotation")
        observers[app] = instance

    def control(action, purpose, expected=200, **params):
        code, raw = access.request(port, "pathward-auth", "/auth/v1/workload/control",
                                   dict(action=action, purpose=purpose, **params), identity=manager)
        if code != expected:
            raise RuntimeError(f"{purpose} {action}: HTTP {code}, expected {expected}")
        return json.loads(raw) if code == 200 else None

    def keys(purpose):
        raw = access.success(port, "pathward-auth", "/auth/v1/workload/bundles/wi11.test", identity=manager)
        return {hashlib.sha256(json.dumps(k, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                for k in json.loads(raw)["keys"] if k["use"] == purpose + "-svid"}

    records = {}
    for purpose in PURPOSES:
        rotation = "wi11-" + uuid.uuid4().hex
        old = keys(purpose)
        if len(old) != 1:
            raise RuntimeError(f"{purpose}: expected one initial verification key")
        for app, instance in observers.items():
            control("register", purpose, binding=app, instance_id=instance)
        published = control("publish", purpose, rotation=rotation)
        overlap = keys(purpose)
        if published["phase"] != "published" or not old < overlap or len(overlap) != 2:
            raise RuntimeError(f"{purpose}: old and new keys not published")
        victim = lab.pod("a")["metadata"]
        lab.scale("a", 0)
        lab.k("wait", "--for=delete", "pod/" + victim["name"], "--timeout=90s", timeout=95)
        lab.scale("a", 1)
        lab.ready("a", 120)
        replacement = lab.pod("a")["metadata"]
        if replacement["uid"] == victim["uid"]:
            raise RuntimeError("Auth not replaced")
        port = lab.forward(replacement["name"], 8443)
        if keys(purpose) != overlap:
            raise RuntimeError("published verification keys did not survive restart")
        deadline = time.monotonic() + 75
        while True:
            snapshot = control("status", purpose)["status"]
            if snapshot["phase"] != "published" or snapshot["operation_id"] != rotation:
                raise RuntimeError(f"{purpose}: lost pending rotation on restart")
            if not snapshot["pending_observers"]:
                break
            if time.monotonic() >= deadline:
                raise TimeoutError(f"{purpose}: no managed sidecar acknowledgment")
            time.sleep(.5)
        switched = control("switch", purpose, rotation=rotation)
        if (switched["phase"] != "switched" or switched["generation"] != published["next_generation"]
                or keys(purpose) != overlap):
            raise RuntimeError(f"{purpose}: switch lost expected generation or overlap")
        control("retire", purpose, rotation=rotation, expected=403)
        records[purpose] = dict(rotation=rotation, generation=switched["generation"],
                                before=next(iter(old)), after=next(iter(overlap - old)),
                                restart_pod_uid=replacement["uid"], retire_after=_epoch(switched["retire_after"]))
        print(json.dumps({"purpose": purpose, "phase": "switched", **records[purpose]}), flush=True)

    failures = []

    def traffic(phase):
        try:
            exercise_apps(lab)
        except RuntimeError as error:
            failures.append(phase)
            print(f"{phase}: {error}", flush=True)

    traffic("overlap")
    for purpose in sorted(PURPOSES, key=lambda p: records[p]["retire_after"]):
        rec = records[purpose]
        time.sleep(max(0, rec["retire_after"] - time.time()))
        retired = control("retire", purpose, rotation=rec["rotation"])
        if (retired["phase"] != "stable" or retired["retire_after"] is not None
                or retired["generation"] != rec["generation"]):
            raise RuntimeError(f"{purpose}: retirement did not commit")
        print(json.dumps({"purpose": purpose, "phase": "retired", "generation": retired["generation"]}), flush=True)
        try:
            if keys(purpose) != {rec["after"]}:
                raise RuntimeError("wrong post-retirement verification keys")
        except RuntimeError as error:
            failures.append(purpose+"-bundle")
            print(f"{purpose}-bundle: {error}", flush=True)
        traffic(purpose + "-retired")
        rec["retired_at"] = time.time()
    if failures:
        raise RuntimeError("rotation qualification failed: " + ", ".join(failures))
    return {"rotations": records, "observers": observers}
