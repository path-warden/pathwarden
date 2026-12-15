"""Crash Auth on either side of a real signed-result transaction. Disposable PG only."""
import concurrent.futures
import http.client
import json
import time

from workload_issue import PaymentsIssuer, digest as _digest, journal as _journal


def run(lab, access, sql, context):
    issuer = PaymentsIssuer(lab, context)
    request, issue = issuer.request, issuer.issue
    b = context["b"]
    issued = []
    failures = []
    grants = sql("SELECT revision FROM kv WHERE key LIKE '/workload/delegations/%'"
                 " AND convert_from(value,'UTF8')::jsonb->>'pod'=:'pod';", "-v", "pod="+issuer.uid)

    def kill(victim):
        lab.k("delete","pod/"+victim["name"],"--grace-period=1","--wait=true","--timeout=20s")

    def reconnect():
        lab.ready("a",90)
        lab.a = lab.forward(lab.pod("a")["metadata"]["name"],8443)

    profiles = issuer.profiles
    # Positive controls with known bytes. Do not use either body to retry;
    # lose the serving pod, then retry the original request on the survivor.
    for purpose, profile in profiles.items():
        op, payload = request(profile)
        code, body = issue(lab.a,payload)
        if code != 200 or not json.loads(body)["credentials"][0]["credential"] or _journal(sql,op) != (1,1):
            raise RuntimeError(f"{purpose} positive release or journal correlation failed: HTTP {code}")
        issued.append((purpose, op, payload, _digest(body)))
    kill(lab.pod("a")["metadata"])
    for purpose, op, payload, digest in issued:
        status, replay = issue(b,payload)
        ok = status == 200 and _digest(replay) == digest and _journal(sql,op) == (1,1)
        print(json.dumps(dict(purpose=purpose,boundary="postcommit",operation=op,http=status,
                              identical=ok,counts=_journal(sql,op))),flush=True)
        if not ok:
            failures.append(purpose+"-postcommit")
    reconnect()

    for purpose, profile in profiles.items():
        op, payload = request(profile)
        row = "/workload/issuer/results/"+_digest(op.encode())
        sql("""CREATE FUNCTION wi11_hold() RETURNS trigger LANGUAGE plpgsql AS $$
               BEGIN PERFORM pg_sleep(90); RETURN NEW; END $$;
               CREATE TRIGGER wi11_hold BEFORE INSERT ON kv FOR EACH ROW
               WHEN (NEW.key=:'row') EXECUTE FUNCTION wi11_hold();""","-v","row="+row)
        try:
            victim = lab.pod("a")
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                pending = pool.submit(issue,lab.a,payload)
                until = time.monotonic()+15
                while time.monotonic() < until:
                    pid = sql("SELECT pid FROM pg_stat_activity WHERE wait_event='PgSleep'"
                              " AND client_addr=:'ip'::inet;", "-v","ip="+victim["status"]["podIP"])
                    if pid.isdecimal():
                        break
                    if pending.done():
                        raise RuntimeError(f"{purpose}: issue returned before precommit barrier")
                    time.sleep(.1)
                else:
                    raise RuntimeError(f"{purpose}: Auth did not reach signed-result transaction")
                if _journal(sql,op) != (0,0):
                    raise RuntimeError("credential visible before release commit")
                kill(victim["metadata"])
                try:
                    response_code, _ = pending.result(timeout=5)
                    if response_code == 200:
                        raise RuntimeError("caller received uncommitted credential")
                except (http.client.RemoteDisconnected, http.client.IncompleteRead):
                    pass
                sql("SELECT pg_cancel_backend(:'pid'::int);", "-v","pid="+pid)
        finally:
            sql("DROP TRIGGER wi11_hold ON kv; DROP FUNCTION wi11_hold();")
        if _journal(sql,op) != (0,0):
            raise RuntimeError("incomplete transaction committed after pod death")
        # A rollback leaves no releasable result, but the original operation
        # still owns its request digest. Use a different, otherwise valid deadline.
        expiry = payload["requested_expiry"]
        collision = {**payload, "requested_expiry": {
            **expiry, "secs_since_epoch": expiry["secs_since_epoch"] - 1}}
        collision_status, _ = issue(b, collision)
        if collision_status != 409 or _journal(sql, op) != (0, 0):
            raise RuntimeError(f"{purpose}: changed precommit retry: HTTP {collision_status}")
        status, body = issue(b,payload)
        counts = _journal(sql,op)
        print(json.dumps(dict(purpose=purpose,boundary="precommit",operation=op,http=status,counts=counts)),flush=True)
        if status != 200 or not json.loads(body)["credentials"][0]["credential"] or counts != (1,1):
            failures.append(purpose+"-precommit")
        reconnect()

    # Existing permitted results must stop being releasable under changed authority.
    kill(lab.pod("a")["metadata"])
    access.login_admin(b)
    access.success(b, "http/1.1", "/admin/v1/locks",
                   {"target":"payments-api","reason":"WI11 post-loss deny"}, admin=True)
    for purpose, op, payload, _ in issued:
        status, _ = issue(b,payload)
        counts = _journal(sql,op)
        print(json.dumps(dict(purpose=purpose,boundary="locked",operation=op,http=status,counts=counts)),flush=True)
        if status != 403 or counts != (1,1):
            failures.append(purpose+"-locked")
    if failures:
        raise RuntimeError("SVID crash qualification failed: "+", ".join(failures))
    return {"precommit_and_postcommit":["x509","jwt"],"locked_replays_denied":True,"grant_revisions":grants.splitlines()}
