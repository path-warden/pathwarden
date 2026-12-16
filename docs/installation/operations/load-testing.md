<!-- doc: reference -->
# Load and soak testing

This page documents the load and soak harness: what it drives, how to run it, what it measures, and the thresholds that decide its verdict. The recorded results are observations from specific runs, not performance guarantees.

PathWarden ships a load/soak harness — [`scripts/soak.sh`](../../../scripts/soak.sh) — that drives the
**real binaries** (server, relay, connector, `pathwardctl`, and the `pathward-mock` traffic
generator) exactly as the end-to-end test does, sustains session and reverse-tunnel churn for a
configured duration, samples the server's `/metrics`, and emits a PASS/FAIL verdict against explicit
thresholds. It is the tool we use to answer "does a cluster stay healthy under sustained load, and
does it fail over when an instance dies?" — and to produce the numbers we publish.

This page documents the measurement matrix, what each metric means, the thresholds, and how to run
the harness against a shared PostgreSQL backend. The single-instance smoke run is CI-invokable;
short multi-instance and server-loss runs have also passed on an owned loopback PostgreSQL fixture.
These are integration checks, not long-duration or production-scale qualification.

## What it does

```
preflight (build/verify binaries)
  → boot server instance(s)
  → provision + connect N relays (pathwardctl relay create → relay), each fronting a mock echo upstream
  → sustain churn: repeated logins + reverse-tunnel echo round-trips (connector local-forward + mock)
  → sample /metrics every T seconds → metrics series file
  → verdict: thresholds → PASS/FAIL summary
  → teardown (trap kills everything, removes the work dir)
```

The reverse-tunnel data path it exercises is the full production path: a local plain-TCP client →
the connector's local-forward listener → the proxy (proxy-app mTLS, ALPN-routed) → the relay's
reverse tunnel → the relay-side upstream. This is what proves bytes actually traverse the cluster,
not just that control-plane counters move.

## Running it

```
scripts/soak.sh                 # defaults: 3 relays, 5 sessions, 60s, single instance
SOAK_SMOKE=1 scripts/soak.sh    # fast self-check: 1 relay, 2 sessions, ~10s (CI + local sanity)
SOAK_SELFTEST=1 scripts/soak.sh # verdict-discrimination check only, no boot (proves PASS is meaningful)
```

The harness exports `RUSTUP_HOME`/`CARGO_HOME` and builds the binaries it needs first, so it runs
clean from a fresh checkout. Single-instance smoke uses the in-memory development backend; HA mode
(`SOAK_INSTANCES>1`) requires `PATHWARD_PG_URL` and runs with development mode disabled against that
shared Postgres backend. Everything it starts is torn down by an `EXIT` trap using only recorded child
PIDs; failed runs retain their private work directory for diagnosis (set `SOAK_KEEP_ARTIFACTS=1` to
retain successful-run artifacts too).

The initial data probe waits up to 30 seconds for the connector's credential-gated listener,
not a fixed startup sleep. After leader termination, the probe waits up to 30 seconds for
authenticated relay registration on the surviving authority. Each phase then sends exactly one
payload and requires an exact echo; failed application requests are not retried into a pass.
Missing readiness, an exited process, or a mismatched echo still fails the run.

### Parameters (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `SOAK_RELAYS` | 3 | relays provisioned and required to connect |
| `SOAK_SESSIONS` | 5 | concurrent churned session workers (each re-logs-in in a loop) |
| `SOAK_DURATION_SECS` | 60 | run length |
| `SOAK_SAMPLE_SECS` | 5 | `/metrics` sample interval |
| `SOAK_INSTANCES` | 1 | server instances; `>1` selects Postgres-HA mode |
| `SOAK_KILL_LEADER` | (unset) | HA-only: terminate instance 0 mid-run and promote instance 1 through a loopback-only client front door |

## The measurement matrix

Load is scaled along three independent axes; a run is one point in this space:

| Axis | Variable | What it stresses |
|---|---|---|
| Relays | `SOAK_RELAYS` | data-plane fan-out — reverse-tunnel registration and routing at breadth |
| Sessions | `SOAK_SESSIONS` | auth/cert-issuance throughput and connection setup/teardown churn |
| Instances | `SOAK_INSTANCES` | control-plane HA — shared-Postgres coordination and failover |

Duration (`SOAK_DURATION_SECS`) is the soak dimension: leaks, unbounded growth, and slow degradation
only surface over time, so meaningful soak runs are long (hours), not the ~10s smoke.

## What is measured

The server's debug `/metrics` endpoint (Prometheus text) already exposes the signals the harness
needs — no server instrumentation was added for this. The debug listener must have the admin console
enabled (`PATHWARD_PROXY_ADMIN_UI_ENABLED=true`, which the harness sets) for the full metric set to
be served.

| Metric | Type | Verdict use |
|---|---|---|
| `pathwarden_up` | gauge | Must read `1` at **every** sample — liveness. |
| `pathwarden_relays_connected` | gauge | Must reach `SOAK_RELAYS` — the data plane established. |
| `pathwarden_auth_certs_issued` | counter | Must **grow** over the run — churn actually happened (throughput proxy). |
| `pathwarden_auth_failures` | counter | Its increase must stay within `SOAK_MAX_AUTH_FAILURE_RATE` — the error signal. |

In addition, the reverse-tunnel echo probe must round-trip a payload through the full data path
(reported as `tunnel_echo=ok`), and each server instance's process must stay alive (checked directly
by PID).

## Thresholds and the verdict

After the duration elapses, churn stops and the harness computes:

- `pathwarden_up == 1` at every sample, including after deliberate leader termination (the surviving authority is sampled);
- the recorded server PIDs equal the owned-process expectation at every sample (all instances before termination, `SOAK_INSTANCES-1` afterward);
- `pathwarden_relays_connected` reached `SOAK_RELAYS`;
- `pathwarden_auth_certs_issued` grew (last − first > 0);
- `pathwarden_auth_failures` grew by no more than `SOAK_MAX_AUTH_FAILURE_RATE`;
- the reverse-tunnel echo round-tripped, including a post-leader-kill probe.

The counter verdict uses per-instance baselines and accumulated deltas, so switching away from a
leader cannot hide an auth-failure increase or make a counter reset look healthy.

It prints a scale line (`relays=… sessions=… instances=… duration=…s`), the observed counts, and
`PASS`/`FAIL`. On failure it names the offending measurement and exits non-zero. The verdict **fails
closed**: a lost `up`, a dead server PID, an error rate over threshold, or a broken data path is a
FAIL, never a silent pass. The `SOAK_SELFTEST=1` mode proves this discrimination by running the
verdict over a known-healthy and a known-broken synthetic series and asserting the two disagree.

## Running against a real Postgres-HA environment

Multi-instance mode runs N server instances against one shared Postgres with development mode
disabled, so the harness measures control-plane coordination and failover — not just
single-node throughput.

1. Provision a Postgres reachable from every instance (managed HA Postgres, or a primary with
   replicas). Export its DSN:

   ```
   export PATHWARD_PG_URL='postgres://user:pass@host:5432/pathwarden?sslmode=require'
   ```

   Each instance runs with `PATHWARD_MULTI_INSTANCE=true` on this shared backend (the harness sets
   that when `SOAK_INSTANCES>1`). Instance 0 is started first for safe bootstrap; in HA mode the
   harness exposes a loopback-only client front door and switches it to instance 1 after killing
   instance 0.

2. Scale the run and enable failover observation:

   ```
   SOAK_INSTANCES=3 SOAK_RELAYS=50 SOAK_SESSIONS=200 \
   SOAK_DURATION_SECS=7200 SOAK_KILL_LEADER=1 \
   scripts/soak.sh
   ```

   With `SOAK_KILL_LEADER=1` the harness terminates instance 0 partway through, changes the private
   front door to instance 1, and keeps polling the surviving instance. Relays, connector, and login
   workers reconnect through that stable address; the post-kill echo probe proves client traffic
   survives rather than merely observing a second metrics series.

3. Read the series file (path printed in the run) for the failover gap and recovery, and the summary
   line for the aggregate verdict.

Without `PATHWARD_PG_URL`, a multi-instance run fails fast with a clear message rather than silently
degrading to single-instance — the guard is deliberate.

## Results

Observed local integration results (2026-10-21), using source-built binaries and an owned
PostgreSQL 16 fixture for the two-instance profiles:

| Profile | Relays | Session workers | Server instances | Duration | Certificates issued | Post-kill certificates | Echo |
|---|---:|---:|---:|---:|---:|---:|---|
| Smoke | 1 | 2 | 1 | 10 s | 12 | — | initial passed |
| Default | 3 | 5 | 1 | 60 s | 142 | — | initial passed |
| Shared-PostgreSQL HA | 1 | 2 | 2 | 45 s | 20 | — | initial passed |
| Server-loss failover | 1 | 2 | 2 → 1 | 45 s | 22 | 12 | initial and post-kill passed |

All four profiles reported zero auth-failure increments, lost-liveness samples, and unexpected
owned-process counts. The failover profile terminated instance 0 and continued through instance 1
without restarting the relay or connector. Evidence and retained failing runs are linked from
`specs/immediate-security-and-resilience-hardening/acceptance-evidence.json`.

Final HA acceptance ran after compilation: an overlapping image build saturated the host
and a startup authority deadline was missed; that failed evidence was retained, not relabeled.
These short runs do not establish throughput at scale, multi-hour stability, PostgreSQL-primary
failover, public deployment readiness, or the deferred guest qualification.
