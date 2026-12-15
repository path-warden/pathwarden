# pathward-mock — Design

## Purpose
`pathward-mock` (crate `pw-mock-bin`, library `pw_mock`, binary `pathward-mock`) is a
transport-agnostic traffic service used to test the full pathwarden path end to end: a service in
front of a connector → connector local forward → proxy → relay → upstream service. It never handles
cluster TLS, credentials, or tunnelling; those remain the connector's and relay's responsibility.

The binary supports two traffic contracts:

- `respond` / `initiate`: sustained plain-TCP echo traffic and atomic counters for soak-style tests.
- `http-respond` / `http-initiate`: one correlated HTTP request, a SHA-256 body digest, exact response
  validation, and stable observation/result APIs for deterministic integration tests.

The Kubernetes baseline colocates `http-respond` with the relay and `http-initiate` with the
connector. Target and forward traffic bind Pod loopback. Kubernetes probes and harness port-forwards
reach separate control listeners.

## CLI / Configuration
Built with `clap` derive. The top-level `Cli` exposes four subcommands.

`respond` (relay side):

| Flag | Default | Meaning |
| --- | --- | --- |
| `--bind <addr>` | (from config `binds`) | Address to bind and echo on. Repeatable; overrides config `binds` |
| `--health <addr>` | (none) | Optional HTTP health+metrics endpoint address |
| `--config <path>` | (none) | YAML config file (CLI flags override its values) |

`initiate` (connector side):

| Flag | Default | Meaning |
| --- | --- | --- |
| `--target <name=host:port>` | (from config `targets`) | Target to drive. Repeatable; overrides config `targets` |
| `--interval-ms <n>` | `1000` | Delay between round trips on a connection |
| `--read-timeout-ms <n>` | `5000` | Reply read timeout |
| `--payload <str>` | `pathwarden-mock-traffic` | Payload sent each cycle |
| `--health <addr>` | (none) | Optional HTTP health+metrics endpoint address |
| `--config <path>` | (none) | YAML config file (CLI flags override its values) |

`http-respond` (relay-side deterministic target):

| Flag | Default | Meaning |
| --- | --- | --- |
| `--bind <addr>` | `127.0.0.1:9000` | Loopback target listener used by the relay |
| `--control <addr>` | `127.0.0.1:8080` | `GET /healthz` and `GET /observations/<correlation>` |

It accepts `POST /integration/<correlation>` only when the
`x-pathwarden-correlation` header matches. The first observation returns `200` with
`x-pathwarden-target: received`; a duplicate correlation increments `observationCount` and returns
`409`.

`http-initiate` (connector-side single attempt):

| Flag | Default | Meaning |
| --- | --- | --- |
| `--target <addr>` | `127.0.0.1:9100` | Connector loopback forward |
| `--correlation <id>` | required | Path/header correlation identifier |
| `--body <text>` | `pathwarden-integration` | Request body |
| `--connect-timeout-ms <n>` | `60000` | Bounded pre-write readiness window |
| `--response-timeout-ms <n>` | `30000` | Bounded response window after the single write |
| `--control <addr>` | `127.0.0.1:8080` | `GET /healthz` and `GET /result` |

Readiness attempts may reconnect before any request bytes are written. After the request is written,
the initiator never retries. `/result` returns `202` while pending and `200` with the terminal result.

`RUST_LOG` controls the tracing filter (default `info`). CLI flags take precedence over config-file
fields; a config file alone (no flags) is sufficient for either role.

### Config file (`FileConfig`)
A YAML file (parsed with `#[serde(deny_unknown_fields)]`) supplying either role's settings:
`health_addr`, `binds` (responder), `targets` (`[{name, addr}]`, initiator), `interval_ms`,
`read_timeout_ms`, `payload`. Any field set by a CLI flag wins over the file.

## Architecture & Implementation
`main()` initializes tracing, builds a shared `CancellationToken`, installs the signal handler, and
dispatches on the role. The library (`lib.rs`) holds the I/O logic; the binary (`main.rs`) is the
CLI/wiring layer.

The correlated HTTP implementation lives in `http.rs`. It uses bounded manual HTTP/1.1 parsing:
16 KiB headers, 64 KiB body, 512-byte path, 128-byte correlation identifier, 16 headers, and 128
stored observations. Only `content-type`, `x-pathwarden-correlation`, and
`x-pathwarden-scenario` are retained; authorization and cookie values are never recorded.

**Metrics.** `Metrics` is five `AtomicU64` counters shared (via `Arc`) across every connection task
and the health endpoint: `conns_accepted`, `bytes_echoed` (responder), `round_trips_ok`,
`round_trips_failed`, `bytes_sent` (initiator). `snapshot(role)` produces a serialisable
`MetricsSnapshot` (the health body).

**Responder.** `bind_all(binds)` binds every address and returns the live `TcpListener`s (so tests
using port `0` can read the resolved address before serving). `serve_echo(listeners, metrics,
shutdown)` spawns a per-listener accept loop; each accepted connection runs `echo_conn` on its own
task, reading into a 16 KiB buffer and writing the bytes straight back until EOF, error, or
shutdown. `serve_echo` itself blocks on `shutdown.cancelled()` at the end, so `main` can `.await` it;
tests spawn it on a task.

**Initiator.** `run_initiate(cfg, metrics, shutdown)` spawns one `drive_target` task per target and
blocks on shutdown. `drive_target` loops `drive_connection`, and on any error records a
`round_trips_failed`, logs, and reconnects after a bounded `RECONNECT_BACKOFF` (500 ms) — so
transient connector/cluster unavailability self-heals. A shutdown check guards the top of the loop
**and** the reconnect path so a shutdown during a clean close cannot trigger one more `connect`.
`drive_connection` opens one TCP connection and keeps it open across cycles (exercising a sustained
tunnel): each cycle writes the payload, `read_exact`s the same length under `read_timeout`, and
compares for exact equality — a mismatch returns an error whose message includes a bounded
(≤64-byte) got/want preview for diagnosis.

**Health endpoint.** `serve_health(addr, role, metrics, shutdown)` binds `addr` and answers any
request with `200 OK` and the JSON `MetricsSnapshot` body (`Content-Length` from `body.len()`,
`Connection: close`). The request is not parsed (best-effort drained) — this is a test aid, not a
real API. Serialisation failures degrade to `{}` rather than panicking.

**Shutdown.** `spawn_signal_handler` mirrors `pathward-server`: on Unix it selects over `ctrl_c` and
SIGTERM (`SignalKind::terminate()`) so a Kubernetes pod (which is stopped with SIGTERM) drains
cleanly; if the SIGTERM handler can't be installed it falls back to ctrl-C only. Cancelling the
shared token unwinds every accept loop, connection task, and the health endpoint.

## Key Design Decisions & Rationale
- **Strictly plain TCP, both roles.** The mock deliberately contains no TLS, certificate, or proxy
  awareness. The connector owns the authenticated tunnel and the relay owns the upstream dial; the
  mock validates that the *transport* path carries bytes correctly, so the test exercises the real
  connector/relay code rather than a mock that reimplements it.
- **Listeners returned from `bind_all`.** Returning live listeners (rather than binding inside the
  serve loop) lets tests bind port `0` and read the OS-assigned address race-free before connecting.
- **Sustained, self-healing initiator.** Keeping the connection open across cycles and reconnecting
  with backoff models a long-lived client and tolerates the relay/connector still coming up, so the
  e2e harness can assert "traffic is flowing" without precise startup ordering.
- **Counters + health endpoint for assertions.** Atomic counters surfaced as JSON give the harness a
  black-box signal (e.g. responder `conns_accepted >= 1`, initiator `round_trips_ok >= N`) without
  scraping logs.
- **Correlation is the exactly-once key.** The target rejects a duplicate with `409` and preserves an
  incremented count, allowing the harness to distinguish delivery from accidental retries.
- **Readiness is separate from delivery.** The initiator probes TCP availability without sending,
  then opens a new connection for the single request. Response errors cannot trigger another write.
- **Stable control APIs.** Health, pending/terminal result, and per-correlation observation endpoints
  avoid log parsing for traffic assertions.
- **`deny_unknown_fields` config.** A typo'd YAML key fails loudly rather than being silently ignored.
- **SIGTERM handling.** Because the binary is deployed in k8s, it handles SIGTERM so pod
  termination/`helm upgrade` drains it cleanly (avoiding port-forward flakes in the e2e).
- **Hardened lints.** `#![deny(clippy::unwrap_used, expect_used, panic)]` and
  `#![forbid(unsafe_code)]`; all failure paths return `pw_errs::Result`.

## Dependencies
Internal: `pw-errs` (`Error`/`Result`). External: `tokio` (TCP, timeouts, signals), `tokio-util`
(`CancellationToken`), `serde`/`serde_json`, `serde_yaml`, `sha2`, `clap`, `tracing`, and
`tracing-subscriber`.

## Testing
Rust tests cover legacy TCP parsing/traffic/health plus the correlated HTTP contract: exactly one
successful request, wrong status/header/digest without retry, pre-write connection failure,
duplicate-correlation `409`, body/header bounds, secret-header exclusion, pending/terminal control
documents, and bounded shutdown. The deployment harness tests the sidecar topology and exercises the
HTTP modes through the real connector → proxy → relay path.
