# relay — Design

## Purpose
`relay` (crate `pw-relay-bin`, binary `relay`) is the pathwarden reverse-tunnel
agent. It runs next to an application that lives behind a firewall/NAT, joins the
cluster through the proxy, and opens an outbound reverse SSH tunnel so the proxy
can reach that application without any inbound port being exposed. It also
registers the app in inventory and heartbeats to keep it discoverable.

## CLI / Configuration
The relay's non-secret settings come from a **YAML config file** (`--config <path>`, the source of
truth); CLI flags override individual fields, and built-in defaults fill the rest (precedence:
**flag > file > default**). The join token is a secret and is **never** read from the file — it
always comes from `--token` / `PATHWARD_JOIN_TOKEN` so it can stay in a Kubernetes Secret rather than
a mounted ConfigMap.

Config file schema (`config.rs`, `RelayConfig`, `#[serde(deny_unknown_fields)]`):

```yaml
proxy_addr: "pathwarden.example.com:443"   # default 127.0.0.1:443
proxy_sni:  "pathwarden.example.com"       # default localhost
node_name:  "relay-1"                      # default relay-1
apps:                                       # one or more; at least one required
  - name: web
    uri:  "http://127.0.0.1:8080"
  - name: range-app
    uri:  "tcp://127.0.0.1"
    tcp_ports: [9000, 9001]                # optional single ports for a multi-port app
```

`Cli` (clap derive): `--config <path>`, `--token` (env `PATHWARD_JOIN_TOKEN`, required), and the
optional overrides `--proxy-addr` / `--proxy-sni` / `--node-name` / `--app-name` + `--app-uri` (the
latter pair, given together, replace the file's `apps` with a single app). See
[`examples/config/relay.yaml`](../../examples/config/relay.yaml).

`RUST_LOG` controls the `tracing-subscriber` filter (default `info`).

## Architecture & Implementation
`main()` initializes tracing and runs `run().await`, mapping the result to an
`ExitCode`.

`run()`:
0. **Resolve config.** `load_relay_config(--config)` (or an empty `RelayConfig` if
   `--config` is absent), then `resolve_relay(file, overrides)` applies the CLI
   overrides and defaults, producing a `ResolvedRelay { proxy_addr, proxy_sni,
   node_name, apps }`. Resolution errors (e.g. no app, an empty app field,
   `--app-name` without `--app-uri`) abort before any network call.
1. **Bootstrap CA.** Builds a `pw_authclient::Client` against the resolved
   `proxy_addr` with no CA pinned, then `GET /auth/v1/ca/certs`, decodes the
   `certs` array, and pins the first CA PEM via `client.set_ca(...)`. Subsequent
   calls are over the verified TLS path.
2. **Join.** `POST /auth/v1/join` with `{"token", "node_name"}`; parses
   `cert_pem`, `key_pem`, and `ca_cert_pem` from the response — the relay's own
   certificate.
3. **App spec.** Builds a `BTreeMap<String, AppSpec>` from the resolved `apps`
   (each `AppEntry` → `AppSpec { uri, tcp_ports }`, single config ports mapped to
   single-port `TcpPort`s).
4. **Shutdown.** Creates a `CancellationToken`; a signal task cancels it on
   SIGINT (`ctrl_c`).
5. **Heartbeat.** `spawn_heartbeat` registers **every** app and re-registers all
   of them on a loop: `PUT /auth/v1/resources/app/default/{app_name}` with
   `{"addr": app_uri, "ttl_secs": 600}`, repeating every `INVENTORY_TTL_SECS/2`
   (300s) until shutdown. Failures are logged and retried; success logs a debug
   heartbeat.
6. **Run tunnel.** `pw_app::relay::run_relay(proxy_addr, proxy_sni, cert_pem,
   key_pem, [ca_cert_pem], apps, shutdown)` opens and maintains the reverse SSH
   tunnel, reconnecting as needed and bridging proxied connections to the app's
   upstream URI (HTTP/TCP). This call blocks until shutdown.

Helpers `string_field` / `string_array` extract required JSON values and error
on missing fields.

## Key Design Decisions & Rationale
- **Single outbound connection.** The relay only dials the proxy
  (`--proxy-addr`); all reachability is via the reverse tunnel, so the protected
  app needs no inbound firewall rules. This is the core security posture of
  pathwarden.
- **TOFU-style CA bootstrap then pin.** The first request fetches the cluster CA
  and pins it before joining, so the join (which carries the token) runs over a
  verified TLS channel rather than blindly trusting the proxy.
- **TTL-based inventory with half-TTL heartbeat.** Registering with a 600s TTL
  and re-registering every 300s gives the control plane automatic cleanup of dead
  relays while comfortably beating expiry under transient failures.
- **Heartbeat decoupled from the tunnel.** Inventory registration runs in its own
  task so tunnel reconnects and heartbeats fail/retry independently.
- **Config file as source of truth; secret stays in env.** Non-secret settings
  live in a versionable YAML file (mounted from a ConfigMap in Kubernetes); only
  the join token is passed via `--token`/env (a Secret), so the ConfigMap never
  carries a credential.
- **Multiple apps per process.** The config `apps` list maps to `run_relay`'s app
  map, and the heartbeat registers each; a single-app file (one list entry) is the
  common case and still keeps each relay's failure domain small.
- **Hardened lints.** `#![deny(clippy::unwrap_used, expect_used, panic)]` and
  `#![forbid(unsafe_code)]`.

## Dependencies
Internal: `pw-errs`, `pw-authclient` (`Client`), `pw-app`
(`relay::run_relay`, `AppSpec`, `TcpPort`). External: `clap` (derive + env),
`serde` + `serde_yaml` (config file), `tokio`, `tokio-util` (CancellationToken),
`serde_json`, `http`, `tracing`, `tracing-subscriber`.

## Testing
`config.rs` unit tests cover the schema (parse, unknown-field rejection) and
`resolve_relay` (defaults, flag-overrides-file, `--app-name` without `--app-uri`,
empty-app rejection, at-least-one-app requirement). Smoke-tested live via
`test/e2e.sh`, which writes a small `relay.yaml` and launches `relay --config
$WORK/relay.yaml --token $TOKEN`, then asserts the server log shows `relay tunnel
registered` (the relay joined and registered in the proxy `RelayPool`). The tunnel
transport and app bridging are covered by `pw-app` tests.

## Console/CLI-generated relays (specs/resources-console)

A relay's `--config` YAML and its join token can now be generated for an operator from the admin
console (Add Relay) or `pathwardctl relay create`, which mint a single-use, expiring node-join token
and render a `RelayConfig`-shaped YAML (the token is delivered separately via `--token` /
`PATHWARD_JOIN_TOKEN`, never embedded in the YAML). The relay binary is unchanged — it consumes that
YAML and token exactly as before; the dynamic token is accepted at join because the server runs its
`TokenValidator` with the dynamic node-token store enabled.
