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

The [versioned app-agent](../../examples/config/agent.yaml) and the older unversioned file below
share one resolver. See the [field contract](../../examples/config/README.md) for differences.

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

For an HTTPS upstream, put complete PEM CA bundles in that app's `tls_ca_pems` list; YAML
block scalars preserve PEM newlines. These roots are independent of `--ca`/cluster tunnel
trust. Empty, invalid or absent HTTPS roots fail construction before tunnel readiness.
The URI hostname is verified and used for SNI; TCP plus TLS handshake has one 10-second
deadline. There is no system-root fallback, insecure verifier, or plaintext retry.
Use file-based app entries for HTTPS: the `--app-name`/`--app-uri` shortcut replaces the
entry and does not inherit its roots. The create-relay API preserves `tls_ca_pems` in generated
YAML; when using a UI/CLI without a roots field, populate the YAML before deployment.

`RUST_LOG` controls the `tracing-subscriber` filter (default `info`).

## Architecture & Implementation
`main()` initializes tracing and runs `run().await`, mapping the result to an
`ExitCode`.

`run()` resolves immutable process configuration, translates app or Kubernetes settings into a
protocol-specific `RelayEndpointDialer`, and constructs one `pw_tunnel::RelaySupervisor`. The
supervisor owns durable identity bootstrap and renewal, DNS refresh, one authenticated tunnel per
configured proxy endpoint, bounded dial stages, jittered retry, inventory heartbeat, health state,
and cancellation. The binary only adapts configuration and translates a terminal supervisor outcome
into process exit status.

Relay identity generations are stored below `--identity-dir` (default
`/var/lib/pathwarden/relay`). Kubernetes mounts a writable identity volume there while retaining a
read-only root filesystem. Relay YAML is read once at startup; operator changes continue to use the
immutable ConfigMap rollout.

App and Kubernetes modes both use the same supervisor contract. Their only difference is the
`RelayEndpointDialer`: `AppRelayDialer` creates app channel handlers and `KubeRelayDialer` creates
Kubernetes channel handlers. Each authenticated generation also constructs the inventory and audit
clients from that immutable identity snapshot.

## Key Design Decisions & Rationale
- **Desired endpoint set.** The relay dials every configured proxy endpoint; all protected-resource
  reachability remains outbound through reverse tunnels.
- **Durable verified identity.** Bootstrap and renewal are supervisor responsibilities. Complete,
  validated identity generations are persisted atomically and each dial pins one immutable
  generation.
- **Heartbeat gates readiness.** An authenticated endpoint is ready only after successful inventory
  registration. Periodic heartbeat maintains the 600-second inventory lease.
- **Config file as source of truth; secret stays in env.** Non-secret settings live in immutable YAML
  mounted from a ConfigMap. The join token enters only through `--token`/env, and config changes
  require rollout rather than file watching.
- **One supervisor in both modes.** App and Kubernetes entry points share identity, retry, health,
  and cancellation behavior; protocol-specific dialers retain their channel handling.
- **Hardened lints.** `#![deny(clippy::unwrap_used, expect_used, panic)]` and
  `#![forbid(unsafe_code)]`.

## Dependencies
Internal: `pw-errs`, `pw-authclient` (`Client`), `pw-app`
(`relay::AppRelayDialer`, `AppSpec`, `TcpPort`). External: `clap` (derive + env),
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
