# relay — Design

## Purpose
`relay` (crate `pw-relay-bin`, binary `relay`) is the pathwarden reverse-tunnel
agent. It runs next to an application that lives behind a firewall/NAT, joins the
cluster through the proxy, and opens an outbound reverse SSH tunnel so the proxy
can reach that application without any inbound port being exposed. It also
registers the app in inventory and heartbeats to keep it discoverable.

## CLI / Configuration
Built with `clap` (derive). `Cli`:

| Flag / Env | Default | Meaning |
| --- | --- | --- |
| `--proxy-addr <host:port>` | `127.0.0.1:443` | Proxy address — the single connection point |
| `--proxy-sni <host>` | `localhost` | SNI/hostname presented to the proxy (must match its server cert) |
| `--token <t>` (env `PATHWARD_JOIN_TOKEN`) | (required) | Join token |
| `--node-name <n>` | `relay-1` | Node name to register as |
| `--app-name <n>` | (required) | Application name to serve |
| `--app-uri <uri>` | (required) | Upstream URI, e.g. `tcp://127.0.0.1:8080` |

`RUST_LOG` controls the `tracing-subscriber` filter (default `info`).

## Architecture & Implementation
`main()` initializes tracing and runs `run().await`, mapping the result to an
`ExitCode`.

`run()`:
1. **Bootstrap CA.** Builds a `pw_authclient::Client` against `--proxy-addr` with
   no CA pinned, then `GET /auth/v1/ca/certs`, decodes the `certs` array, and
   pins the first CA PEM via `client.set_ca(...)`. Subsequent calls are over the
   verified TLS path.
2. **Join.** `POST /auth/v1/join` with `{"token", "node_name"}`; parses
   `cert_pem`, `key_pem`, and `ca_cert_pem` from the response — the relay's own
   certificate.
3. **App spec.** Builds a `BTreeMap<String, AppSpec>` with one entry mapping
   `--app-name` → `AppSpec { uri: --app-uri, tcp_ports: [] }`.
4. **Shutdown.** Creates a `CancellationToken`; a signal task cancels it on
   SIGINT (`ctrl_c`).
5. **Heartbeat.** `spawn_heartbeat` registers the app and re-registers on a loop:
   `PUT /auth/v1/resources/app/default/{app_name}` with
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
- **Single app per process.** The CLI serves exactly one `--app-name`/`--app-uri`
  (though `run_relay` accepts a map); multiple apps are deployed as multiple relay
  processes, keeping each relay's lifecycle and failure domain small.
- **Hardened lints.** `#![deny(clippy::unwrap_used, expect_used, panic)]` and
  `#![forbid(unsafe_code)]`.

## Dependencies
Internal: `pw-errs`, `pw-authclient` (`Client`), `pw-app`
(`relay::run_relay`, `AppSpec`). External: `clap` (derive + env), `tokio`,
`tokio-util` (CancellationToken), `serde_json`, `http`, `tracing`,
`tracing-subscriber`.

## Testing
Smoke-tested live via `test/e2e.sh`: the script launches `relay --proxy-addr
localhost:<port> --proxy-sni localhost --token $TOKEN --node-name relay-e2e
--app-name echo --app-uri tcp://127.0.0.1:39999` and then asserts the server log
shows `relay tunnel registered` (i.e. the relay joined and registered in the
proxy `RelayPool`). The tunnel transport and app bridging are covered by
`pw-app` tests.
