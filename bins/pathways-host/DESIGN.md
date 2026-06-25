# pathways-host — Design

## Purpose
`pathways-host` is the deployable pathwarden Pathways **host agent**. It runs on a
VM host — a laptop, a customer fleet box, or an AWS EC2 bare-metal (`.metal`)
instance — and lets the control plane run Pathways (VMs) there without the control
plane having any access into the host's network. It joins the cluster through the
proxy's `pathward-auth` path to obtain a `pathways-host` certificate, then dials
*out* to the proxy over `pathward-tunnel-tls` (mTLS) and serves the host-agent RPC
(`pw_pathways_remote::HostAgentServer`), driving a *local* `pw_pathways::VmBackend`
to manage real VMs. It exposes no inbound port (spec §3.10, Requirement 5).

Crate lints: `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`
and `#![forbid(unsafe_code)]`.

## CLI / Configuration
Built with `clap` (derive). `Cli`:

| Flag / Env | Default | Meaning |
| --- | --- | --- |
| `--proxy-addr <host:port>` | `127.0.0.1:443` | Proxy address — the single connection point |
| `--proxy-sni <host>` | `localhost` | SNI / hostname presented to the proxy (must match its server cert) |
| `--token <t>` (env `PATHWARD_JOIN_TOKEN`) | (required) | Join token; must grant the `pathways-host` role |
| `--node-name <n>` | `pathways-host-1` | Host name to register/join as |
| `--backend <mock\|firecracker>` | `mock` | Local VM backend to drive |

`RUST_LOG` controls the `tracing-subscriber` env filter (default `info`).

`--backend` selects the local backend via `build_backend`:
- `mock` → `pw_pathways::MockBackend::new("mock")` (the default; in-memory, for
  dev/CI/e2e).
- `firecracker` → `pw_pathways_firecracker::FirecrackerBackend::new(
  FirecrackerConfig::default())` (real microVMs).
- anything else → `bad_parameter("unknown backend: …")`.

## Architecture & Implementation
`main()` initializes `tracing-subscriber` (env filter, default `info`) and runs
`run().await`, mapping the result to `ExitCode::SUCCESS`/`FAILURE` and logging any
error.

`run()` sequence:

1. **Backend.** `build_backend(&cli.backend)` constructs the local
   `Arc<dyn VmBackend>` (mock or firecracker) up front, so an unknown backend name
   fails before any network I/O.
2. **Bootstrap CA.** Builds a `pw_authclient::Client` against `--proxy-addr` with
   no CA pinned, `GET /auth/v1/ca/certs`, extracts the `certs` array, and pins the
   first CA PEM via `client.set_ca(...)`. Subsequent requests run over the verified
   TLS path.
3. **Join.** `POST /auth/v1/join` with `{"token", "node_name"}`
   (`content-type: application/json`); parses `cert_pem`, `key_pem`, and
   `ca_cert_pem` from the response — the host agent's own `pathways-host`
   certificate. (The token must grant the `pathways-host` role for the proxy to
   accept the tunnel and register the host.)
4. **Shutdown.** Creates a `CancellationToken`; `spawn_signal_handler` cancels it
   on SIGINT (`ctrl_c`).
5. **Serve loop.** `serve_loop` dials the proxy and serves the RPC, reconnecting
   with exponential backoff until shutdown.

`serve_loop`:
- Backoff starts at 1s, doubling to a 60s cap; a *clean* tunnel close
  (`dial_and_serve` returns `Ok`) resets backoff to 1s and reconnects, while an
  error logs a warning and backs off.
- Between attempts it `tokio::select!`s on `shutdown.cancelled()` vs the backoff
  sleep, so a signal interrupts the wait immediately and returns `Ok(())`.

`dial_and_serve`:
- Builds the mTLS `ClientConfig` (`tunnel_client_config`), wraps it in a
  `TlsConnector`, parses `--proxy-sni` into a `ServerName`, opens a `TcpStream` to
  `--proxy-addr`, and TLS-`connect`s.
- Generates a fresh inner SSH host key (`pw_tunnel::generate_host_key`) and calls
  `HostAgentServer::serve(tls, host_key, backend)`, which runs the inner SSH server
  and dispatches each control-plane channel as one host-agent RPC stream against
  the local backend. This blocks until the tunnel closes.

`tunnel_client_config(cert_pem, key_pem, ca_pems)` builds the outbound mTLS config:
- Parses the host cert chain (`rustls_pemfile::certs`; errors if empty) and the
  private key (`rustls_pemfile::private_key`).
- Loads the CA PEM(s) into a `RootCertStore` to verify the proxy's server cert.
- Builds a ring-provider `ClientConfig` with safe default protocol versions, the
  root store, and `with_client_auth_cert(chain, key)` (mTLS), then sets
  `alpn_protocols = [pw_mux::ALPN_TUNNEL_TLS]` so the proxy routes the connection to
  its tunnel listener.

Helpers `string_field` / `string_array` extract required JSON values and error on
missing fields.

## Key Design Decisions & Rationale
- **Single outbound connection, no inbound port.** The host agent only dials the
  proxy (`--proxy-addr`) and serves the RPC as the inner SSH *server* over that one
  mTLS stream. A privileged VM host on a customer fleet or EC2 needs no inbound
  firewall rules — the same security posture as the app `relay`.
- **Joins exactly like a relay.** Reusing the `fetch-CA → pin → join` flow and the
  `pathward-tunnel-tls` ALPN means the host agent is just another tunnel client to
  the proxy; the only difference is the role (`pathways-host`) and that it serves
  the Pathways RPC instead of bridging an app. This keeps the proxy's tunnel
  dispatch uniform.
- **TOFU-style CA bootstrap then pin.** The first request fetches and pins the
  cluster CA before the join (which carries the token), so the token travels over a
  verified TLS channel rather than blindly trusting the proxy.
- **Backend chosen at the edge.** `--backend mock|firecracker` keeps the privileged
  firecracker surface entirely inside this binary; the control plane sees only the
  `RemoteBackend`/RPC and is unchanged whether a host runs mock or real VMs
  (Requirement 14.5). `mock` as the default makes the agent runnable in CI/e2e with
  no virtualization.
- **Reconnect with capped backoff; signal-interruptible.** A dropped tunnel is
  expected (proxy restarts, network blips); exponential backoff to 60s avoids hot
  reconnect loops, a clean close resets backoff for fast recovery, and the
  `select!` on the shutdown token makes Ctrl-C responsive even mid-backoff.
- **Fresh inner SSH host key per dial.** The inner SSH host key is ephemeral
  (`generate_host_key` each connect) because the outer mTLS handshake is the sole
  trust boundary — `pw-tunnel` does not pin the inner host key.
- **Hardened lints.** `#![deny(clippy::unwrap_used, expect_used, panic)]` and
  `#![forbid(unsafe_code)]` push every failure path through `Result`.

## Dependencies
Internal: `pw-errs` (`Error`/`Result`), `pw-authclient` (`Client` for CA fetch +
join), `pw-pathways` (`VmBackend`, `MockBackend`),
`pw-pathways-firecracker` (`FirecrackerBackend`, `FirecrackerConfig`),
`pw-pathways-remote` (`HostAgentServer`), `pw-tunnel` (`generate_host_key`),
`pw-mux` (`ALPN_TUNNEL_TLS`). External: `clap` (derive + env), `tokio`
(`net::TcpStream`, `signal`, `time`), `tokio-rustls` (`TlsConnector`), `rustls`
(`ClientConfig`, `RootCertStore`, ring provider, pki types), `rustls-pemfile`,
`tokio-util` (`CancellationToken`), `serde_json`, `http`, `tracing`,
`tracing-subscriber`.

## Testing
Unit test `backend_selection` asserts `build_backend` returns `Ok` for both `mock`
and `firecracker` and `Err` for an unknown name — pinning the `--backend` contract
(notably that `firecracker` constructs successfully). The host-agent RPC round-trip
itself (`HostAgentServer` ↔ `RemoteBackend` over a duplex) is covered in
`pw-pathways-remote`; the full join → tunnel → provision path is exercised
end-to-end by the Pathways e2e against a running `pathward-server`.
