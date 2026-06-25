# pathway-agent — Design

## Purpose

`pathway-agent` (binary `pathway-agent`) is the in-VM access agent baked into a
Pathway's guest image (specs/pathways §3.11; Requirement 7, 15). On boot it reads
its injected identity and cluster coordinates, then dials *out* to the proxy over
the tunnel-TLS ALPN. Because its delegated certificate is routed to
`pathway/<id>`, the proxy keys the resulting reverse tunnel under that pathway.
Each bridged user connection becomes an SSH session served by
`pw_ssh::server::serve_ssh`, which validates the user's SSH certificate against
the cluster SSH CA. Optionally, the agent records each interactive session
transcript (Requirement 15). The guest exposes **no inbound port** — all
reachability is via the outbound tunnel.

Crate lints: `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`
and `#![forbid(unsafe_code)]`.

## CLI / Configuration

Built with `clap` (derive). `Cli` — every flag also has an env fallback (the
injected config the runtime writes onto the config drive / MMDS at provision):

| Flag | Env | Default | Meaning |
| --- | --- | --- | --- |
| `--proxy-addr <host:port>` | `PATHWAY_AGENT_PROXY_ADDR` | `127.0.0.1:443` | Proxy address to dial |
| `--proxy-sni <host>` | `PATHWAY_AGENT_PROXY_SNI` | `localhost` | SNI presented to the proxy |
| `--cert <path>` | `PATHWAY_AGENT_CERT` | (required) | Delegated certificate PEM (routes to `pathway/<id>`) |
| `--key <path>` | `PATHWAY_AGENT_KEY` | (required) | Delegated private key PEM |
| `--ca <path>` | `PATHWAY_AGENT_CA` | (required) | Cluster CA certificate PEM (tunnel mTLS roots) |
| `--ssh-ca <path>` | `PATHWAY_AGENT_SSH_CA` | (optional) | Cluster SSH CA public key(s), OpenSSH format, newline-separated |
| `--record` | `PATHWAY_AGENT_RECORD` | `false` | Record interactive session transcripts (Requirement 15) |

`RUST_LOG` controls the `tracing-subscriber` env filter (default `info`).

At boot, `run()` reads `--cert`, `--key`, and `--ca` from disk
(`read_file` → `std::fs::read_to_string`, mapping failures to `Error::not_found`).
If `--ssh-ca` is set, the file's lines are parsed via `pw_ssh::server::parse_ssh_ca_pubkeys`
into the set of CA public keys that `serve_ssh` will trust; absent, the set is
empty (no user cert can validate — closed by default).

## Architecture & Implementation

`main()` initializes `tracing-subscriber` (env filter, default `info`) and maps
`run()`'s `Result` to `ExitCode::SUCCESS`/`FAILURE`.

### Boot sequence (`run()`)

1. **Parse + read injected config.** Parse `Cli`, read the cert/key/CA PEMs, and
   parse the optional SSH CA public keys.
2. **Build the handler.** Construct a `PathwaySshHandler::new(ssh_ca_pubkeys)?` —
   this is where the **stable per-agent SSH host key is generated once** (see
   below). `new` returns `Result<Self>` because host-key generation can fail.
3. **Optional recording.** If `--record`, attach a recorder via
   `with_recorder(Arc::new(pw_session::BufferRecorder::default()))` (a buffered
   in-VM recorder; production wires a durable sink — Requirement 15.1).
4. **Shutdown.** Wrap the handler in an `Arc`, create a `CancellationToken`, and
   spawn a signal handler that cancels it on `ctrl_c` (SIGINT).
5. **Serve.** Enter `serve_loop`, which maintains the outbound tunnel.

### The reconnect loop (`serve_loop`)

A reconnect loop with exponential backoff (1s, doubling, capped at 60s; reset to
1s after a clean session). Each iteration checks the shutdown token, calls
`dial_and_serve`, then `select!`s between the shutdown token and a backoff sleep.
A cancelled token returns `Ok(())`. Tunnel errors are logged at `warn` and retried.

### Opening one tunnel (`dial_and_serve`)

1. Build a rustls `ClientConfig` via `tunnel_client_config` (below).
2. `TcpStream::connect(proxy_addr)`, then `TlsConnector::connect(server_name, tcp)`
   with `server_name` derived from `--proxy-sni`. This is the **outbound mTLS**:
   the agent presents its delegated client cert; the proxy verifies it and routes
   the tunnel to `pathway/<id>`.
3. Generate a fresh inner-SSH **transport** host key (`pw_tunnel::generate_host_key()`)
   and call `pw_tunnel::serve_relay_with(tls, host_key, handler)`. This runs the
   relay-side inner SSH server over the TLS stream, dispatching every bridged
   channel to the `PathwaySshHandler` until the session ends.

> Note: there are two host keys. `dial_and_serve` generates a host key for the
> *outer tunnel transport* (`serve_relay_with`) per connection, while
> `PathwaySshHandler` holds a separate **stable** host key for the *inner user
> SSH sessions* served by `serve_ssh` — generated once and reused across
> reconnects so the guest's SSH host key does not change.

### `tunnel_client_config`

Builds the mTLS `ClientConfig`: parses the cert chain (`rustls_pemfile::certs`,
erroring on an empty chain) and the private key (`rustls_pemfile::private_key`),
loads the CA PEM(s) into a `RootCertStore`, builds the config on the ring crypto
provider with safe default protocol versions and client-auth cert, and sets
`alpn_protocols = [pw_mux::ALPN_TUNNEL_TLS]`. All PEM/crypto failures map to
`Error::bad_parameter`/`Error::internal`.

### `PathwaySshHandler` — the per-channel SSH server

Implements `pw_tunnel::ChannelHandler`. One handler instance serves the whole
tunnel; `handle(stream)` is invoked once per bridged user connection. Fields:

- `ca_pubkeys: Vec<PublicKey>` — the cluster SSH CA keys `serve_ssh` validates
  user certs against.
- `host_key: russh::keys::PrivateKey` — **the stable per-agent SSH host key,
  generated exactly once in `new()`** (via `pw_tunnel::generate_host_key()`) and
  **cloned per connection** in `handle`. This keeps the guest's host key constant
  across reconnects.
- `recorder: Arc<dyn Recorder>` — `NoopRecorder` by default; replaced by
  `with_recorder`.
- `record: bool` — whether to tee bytes to the recorder.
- `session_seq: AtomicU64` — a monotonic counter naming each recorded session
  (`pathway-session-<n>`).

`handle(stream)`:
1. Clone the stable `host_key`.
2. If `record`, allocate a session id from `session_seq`, wrap the stream in a
   `RecordingStream`, and call `serve_ssh(recorded, host_key, ca_pubkeys.clone())`.
3. Otherwise call `serve_ssh(stream, host_key, ca_pubkeys.clone())` with the raw
   stream (Requirement 15.2 — recording off passes through unchanged).

`serve_ssh` runs the inner user-facing SSH server, validating the user's OpenSSH
certificate against `ca_pubkeys`; `auth none` is rejected (only certificates are
accepted).

### `RecordingStream` — non-blocking transcript tee (Requirement 15.3)

`RecordingStream<S>` wraps the bridged stream and tees the **server's outbound
bytes** (the transcript the user sees) to a `Recorder`. To keep the synchronous
`poll_write` path from ever awaiting the async recorder:

- `new` spawns a **background drain task** over an
  `mpsc::unbounded_channel::<Vec<u8>>`: it `recorder.write(&session_id, &chunk)`s
  each received chunk, and on channel close calls `recorder.close(&session_id)` to
  finalize the recording.
- `poll_read` delegates straight to the inner stream (reads are not recorded).
- `poll_write` delegates to the inner stream, and **on a successful write** sends
  a copy of the written bytes (`buf[..n]`) down the channel (errors ignored — a
  full/closed channel never blocks or fails the data path). `poll_flush` /
  `poll_shutdown` delegate to the inner stream.
- On drop, the sender closes, the drain task finishes its queue, and `close`
  finalizes the transcript.

## Key Design Decisions & Rationale

- **Outbound-only, routed to `pathway/<id>`.** The agent only dials the proxy; the
  delegated cert routes the tunnel to the pathway's id, so the guest needs no
  inbound port and the proxy can reach it by pathway id. This is the core security
  posture.
- **Stable inner SSH host key, generated once.** `new()` mints the user-facing SSH
  host key a single time and clones it per connection, so a client's known-hosts
  entry stays valid across agent reconnects — unlike the per-connection *tunnel
  transport* key, which is ephemeral by design (the outer mTLS is the trust
  boundary).
- **Certificate-only SSH auth.** `serve_ssh` validates the user's OpenSSH cert
  against the cluster SSH CA and rejects `auth none`, so access is gated on a
  cluster-issued user certificate, not passwords or trust-on-first-use.
- **Recording teed off the write path via a background channel.** Teeing on
  `poll_write` and draining asynchronously means recording never adds latency or a
  failure mode to the user's session; a slow or failing recorder cannot stall or
  break access (Requirement 15.3). Recording defaults off and is a pure
  pass-through when disabled (15.2).
- **Reconnect with capped exponential backoff.** A transient proxy outage is
  ridden out (1s→60s) without hammering, and a clean session resets the backoff;
  shutdown is honored promptly via the cancellation token.
- **Fail-closed config.** Missing files error at boot; an empty SSH CA set means no
  user cert can validate; PEM/crypto errors abort the tunnel rather than
  proceeding insecurely.

## Dependencies

Internal: `pw-errs` (`Error`/`Result`), `pw-tunnel`
(`serve_relay_with`, `ChannelHandler`, `RwStream`, `generate_host_key`), `pw-ssh`
(`server::serve_ssh`, `server::parse_ssh_ca_pubkeys`), `pw-session`
(`Recorder`, `NoopRecorder`, `BufferRecorder`), `pw-mux` (`ALPN_TUNNEL_TLS`).
External: `clap` (derive + env), `tokio` (runtime, `io`, `net`, `signal`, `sync`),
`tokio-util` (`CancellationToken`), `tokio-rustls` / `rustls` / `rustls-pemfile`
(mTLS client config on the ring provider), `russh` (`keys::{PrivateKey, PublicKey}`),
`async-trait`, `tracing`, `tracing-subscriber`.

## Testing

In-process tests over a `tokio::io::duplex` pipe, driving `PathwaySshHandler::handle`
with a minimal russh client (`TestClient`) that accepts any host key. The test
module is annotated `#[allow(clippy::unwrap_used, clippy::expect_used)]`.

- `handler_serves_ssh_and_rejects_auth_none` — a client completes the SSH
  transport handshake and `auth none` is **rejected** (only OpenSSH certificates
  are accepted); the rejection — rather than a hang or transport failure — proves
  `serve_ssh` ran end-to-end over the bridged stream.
- `recording_enabled_captures_session_bytes` — with a `CountingRecorder` and
  recording on, the SSH server's outbound bytes (banner + key exchange) are teed
  to the recorder; after the session drops, the recorder has captured `> 0` bytes,
  proving the `RecordingStream` tee and background drain work (Requirement 15.1).
- `recording_disabled_still_serves` — with the default `NoopRecorder` (record
  off), the session still serves and rejects `auth none`, confirming recording is
  a pure pass-through when disabled (Requirement 15.2/15.3).

The tunnel transport, the inner SSH server (`serve_ssh`/`validate_user_cert`), and
the egress broker (`pw-pathways-egress`) carry their own tests; this binary is the
boot/wiring layer.
