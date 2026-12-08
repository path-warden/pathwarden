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
| `--token <t>` (env `PATHWARD_JOIN_TOKEN`) | first enrollment only | Token authorizing the exact host role/name; never a recovery fallback |
| `--node-name <n>` | `pathways-host-1` | Host name to register/join as |
| `--backend <mock\|firecracker>` | `firecracker` | Production runtime; mock additionally requires `--test-only-mock` |
| `--ca <path>` (env `PATHWARD_ROOT_CA`) | (required) | Pinned bootstrap CA PEM file |
| `--firecracker-config <path>` | required for Firecracker | Protected JSON configuration with mandatory signed catalog inputs |
| `--state-dir <path>` | required | Precreated private `0700` journal/runtime root, retained across restarts |
| `--profile <path>` | required for Firecracker | Protected capability profile; digest and labels become signed host claims |
| `--test-only-mock` | false | Explicit test runtime opt-in; cannot qualify a production host |

`RUST_LOG` controls the `tracing-subscriber` env filter (default `info`).

`--proxy-sni` applies to enrollment, identity renewal, trust recovery, and the management tunnel.
The dial address may be an IP address without weakening certificate-name verification. An isolated
Firecracker-host smoke enrolled and registered through `127.0.0.1` with verified name `localhost`.

`--backend` selects the local backend via `build_backend`:
- `mock` → `pw_pathways::MockBackend::new("mock")`, only with explicit test opt-in.
- `firecracker` → loads protected configuration, requires `run_dir` to identify the same
  directory held by the exclusive host journal, loads the signed catalog, and runs real
  KVM/API/version, delegated cgroup, namespace, isolated TAP and runtime-root probes.
  Failure stops startup before enrollment. Probe success is not guest-isolation qualification.
- anything else → `bad_parameter("unknown backend: …")`.

The configuration and signed manifest format are documented in
[`pw-pathways-firecracker`](../../crates/pathways-firecracker/DESIGN.md).
The catalog is an operator-owned immutable directory on this host; it is not mounted in the Root.
Private images and operation-generation ownership receipts live in the configured persistent
`run_dir`. Mock image references remain confined to `MockBackend`; Firecracker has no unsigned
image-path fallback. `deploy/systemd/pathways-host.service` provides read-only catalog and
persistent private-state mounts; installing it is not runtime qualification.

## Architecture & Implementation

1. Securely open the operator CA, rejecting unsafe ownership/mode, links and nonregular files.
   Open the private journal root, take its exclusive flock, and compare the persisted anchor
   digest. There is no CA discovery, TOFU or system trust-store inheritance.
2. Validate the operator profile and runtime prerequisites before enrollment. Production uses
   Firecracker; the proxy rejects a test-only mock host as a production registration.
3. Recover the persisted certificate, key and signed trust enrollment. Corrupt or expired
   identity is terminal, not permission to use a token. First enrollment durably records its
   operation before submitting it; an uncertain response remains an operator-visible unknown.
4. Obtain and acknowledge a fresh recovery trust view before publishing authority. Auth
   enrollment/renewal binds host ID, backend, labels, profile digest, lease ID and generation.
   New management connections advance generation. Same-generation certificate renewal does
   not rewrite identity metadata. The 15-second host lease is renewed every five seconds and
   never extends beyond the source certificate.
5. Persist the generation fence before serving effects. Existing live or uncertain mutating
   operations quarantine a restart until inventory reconciliation; reconnect is not adoption.
   Host workers retain journal ownership and check lease, cancellation, monotonic/wall expiry,
   operation deadline and the durable generation fence.
6. Dial outbound mTLS with `pathward-tunnel-tls` ALPN. Require the peer's exact proxy role,
   local cluster and absence of routed/host/bot claims. The inner SSH key is ephemeral; outer
   TLS possession and verified claims are the authority boundary. Channels carry correlated,
   independently bounded RPC operations, not a shared serialized command stream.
7. Continuously enforce current trust, peer/source expiry and lease authority, including
   while TLS/SSH establishment stalls. SIGINT/SIGTERM cancel work and close the transport.
   Shutdown drains owned work with a 30-second bound; uncertain effects retain ownership. For
   forwarded runtime admissions, the authenticated relay closes before admission owners are
   joined (bounded to five seconds), allowing SessionGuard cleanup to complete; only an
   unresponsive owner is aborted and its runtime remains journal-uncertain.

Transient transport failures use interruptible jittered exponential backoff from one to
60 seconds; a connection stable for 60 seconds resets it. Permanent identity/configuration
failures and indeterminate enrollment/generation changes are terminal. A lost renewal
response is not automatically retried with a new operation or replaced by token enrollment.

## Key Design Decisions & Rationale

- **Outbound-only admission.** The host is the inner SSH client and receives control-plane
  channels over its established authenticated connection. It exposes no inbound host port.
- **One protected ownership root.** Runtime directory identity must match the flocked journal
  directory by device/inode. Different journals cannot independently authorize the same root.
- **Finite authority, retained uncertainty.** A tunnel or lease failure denies new effects;
  it does not prove an existing VM, TAP or private image absent. T27 inventory reconciliation
  and T29 real-host qualification remain separate release gates.
- **No compatibility fallback.** Legacy handles, unsafe anchors, stale generations and
  production mock registrations are rejected rather than silently upgraded or trusted.
- **Hardened lints.** `#![deny(clippy::unwrap_used, expect_used, panic)]` and
  `#![forbid(unsafe_code)]` keep error paths explicit.


## Dependencies
Internal: `pw-errs` (`Error`/`Result`), `pw-authclient` (host enrollment, renewal and recovery),
`pw-pathways` (`VmBackend`, `EffectFence`, `MockBackend`),
`pw-pathways-firecracker` (`FirecrackerBackend`, `FirecrackerConfig`),
`pw-pathways-remote` (`HostAgentServer`), `pw-tunnel` (`generate_host_key`),
`pw-mux` (`ALPN_TUNNEL_TLS`). External: `clap` (derive + env), `tokio`
(`net::TcpStream`, `signal`, `time`), `tokio-rustls` (`TlsConnector`), `rustls`
(`ClientConfig`, `RootCertStore`, ring provider, pki types), `rustls-pemfile`,
`tokio-util` (`CancellationToken`), `serde_json`, `http`, `tracing`,
`tracing-subscriber`.

## Testing
`finite_authority_closes_stalled_tls_peer` exercises transport cutoff. `pw-pathways-remote`
tests use real in-process SSH with a test-only runtime: stale generations, dropped partial
replies, durable ownership/restart uncertainty, frame bounds, cancellation and independent
cleanup. Auth tests verify host enrollment/renewal with actual TLS certificate possession.

The real executable startup smoke rejected absent, world-writable, symlink and FIFO anchors,
changed persisted pins, production mock selection and corrupt identity despite a supplied
token; the corrupt-identity case made zero enrollment connections. Real KVM API version 12
and an isolated TAP create/observe/delete were exercised separately. These observations do
not establish authenticated real-guest readiness or production isolation.
