# pw-pathways-egress — Design

## Purpose

`pw-pathways-egress` is the transparent, policy-controlled egress layer for a
Pathway guest (specs/pathways §3.7; Requirement 10). It runs inside the guest as
part of `pathway-agent` and decides the fate of every outbound flow: route it to
an internal pathwarden app (over an app tunnel, with credentials injected
proxy-side), forward (NAT) it to an allowed external destination, or drop it
fail-closed.

The crate is split into a **portable, fully unit-tested core** and a
**platform-specific data path** kept behind a trait seam:

- The security-relevant decision logic (`classify`, `DnsResolver`) and the
  forwarding pump (`EgressInterceptor`/`forward_*`) are OS-independent and
  exhaustively tested with in-memory fixtures.
- The real userspace-TUN capture lives behind the `PacketSource` seam in `tun`
  (Linux-only; the `tun` crate is a Linux-only dependency). Tests drive the
  identical decision/forward logic through `MockPacketSource`, so policy is
  verifiable without a real TUN device.

Crate lints: `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`
and `#![forbid(unsafe_code)]`.

## Public API

Re-exported from `lib.rs`:

```rust
// decision.rs
pub enum EgressDecision {
    InternalApp(String),  // route to a pathwarden app of this name (creds injected proxy-side)
    ForwardExternal,      // forward (NAT) to the external destination
    Drop,                 // deny the flow (fail-closed)
}

/// Pure policy core: decide the fate of a flow to `dest` under `policy`.
/// `internal_apps` is the set of pathwarden app names this Pathway may reach.
pub fn classify(
    dest: &str,
    policy: &pw_pathways::EgressPolicy,
    internal_apps: &std::collections::BTreeSet<String>,
) -> EgressDecision;
// (`domain_matches` is the private allow-list matcher: exact or proper subdomain only.)

// dns.rs
pub enum Resolution {
    Local(std::net::Ipv4Addr),  // internal app -> interceptor-local capture address
    Passthrough(String),        // allowed external name to resolve upstream
    Denied,                     // denied by policy
}
pub struct DnsResolver { /* internal_apps, policy */ }
impl DnsResolver {
    pub fn new(internal_apps: BTreeSet<String>, policy: EgressPolicy) -> Self;
    pub fn resolve(&self, name: &str) -> Resolution;
}

// forward.rs
#[async_trait]
pub trait Dialer: Send + Sync {
    async fn dial_internal_app(&self, name: &str) -> Result<Box<dyn Upstream>>;
    async fn dial_external(&self, host: &str) -> Result<Box<dyn Upstream>>;
}
pub trait Upstream: AsyncRead + AsyncWrite + Send + Unpin {}      // blanket-impl'd
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Upstream for T {}

pub async fn forward_internal_app<G>(dialer: &dyn Dialer, name: &str, guest: G) -> Result<()>
where G: AsyncRead + AsyncWrite + Unpin;
pub async fn forward_external<G>(dialer: &dyn Dialer, host: &str, mode: EgressMode, guest: G) -> Result<()>
where G: AsyncRead + AsyncWrite + Unpin;
// (`pump` is the private copy_bidirectional helper behind both.)

// interceptor.rs
pub struct Flow { pub dest: String, pub guest: Box<dyn Upstream> }
#[async_trait]
pub trait PacketSource: Send {
    async fn next_flow(&mut self) -> Option<Flow>;               // None when exhausted/closed
}
pub struct EgressInterceptor { /* policy, internal_apps, dialer */ }
impl EgressInterceptor {
    pub fn new(policy: EgressPolicy, internal_apps: BTreeSet<String>, dialer: Arc<dyn Dialer>) -> Self;
    pub async fn handle(&self, flow: Flow);                      // classify + forward/drop one flow
    pub async fn run<S: PacketSource>(&self, source: S);         // drain a source
}
pub struct MockPacketSource { /* VecDeque<Flow> */ }            // in-memory test source
impl MockPacketSource {
    pub fn new() -> Self;
    pub fn push(&mut self, dest: impl Into<String>, guest: Box<dyn Upstream>);
}

// tun.rs (Linux only)
#[cfg(target_os = "linux")]
pub fn open_tun(name: &str) -> Result<tun::platform::Device>;
#[cfg(not(target_os = "linux"))]
pub fn tun_unavailable() -> pw_errs::Error;
```

## Architecture & Implementation

The crate is four cooperating layers, each smaller and more portable as you move
away from the OS:

### 1. The pure policy core (`decision.rs`)

`classify` is a **pure function** with no TUN, OS, or async dependency — the
single security-relevant decision point. It normalizes `dest` (trim, strip a
trailing `.`, lowercase) and then:

1. If `dest` is in `internal_apps`, return `InternalApp(dest)` — **internal apps
   take precedence over any external rule**.
2. Otherwise switch on `policy.mode`:
   - `Unrestricted` → `ForwardExternal` (every non-internal flow forwards).
   - `Restricted` → `ForwardExternal` only if some allow-list entry
     `domain_matches`, else `Drop` (fail-closed; an empty allow-list drops all
     external flows).

`domain_matches(dest, entry)` normalizes `entry` the same way and matches only an
**exact host or a proper subdomain**: `dest == entry || dest.ends_with(".{entry}")`.
An empty entry never matches. This deliberately rejects look-alikes and
suffix-not-subdomain attacks, which the tests pin as the key security boundary:

- `evil-example.com` does **not** match `example.com` (look-alike; no `.`
  boundary).
- `example.com.evil.com` does **not** match `example.com` (suffix but not a
  subdomain — `example.com` is a label of the attacker's name, not a parent).
- `example.com` and `api.example.com` **do** match (exact and proper subdomain),
  case- and trailing-dot-insensitively.

### 2. Policy-mediated DNS (`dns.rs`)

`DnsResolver` is the stub resolver the agent injects as the guest's resolver. It
holds the same `internal_apps` set and `EgressPolicy`, and `resolve(name)` routes
the query **through `classify`** so resolution itself is policy-mediated:

- `InternalApp(app)` → `Local(addr)`, where `local_addr_for` assigns a stable
  interceptor-local address derived deterministically from the app's index in the
  sorted `BTreeSet`, in the CGNAT range `100.64.0.0/10`
  (`0x6440_0000 | (idx+1)`). The agent owns these addresses on the TUN, so the
  guest's subsequent connection to that address is captured and policy-mediated.
  Distinct apps get distinct addresses; the mapping is stable across calls.
- `ForwardExternal` → `Passthrough(normalized)` (resolve upstream).
- `Drop` → `Denied`.

The `#[cfg(test)]` module carries
`#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` so the tests
may `panic!`/`unwrap` despite the crate-level deny.

### 3. The forwarding data path (`forward.rs`)

Once classified, a flow's bytes are pumped to its destination. The dial mechanism
is abstracted by the `Dialer` seam so the copy is testable against a stub upstream
without standing up the full proxy/app stack:

- `forward_internal_app` calls `dialer.dial_internal_app(name)` — production dials
  the app through a pathwarden **app tunnel** with credentials injected
  **proxy-side** (the guest holds no app secret; the connector impersonate→app
  chain and `services/app`'s JWT injection do this).
- `forward_external` calls `dialer.dial_external(host)` — NAT to the host network.
  A `Restricted`-mode branch is present as documented defense-in-depth: the
  classifier already gates restricted external flows, so reaching the forwarder
  means the flow was allowed.
- Both call `pump`, which is `tokio::io::copy_bidirectional` between the
  terminated guest stream and the boxed `Upstream`, mapping I/O errors to
  `Error::unavailable`.

`Upstream` is the object-safe boxed stream type (`Box<dyn Upstream>`) crossing the
dialer seam, blanket-impl'd for any `AsyncRead + AsyncWrite + Send + Unpin`.

### 4. The interceptor wiring (`interceptor.rs`)

`EgressInterceptor` ties the core to a `PacketSource`. `handle(flow)` runs
`classify` and dispatches:

- `InternalApp(name)` → `forward_internal_app`; a forward error is logged at
  debug (a closed flow is normal).
- `ForwardExternal` → `forward_external` with `policy.mode`; errors logged at
  debug.
- `Drop` → **fail closed**: log at debug and `drop(flow.guest)`, closing the
  guest stream so no bytes flow.

`run(source)` drains `next_flow()` until the source is exhausted, handling each
flow in turn. The platform-specific surface — a userspace TUN plus TCP/IP
reassembly into `Flow`s — is fully isolated behind `PacketSource`; the in-memory
`MockPacketSource` (a `VecDeque<Flow>`) lets tests exercise the entire
resolve→classify→permit/deny pipeline with no real device.

### 5. The Linux TUN source (`tun.rs`)

`tun.rs` is `#[cfg(target_os = "linux")]`-gated because the `tun` crate dependency
is Linux-only (declared under `[target.'cfg(target_os = "linux")'.dependencies]`
in `Cargo.toml`). `linux::open_tun(name)` opens and brings up the device; the
agent then installs it as the guest default route so all egress is captured with
**no guest reconfiguration**. The remaining Linux-only work — reassembling
captured IP packets into per-connection `Flow`s via a `smoltcp`-style userspace
stack and yielding them through `PacketSource::next_flow` — is integration-tested
behind `PATHWAYS_TUN_TEST=1` against a live TUN. On non-Linux platforms,
`tun_unavailable()` returns an `Error::unavailable`, while the policy core remains
fully usable and tested via `MockPacketSource`.

### Egress-mode gating (fail-closed at the backend boundary)

This crate enforces a `Restricted` policy only when a TUN/tap capture primitive is
present. The capability check lives in `pw-pathways` (`PathwaySpec::validate_against`):
a backend that cannot supply the networking primitive declares
`supports_restricted_egress: false`, and a `Restricted` spec is rejected
(`"backend cannot enforce restricted egress"`) before any provisioning — so
`Restricted` **fails closed** rather than silently degrading to open egress.

## Data / Control Flow

The resolve → classify → permit/deny pipeline for one guest flow:

```
GUEST                pathway-agent (this crate)                 DESTINATION
  |  DNS query "name"      |                                        |
  |----------------------->| DnsResolver::resolve(name)             |
  |                        |   classify(name, policy, internal_apps)|
  |   Local(100.64.x) /    |                                        |
  |<-- Passthrough / ------|                                        |
  |    Denied              |                                        |
  |                        |                                        |
  |  connect (captured by TUN -> Flow{dest,guest})                  |
  |======================> | EgressInterceptor::handle(flow)        |
  |                        |   decision = classify(dest, ...)       |
  |                        |                                        |
  |        InternalApp(name) -> forward_internal_app                |
  |                        |     dialer.dial_internal_app(name) --> | app tunnel
  |                        |       (creds injected PROXY-SIDE)      | -> app
  |        ForwardExternal -> forward_external(host, mode)          |
  |                        |     dialer.dial_external(host) ------> | NAT to host
  |        Drop ---------> | drop(guest)  // fail closed, audited   |   (no bytes)
  |<==== pump(): copy_bidirectional(guest <-> upstream) ==========>|
```

1. **Resolve.** The guest's query hits the injected `DnsResolver`. Internal apps
   resolve to stable interceptor-local CGNAT addresses the agent owns; allowed
   external names pass through; denied names return `Denied`. Resolution is
   policy-mediated via the same `classify`.
2. **Capture + classify.** The guest connects (to a local capture address or an
   external one). The TUN source terminates the flow into a `Flow{dest, guest}`;
   `EgressInterceptor::handle` runs `classify`.
3. **Permit or deny.** Internal apps and allowed externals are dialed via the
   `Dialer` and `pump`ed end-to-end; everything else is dropped fail-closed and
   audited at the call site.

## Key Design Decisions & Rationale

- **Pure, TUN-free policy core.** `classify` and `domain_matches` are pure
  functions with no OS dependency, so the single security-relevant decision is
  exhaustively unit-testable — including the `evil-example.com` and
  `example.com.evil.com` near-miss boundaries that a naive `ends_with` would get
  wrong. Keeping it pure is why the look-alike rejection can be trusted.
- **Exact-or-proper-subdomain matching.** Allow-list matching requires a real `.`
  label boundary (`ends_with(".{entry}")`), never a substring or bare suffix,
  defeating both look-alike domains and suffix-not-subdomain spoofing.
- **Internal apps take precedence and resolve to owned local addresses.** Mapping
  app names to interceptor-local CGNAT addresses the agent owns on the TUN forces
  the guest's traffic back through the interceptor, so app access is captured and
  credentials can be injected proxy-side — the guest never holds app secrets.
- **`PacketSource` / `Dialer` seams.** The OS-specific TUN capture and the
  proxy/app dial are both behind traits, so the entire pipeline is testable in
  memory (`MockPacketSource`, stub dialer) while the real Linux data path stays
  isolated behind a `cfg`.
- **Fail-closed at every layer.** Off-list flows `Drop` (the guest stream is
  dropped, no bytes forwarded), an unresolvable internal app returns `Denied`, an
  empty restricted allow-list denies all external traffic, and a backend that
  cannot capture traffic refuses `Restricted` outright. The default is always
  "deny".
- **Linux-only data path, portable everything-else.** The heaviest, most
  OS-specific component (TUN + userspace TCP/IP reassembly) is `cfg`-gated and
  `PATHWAYS_TUN_TEST`-gated, while the decision and forward logic compile and test
  on every platform.

## Dependencies

- **Internal:** `pw-errs` (`Error`/`Result`), `pw-pathways` (`EgressMode`,
  `EgressPolicy`, and the `supports_restricted_egress` capability that gates
  `Restricted`).
- **External:** `async-trait` (the `Dialer`/`PacketSource` traits); `tokio`
  (`io::{AsyncRead, AsyncWrite, copy_bidirectional}`); `tracing` (debug logging of
  drops and ended forwards); and, **Linux-only**, the `tun` crate (`0.6`) for the
  real device, declared under a `cfg(target_os = "linux")` dependency table.

## Testing

The portable layers are fully unit-tested; the Linux data path is integration-gated.

- **`decision.rs`** — the boundary-pinning policy tests: internal-app precedence;
  unrestricted forwards everything external; restricted allows exact + subdomain;
  restricted drops off-list **and** the `evil-example.com` look-alike **and** the
  `example.com.evil.com` suffix-not-subdomain; empty restricted allow-list drops
  all; case- and trailing-dot-insensitive matching.
- **`dns.rs`** — internal apps resolve to a stable address in the CGNAT range with
  distinct apps distinct; restricted-without-allow denies an external name;
  allowed external names pass through; unrestricted passes external through. The
  test module is annotated
  `#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`.
- **`forward.rs`** — over a real loopback echo server and a `StubDialer`, both
  `forward_internal_app` and `forward_external` round-trip bytes through `pump`.
- **`interceptor.rs`** — an internal-app flow round-trips through a stub dialer; an
  off-list flow is dropped fail-closed (the guest sees EOF, no echo); `run` drains
  a `MockPacketSource` end-to-end.
- **`tun.rs`** — the real Linux TUN capture/reassembly is exercised only behind
  `PATHWAYS_TUN_TEST=1` against a live device; it is `#[cfg(target_os = "linux")]`
  and not part of the default cross-platform test run.
