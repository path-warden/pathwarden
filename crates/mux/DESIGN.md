# pw-mux — Design

## Purpose
`pw-mux` defines the ALPN protocol identifiers and the routing logic that lets the pathwarden proxy
listen on a single port and dispatch each inbound TLS connection to the correct handler based on its
negotiated ALPN. It also classifies which ALPNs denote reverse tunnels (which additionally require
mutual TLS at the ingress) versus browser/open protocols. (design.md §2.3, §3; Requirement 1.4.)

## Public API
**ALPN constants** (`&[u8]` byte strings):
- `ALPN_AUTH = b"pathward-auth"`
- `ALPN_TUNNEL = b"pathward-tunnel"`
- `ALPN_TUNNEL_TLS = b"pathward-tunnel-tls"`
- `ALPN_PROXY_SSH = b"pathward-proxy-ssh"`
- `ALPN_PROXY_KUBE = b"pathward-proxy-kube"`
- `ALPN_PROXY_APP = b"pathward-proxy-app"`
- `ALPN_H2 = b"h2"`
- `ALPN_HTTP11 = b"http/1.1"`

**Types**
- `enum Route { Auth, Tunnel, ProxySsh, ProxyKube, ProxyApp, Web }` — `Copy`, the handler destination
  for a connection. Note both `ALPN_TUNNEL` and `ALPN_TUNNEL_TLS` collapse to `Route::Tunnel`, and
  both `ALPN_H2` and `ALPN_HTTP11` collapse to `Route::Web`.

**Functions**
- `is_tunnel(alpn: &[u8]) -> bool` — true for the two tunnel ALPNs.
- `route_for(alpn: &[u8]) -> Option<Route>` — resolve a route, `None` if unrecognized.
- `tunnel_alpns() -> Vec<Vec<u8>>` — ALPNs requiring mTLS, ordered `[ALPN_TUNNEL_TLS, ALPN_TUNNEL]`.
- `open_alpns() -> Vec<Vec<u8>>` — ALPNs served with optional (browser-compatible) client certs:
  auth, proxy-ssh, proxy-kube, proxy-app, h2, http/1.1.
- `offers_tunnel<'a, I: IntoIterator<Item = &'a [u8]>>(offered: I) -> bool` — whether a ClientHello's
  offered ALPN list contains any tunnel ALPN.

## Architecture & Implementation
- This is a pure, stateless leaf crate (no dependencies at all) consisting of constants and small
  total functions over byte slices.
- `route_for` is a single `match` on the raw ALPN bytes mapping each known constant (or pair) to a
  `Route`, returning `None` for anything unrecognized so the ingress can reject unknown protocols.
- `is_tunnel` is the authority for the mTLS requirement: the two tunnel ALPNs are the only ones whose
  ingress demands a client certificate. `offers_tunnel` reuses `is_tunnel` via `Iterator::any`,
  letting the ingress inspect the ClientHello's offered list before ALPN negotiation completes.
- `tunnel_alpns()` lists tunnel ALPNs with `ALPN_TUNNEL_TLS` first (preference ordering for
  negotiation); `open_alpns()` lists the non-tunnel protocols served with optional client certs. The
  partition between these two lists encodes the security posture: tunnel = mTLS-required, open =
  optional client cert.
- Lint posture: `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`,
  `#![forbid(unsafe_code)]`. Functions are total and cannot panic.

## Key Design Decisions & Rationale
- **Single-port, ALPN-based routing.** One listener multiplexes all services by negotiated ALPN,
  simplifying deployment (one public address) while keeping per-protocol handling distinct.
- **Two-tier ALPN partition (tunnel vs. open).** Tunnel ALPNs require mutual TLS because they carry
  reverse-tunnel ingress from agents that must prove identity; open ALPNs allow optional client certs
  so browsers (which present no client cert) can still reach the web UI and proxies. Encoding this as
  two explicit lists (`tunnel_alpns` / `open_alpns`) makes the TLS-config wiring unambiguous.
- **`offers_tunnel` inspects the offered list, not just the negotiated value,** so the ingress can
  decide whether to require a client certificate based on what the client advertises in its
  ClientHello.
- **Unknown ALPN → `None`/no route,** a fail-closed default: unrecognized protocols are not dispatched
  anywhere.
- **`pathward-*` naming** preserves wire compatibility with the original "pathward" system this is a
  port of.

## Dependencies
- Internal: none.
- External: none (the crate has an empty `[dependencies]` table).

## Testing
The `#[cfg(test)]` module covers:
- `tunnel_alpns_are_recognized` — `is_tunnel` true for both tunnel ALPNs, false for `ALPN_AUTH` and
  `ALPN_H2`.
- `routes_map_correctly` — `route_for` maps auth, tunnel-tls, proxy-app, h2, and http/1.1 to their
  expected `Route`s, and an unknown value to `None`.
- `offers_tunnel_detects_tunnel_in_list` — a list containing a tunnel ALPN returns true; a
  browser-style list (`h2`, `http/1.1`) returns false.
