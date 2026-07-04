---
type: "API Reference"
title: "Implementation Plan — Trusted Clusters (root–leaf federation)"
description: "Tasks are sequenced so the durablestorage + persistentCA foundation (Requirement 14) lands first, then the pure/testable federation core, then the networked handshake and tunnel, t"
resource: "trusted-clusters/tasks.md"
tags:
  - "trusted"
  - "clusters"
  - "tasks"
  - "implementation"
  - "plan"
  - "root"
timestamp: "2026-06-30T22:30:32Z"
---
# Implementation Plan — Trusted Clusters (root–leaf federation)

> [!summary]
> Tasks are sequenced so the durable-storage + persistent-CA foundation (Requirement 14) lands first, then the pure/testable federation core, then the networked handshake and tunnel, then request-time...

Tasks are sequenced so the durable-storage + persistent-CA foundation (Requirement 14) lands
first, then the pure/testable federation core, then the networked handshake and tunnel, then
request-time routing and authorization, and finally admin/CLI surfaces and end-to-end tests.
Each task is TDD (write failing tests first), keeps `#![forbid(unsafe_code)]`, no
`unwrap`/`expect`/`panic` in non-test code, and must pass clippy + `scripts/check-no-panic.sh`.

- [x] 1. Durable backend default (SQLite) + backend-kind signal
  - Make the server select a durable backend by default, exposing whether it is durable.
  - References: Requirement 14.1, 14.5, 13.5
  - [x] 1.1 Add `BackendKind { Memory, Sqlite, Postgres, Dynamo }` with `is_durable()` (durable = not `Memory`) in the binary's backend-selection module; unit-test the mapping.
  - [x] 1.2 Wire `SqliteBackend::open("<data_dir>/pathwarden.db")` as the default; default `data_dir` (e.g. `/var/lib/pathwarden`) when unset and create it on startup; keep Postgres/Dynamo selectable via config.
  - [x] 1.3 Add the `--dev` / `PATHWARD_DEV=true` flag (default off); under dev select `MemoryBackend`; off + non-durable selection refuses to start with a clear error. Test both branches.

- [x] 2. Persistent CA keys (`pw-ca::load_or_init`) + `persistent_ca` signal
  - Persist sealed CA keys to the backend and reload them so a leaf's stored root CA stays valid across restarts.
  - References: Requirement 14.1, 14.3, 14.4, 14.6, 9.3
  - [x] 2.1 Write failing tests: `load_or_init` generates then reloads identical TLS/JWT/SSH keys over the same backend + sealing key; a changed sealing key yields `AccessDenied` (not a fresh CA); rotation history survives reload; a cert issued pre-reload validates post-reload.
  - [x] 2.2 Implement `CertAuthority::load_or_init(cluster, enc, store)` persisting/reloading sealed keys under `/ca/{tls,jwt,ssh}`; keep `new()` for tests/dev; re-persist on `rotate`.
  - [x] 2.3 In the binary, compose `persistent_ca = !enc.ephemeral && backend.is_durable() && ca_loaded_or_persisted`; refuse to start ephemeral when dev is off; warn + set `persistent_ca=false` under dev. Never log the key value. Test the gate matrix.
  - [x] 2.4 Thread `persistent_ca` and the `Backend` handle into `AuthState` (and later `AdminState`).

- [x] 3. `pw-federation` crate: records, role map, trust store
  - Pure, backend-only logic — no networking — so the security core is unit-tested in isolation.
  - References: Requirement 4, 2.4, 7.1, 7.2, 7.3, 13.5
  - [x] 3.1 Create `crates/federation` (`pw-federation`) with `RoleMapEntry`, `RoleMap`, `TrustedCluster`, `RemoteCluster` types (+ serde); add to the workspace.
  - [x] 3.2 Write failing `map_roles` tests (mutation-grade): exact match, `*` glob, no-match→empty, multi-role union, duplicate collapse, unknown-local passthrough, order independence. Implement `map_roles`.
  - [x] 3.3 Write failing `TrustStore` tests over `MemoryBackend`: create/get/list/enable/delete round-trips; `create` rejects duplicates (no clobber); `compare_and_swap` enable/disable; name validation rejects path-escaping names with no write. Implement `TrustStore` (keys `/trusted_clusters/<root>`, `/remote_clusters/<leaf>`).

- [x] 4. `RouteToCluster` cert extension + join `TokenKind`
  - Additive cert + token primitives the handshake and routing depend on.
  - References: Requirement 5.1, 13.4, 1.2, 1.3
  - [x] 4.1 Add `OID_ROUTE_TO_CLUSTER` and `CertIdentity.route_to_cluster` to `pw-identity`; parse it in `parse_cert_der`; test round-trip via issuance.
  - [x] 4.2 Add `route_to_cluster: Option<String>` to `pw-ca::TlsCertReq` and emit the OID in `issue_tls`; extend the existing OID round-trip test.
  - [x] 4.3 Add `TokenKind { Node (default), TrustedCluster }` to `pw-join` `AllowedToken`/`Granted`; node/bot/relay joins require `Node`, federation join requires `TrustedCluster`. Test wrong-kind rejection both directions; confirm single-use still survives a validator rebuild.

- [x] 5. Federation handshake + auth endpoints
  - Establish trust and exchange public CAs; consume the single-use token; audit; fail-closed.
  - References: Requirement 1.1, 1.5, 1.6, 2.1–2.8, 12.1, 13.2, 13.3
  - [x] 5.1 Write failing handshake tests (in-process root+leaf over `MemoryBackend`): success persists both records + consumes the token; bad token persists nothing on either side; assert only public CA PEMs cross (no private material).
  - [x] 5.2 Implement `pw-federation::handshake` (`join_root`, root-side `accept_leaf`): leaf fetches+pins root CA (TOFU), posts token + leaf host CA; root validates token kind, persists `RemoteCluster`, returns root user+host CA PEMs; leaf persists `TrustedCluster`.
  - [x] 5.3 Add auth routes: `POST /auth/v1/federation/tokens` (admin, mint single-use `trusted_cluster` token, return once), `POST /auth/v1/federation/join` (token), `GET`/`DELETE /auth/v1/federation/remote_clusters[/:name]` (admin). Emit audit events with cluster names + outcomes only.
  - [x] 5.4 Enforce the ephemeral-CA precondition: `accept_leaf` and leaf `create_trusted` refuse when `persistent_ca` is false, citing the ephemeral CA. Test refusal.

- [x] 6. Dynamic inbound tunnel trust + leaf tunnel dialer
  - Root accepts leaf-host-CA tunnel certs (revocable live); leaf maintains the outbound tunnel.
  - References: Requirement 3.1–3.7, 7.2, 7.4
  - [x] 6.1 Write failing `DynamicClientCaVerifier` tests: a leaf cert validates only while its remote cluster is enabled; disabling reloads anchors and the next connection is rejected.
  - [x] 6.2 Implement `DynamicClientCaVerifier` (ArcSwap of `RootCertStore` = own CA ∪ enabled remote host CAs) with `reload(...)`; call `reload` on every remote-cluster add/enable/disable/delete.
  - [x] 6.3 Use the verifier as the proxy `tunnel_cfg` client verifier; extend `RelayKind::of` to classify a `leaf/` prefix; on a verified leaf tunnel register the SSH handle under `leaf/<cluster>`.
  - [x] 6.4 Implement the supervised leaf tunnel dialer in the binary: for each enabled `TrustedCluster`, issue a leaf-host-CA tunnel cert, dial `tunnel_addr` (ALPN `pathward-tunnel-tls`), run `serve_relay`, reconnect with bounded exponential backoff; keepalive timeout treated as a drop. Mark remote offline when no tunnel present.
  - [x] 6.5 On disable/delete, close the tunnel and cancel in-flight channels via the existing lock-watch cancellation path; test teardown.

- [x] 7. Cross-cluster routing + leaf-side role-mapped authorization
  - Route a `RouteToCluster` request over the tunnel; the leaf validates the root-signed cert, maps roles, and runs RBAC.
  - References: Requirement 5.3–5.8, 4.2–4.5, 12.2, 13.3
  - [x] 7.1 Write failing routing tests: a connection with `route_to_cluster=leaf` bridges over `RelayPool["leaf/<leaf>"]` via `open_raw`; a missing/disabled leaf yields `Unavailable` "cluster offline".
  - [x] 7.2 Implement the proxy routing branch for `route_to_cluster`.
  - [x] 7.3 Write failing leaf-authorization tests: root `admin`→leaf `readonly` allows read, denies write; unmapped root role → deny-by-default; empty mapped set → deny; a leaf-user-CA-signed cert presented to root is `Unauthenticated`.
  - [x] 7.4 Implement `pw-federation::authorize`: match the signing root user CA → `TrustedCluster`, `map_roles` to a local `Identity` (traits preserved), call the existing `Checker::check_access`; integrate into the leaf proxy/auth access path; emit leaf audit on deny.

- [x] 8. Root-side cluster-access gate
  - First gate: which root users may route to which leaves, before any cert/tunnel work.
  - References: Requirement 8.1–8.4
  - [x] 8.1 Write failing tests: a role granting cluster access permits routing to the named leaf; absence denies by default; gate is independent of and additional to leaf role mapping.
  - [x] 8.2 Add a cluster-scoped resource kind (or label selector) to RBAC for leaf clusters; enforce in the root issuance path so routing is denied before issuing a `RouteToCluster` cert or opening a channel.

- [x] 9. CA-rotation propagation across the trust boundary
  - Keep federated trust alive through rotation; never transmit private keys.
  - References: Requirement 9.1–9.5
  - [x] 9.1 Write failing tests: after a root user-CA rotation, the leaf's stored `root_user_ca_pems` gains the new public cert (old retained during grace); a leaf host-CA rotation updates the root `RemoteCluster`; only public certs cross.
  - [x] 9.2 Implement propagation over the existing tunnel (root→leaf user-CA update; leaf→root host-CA re-advertise on tunnel registration); update stored PEM sets additively; refresh `DynamicClientCaVerifier`.

- [x] 10. Admin console views for trusted/remote clusters
  - References: Requirement 10.1–10.5, 11.3
  - [x] 10.1 Add `AdminState`/handlers + admin-gated, CSRF-protected, audited endpoints for listing remote clusters (root) and trusted clusters (leaf), and enable/disable/delete; mint-token returns once. Backend handler tests.
  - [x] 10.2 Add the two SPA views (existing data-table) showing name, enabled, tunnel status, last-seen, role map; one-time token display; no other secret rendered.

- [x] 11. CLI support
  - References: Requirement 11.1–11.5
  - [x] 11.1 `pathwardctl`: `federation token`, `federation apply <file>` (triggers the handshake), `federation ls` (same status fields). Tests for arg parsing + client calls.
  - [x] 11.2 `pathward`: `--cluster <leaf>` requests a `RouteToCluster` cert and routes via the cross-cluster flow; distinguish "unknown cluster" vs "offline".

- [x] 12. End-to-end integration (kind) + non-regression
  - References: Requirement 5, 7, 12, 13.6
  - [x] 12.1 Extend the kind harness with a second (leaf) server; script the handshake, tunnel bring-up, and a root user reaching a leaf resource plus a denied unmapped action.
  - [x] 12.2 Assert additive behavior: with no trusted/remote records and dev off, single-cluster behavior is unchanged and no new always-on outbound connections exist.