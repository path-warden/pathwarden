---
type: "API Reference"
title: "Code Review Feedback"
description: "Feature: trustedclusters (root–leaf cluster federation) Scope: all uncommitted changes (the foundation commit a1aaa94 landed crates/ca, crates/identity, crates/join, and bins/pat"
resource: "trusted-clusters/code_review_feedback_2026_06_29_16_07_38.md"
tags:
  - "trusted"
  - "clusters"
  - "code"
  - "review"
  - "feedback"
  - "2026"
timestamp: "2026-06-30T22:30:32Z"
---
# Code Review Feedback

> [!summary]
> Method: five parallel domain reviewers (federation core, auth API, proxy, webadmin+SPA, server-bin/ CLIs/Helm), each with the project's hard constraints and the requirements' acceptance criteria.

Feature: **trusted-clusters** (root–leaf cluster federation)
Scope: all uncommitted changes (the foundation commit `a1aaa94` landed `crates/ca`, `crates/identity`,
`crates/join`, and `bins/pathward-server/src/leaf_tunnel.rs`; everything else — the `pw-federation`
crate, proxy dynamic-mTLS + routing, auth federation API, webadmin console + SPA, the CLIs, and the
Helm chart — was reviewed here).
Method: five parallel domain reviewers (federation core, auth API, proxy, webadmin+SPA, server-bin/
CLIs/Helm), each with the project's hard constraints and the requirements' acceptance criteria.
Every BLOCKING claim was then verified against the actual source before action.

## Summary

The feature is well-built and the security model is sound: tokens are stored only as SHA-256 hashes,
single-use consumption is atomic, trust is one-directional (root stores only the leaf host CA), the
persistent-CA gate is enforced and threaded to the trust path, and the dynamic tunnel verifier uses a
lock-free `ArcSwap`. Reviewers raised 14 distinct BLOCKING claims; on verification **5 were real**
(one of them unanimous), several were overstated (the token "TOCTOU" is actually safe given
`Backend::delete` errors on a missing key; the "empty-token" path was already fail-closed; "identity
from request body" is the by-design `RouteToCluster` destination, not an identity source). All real
issues plus the cheap correctness/robustness/test-coverage gaps have been fixed; the remaining items
are documented design decisions or low-priority follow-ups.

Post-fix verification: `cargo test --workspace` green, `cargo clippy --workspace --all-targets`
clean, `scripts/check-no-panic.sh` clean.

## Findings

### crates/audit/src/lib.rs

- [x] [BLOCKING] Trusted-cluster deletion was audited with the wrong event constant. *(Flagged by all 5 reviewers.)*
  - Why: both `delete_trusted_cluster` (leaf removes trust in a root, Req 7.1) and
    `delete_remote_cluster` (root revokes a leaf, Req 7.2) emitted `FEDERATION_REMOTE_DELETED`, so an
    audit consumer filtering by event kind cannot distinguish two opposite operations.
  - Fix: added `FEDERATION_TRUSTED_DELETED` and used it in the auth and webadmin trusted-delete
    handlers.
  - References: Requirement 2.7, 7.5

### services/auth/src/handlers.rs

- [x] [BLOCKING] `federation_join` consumed the single-use token before validating leaf input.
  - Why: an ill-formed `leaf_name` or oversized `leaf_host_ca_pems` would burn a valid token without
    establishing trust, forcing a re-mint (atomicity / DoS).
  - Fix: validate `leaf_name` (now-public `pw_federation::validate_cluster_name`) and bound the host-CA
    bundle (`1..=MAX_PEER_CA_PEMS`) *before* `consume`; also reject a missing/empty `x-federation-token`
    explicitly (with a `missing_token` audit reason) instead of hashing the empty string.
  - References: Requirement 2.6, 1.5
- [x] [SUGGESTION] `issue_tls_cluster` silently emptied `session_id` if the RNG failed
    (`random_token().map(..).unwrap_or_default()`).
  - Fix: propagate the error with `?`.
- [ ] [SUGGESTION — by design, documented] `issue_tls_cluster` takes the destination cluster from the
    request body (`IssueClusterReq.cluster`).
  - Why: a reviewer flagged this against "identity only from the certificate." On verification, the
    *identity* (username/roles/traits) is taken from the authenticated caller cert via
    `authed_identity`; only the routing *destination* comes from the body, and it is gated by
    `cluster_route_allowed` (deny-by-default RBAC) before any cert is issued. This is the intended
    `RouteToCluster` model (mirrors Teleport) and the constraint concerns identity, not destination.
    No change; behavior is correct and audited.
  - References: Requirement 5.1, 8.2
- [ ] [SUGGESTION — deferred] TOFU CA fetch on the leaf join is unauthenticated on first contact.
  - Why: Requirement 2.2 explicitly permits "TOFU or pre-pinned." Recommend a future optional
    `--root-fingerprint` / `federation.rootFingerprint` to pin the root CA and an audit line recording
    the pinned CA fingerprint for out-of-band verification.

### services/webadmin/src/handlers.rs

- [x] [BLOCKING] Same wrong audit constant in `federation_delete_trusted` (resolved with the audit fix above).
- [x] [SUGGESTION] DELETE path params were forwarded to backend key construction without validation.
  - Why: defense-in-depth (the axum `:name` route already cannot capture `/`, but `validate_scim_name`
    makes the boundary explicit and consistent with the other admin mutations).
  - Fix: `validate_scim_name(&name)?` added to `federation_delete_remote` and `federation_delete_trusted`.

### services/proxy/src/lib.rs + bins/pathward-server/src/main.rs

- [x] [BLOCKING] A disabled/deleted leaf's *existing* tunnel was not closed (Req 7.2 only partly met).
  - Why: disabling a remote removed its CA from the verifier (new tunnels refused), but an
    already-registered `leaf/<name>` tunnel lingered in the pool and `route_relay` would keep routing to
    it until it dropped naturally.
  - Fix: `reload_remote_ca_anchors` now also evicts every `leaf/<name>` tunnel whose name is not in the
    currently-enabled remote set (extracted as the pure, unit-tested `leaf_tunnels_to_evict`), so
    disable/delete both refuses new tunnels and tears down existing ones with no restart.
  - References: Requirement 7.2, 7.6
- [x] [BLOCKING] The remote-cluster watcher exited silently when the backend stream ended.
  - Why: `while watcher.next().await.is_some()` terminated permanently on any stream close, freezing
    verifier/pool reconciliation until a process restart.
  - Fix: the watcher now warns on stream end, re-establishes the watch with a short backoff, and is
    shutdown-aware (selects on the supervisor `CancellationToken`).
  - References: Requirement 7.2
- [ ] [SUGGESTION — deferred] Reserved `leaf` role is matched by string in `register_tunnel`.
  - Why: a cert bearing the `leaf` role registers under `leaf/<cn>`. Verified that the only issuer of
    the `leaf` role is the leaf's own CA (`leaf_tunnel.rs`), and on the root `TlsCertReq.roles` come
    from the authenticated identity — so spoofing requires an admin to have explicitly granted the
    reserved `leaf` role to an ordinary principal (a misconfiguration), not a default-open hole. The
    eviction/enabled reconciliation above further narrows the window. Recommended hardening (future):
    verify a `leaf`-role tunnel cert chains to a *remote* leaf CA rather than the local base CA.
- [ ] [NIT] `parse_ca_ders` silently yields zero certs for an empty/garbage PEM (fails closed). A
    `tracing::warn!` when a stored PEM produces no certs would aid diagnosis. Deferred.

### services/auth/src/lib.rs, services/webadmin/src/tests.rs, bins/pathward-server/src/main.rs (tests)

- [x] [BLOCKING] Test gaps for the persistent-CA gate and weak assertions (Req 13.7).
  - Fix:
    - auth: `federation_refused_when_ca_not_persistent` now also asserts `POST /federation/trusted`
      returns 400 with an ephemeral CA; missing-token and ephemeral-join assertions strengthened from
      `assert_ne!(.., OK)` to exact `FORBIDDEN` / `BAD_REQUEST`.
    - webadmin: added `federation_mint_token_refused_without_persistent_ca` (asserts 400).
    - server-bin: added `dev_memory_with_stable_key_is_still_non_persistent` (documents the
      `dev + stable key + Memory ⇒ Ok(false)` gate cell) and two `leaf_tunnels_to_evict` tests covering
      the revocation tear-down decision.
  - References: Requirement 13.7, 14.3, 2.8

### crates/federation/src/lib.rs

- [ ] [VERIFIED — not a bug] Claimed TOCTOU in `FederationTokens::consume`.
  - Why: verified `Backend::delete` returns `NotFound` on a missing key in both the memory and SQLite
    backends (and `backendtest` asserts it). The `get → expiry-check → delete` sequence returns `Ok`
    only to the caller whose `delete` succeeds; a concurrent racer's `delete` errors and maps to
    `access_denied`. Single-use is preserved. No change.
- [x] [SUGGESTION] `merge_root_cas` grew the stored CA list without bound.
  - Fix: added `MAX_PEER_CA_PEMS` (16) cap on both the user- and host-CA sets; `accept_leaf` likewise
    bounds the incoming leaf host-CA bundle.
- [ ] [NIT — deferred] Duplication: `random_token`, `DEFAULT_FED_TOKEN_TTL_SECS`, and `unix_secs` are
    defined in both the auth and webadmin handlers / federation crate. Consider centralizing in
    `pw-federation`. Low priority; no behavior change.

### bins/pathward-server/src/leaf_tunnel.rs (committed in a1aaa94 — follow-up)

- [ ] [SUGGESTION — follow-up] `LeafChannelHandler::handle` hard-codes `ResourceKind::App, Action::Read`
    for the cross-cluster RBAC check, so SSH/Kube cross-cluster access cannot be authorized correctly
    on the leaf. This is in already-committed code and outside the uncommitted diff; recommend deriving
    the kind/action from the re-issued cert's route in a follow-up.
  - References: Requirement 5.4

### deploy/helm/pathwarden/values.yaml

- [ ] [NIT — deferred] The `federation.token` comment references a non-existent `secrets.federationToken`
    field; reword to state the token is stored in the chart Secret and injected via `secretKeyRef`.
- [ ] [NIT — deferred] The durable store uses an `emptyDir`; add a `NOTES.txt`/values reminder to use a
    PVC for state that must survive pod rescheduling.

## Positive observations

- Tokens are persisted only as SHA-256 hashes; the plaintext is never stored, logged, or audited
  (Req 1.6). `random_token` uses a CSPRNG (`ring::SystemRandom`, 256-bit).
- One-directional trust is enforced and directly tested: the root stores only the leaf host CA, and the
  handshake test asserts no leaf user CA or private key crosses the boundary (Req 12).
- The persistent-CA gate is enforced in all federation mutation handlers and the determination is
  threaded from `resolve_storage` into the trust path (Req 14.4); the gate matrix is well tested.
- `map_roles` is total and deterministic by entry order; the test suite catches the input-order and
  empty-result mutation classes (Req 4).
- The `ArcSwap<ServerConfig>` tunnel verifier is the right lock-free primitive; `accept()` takes a
  consistent snapshot, and `dynamic_tunnel_roots_gate_leaf_certs` exercises the full add/remove cycle
  at the TLS-handshake level (Req 3.2, 7.2).
- All console federation routes sit inside the `require_admin` (CSRF double-submit) middleware; the
  one-time token display is correct and stores nothing (Req 10.3–10.5).
- The Helm wiring delivers the join token via `secretKeyRef` (never a literal in the pod spec) and
  preserves `readOnlyRootFilesystem` in production (writable mount only for the SQLite dataDir).