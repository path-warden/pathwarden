---
type: "API Reference"
title: "Code Review Feedback"
description: "The adminconsolecompletion changes are large, cohesive, and welltested, delivering the localwebuser login, the unified Axum web layer, clusterwide RBAC wiring, and OIDC SSO. One bl"
resource: "admin-console-completion/code_review_feedback_2026_06_26_12_06_39.md"
tags:
  - "admin"
  - "console"
  - "completion"
  - "code"
  - "review"
  - "feedback"
timestamp: "2026-06-30T22:30:32Z"
---
# Code Review Feedback

> [!summary]
> One blocking security issue (unbounded request-body allocation from Content-Length) and six hardening items (login brute-force throttling, SCIM duplicate semantics, OIDC-discovery timeout, POST...

## Summary

The admin-console-completion changes are large, cohesive, and well-tested, delivering the
local-web-user login, the unified Axum web layer, cluster-wide RBAC wiring, and OIDC SSO. One
blocking security issue (unbounded request-body allocation from `Content-Length`) and six
hardening items (login brute-force throttling, SCIM duplicate semantics, OIDC-discovery timeout,
POST logout, role-binding warning, bcrypt length limit) were found. **All findings — 1 BLOCKING,
3 SUGGESTION, 3 NIT — have been resolved.** Final state: 392 workspace tests pass,
`cargo clippy --workspace --all-targets` clean (0 warnings), `scripts/check-no-panic.sh` clean.

## Findings

### services/proxy/src/web.rs

- [x] [BLOCKING] Unbounded request-body allocation from `Content-Length` on the public ingress.
  - Why: `serve_web` does `let mut body = vec![0u8; content_length]` where `content_length` is parsed
    directly from the client's `Content-Length` header with no cap. A single unauthenticated request
    to the public web ALPN with `Content-Length: 4000000000` (and no body) triggers an immediate
    ~4 GB zero-filled allocation, and `read_exact` then blocks holding it — a trivial
    denial-of-service / OOM. The 16 KiB cap only applies to the header section, not the body.
  - Fix: cap `content_length` to a small maximum (login forms and admin JSON are tiny — e.g. 1 MiB)
    before allocating; if it exceeds the cap, write a `413 Payload Too Large` and return without
    allocating or reading.
  - References: Requirement 4, 16 (security)

### services/webadmin/src/web.rs

- [x] [SUGGESTION] `POST /web/login` has no brute-force throttling.
  - Why: local password login is now the primary auth path, but failed attempts are unbounded. bcrypt
    (cost 12) slows each attempt to ~hundreds of ms, but there is no per-IP/per-user rate limit or
    lockout, so online password guessing is possible. The auth service already has a `RateLimiter`
    primitive that could back this.
  - Fix (done): `WebState` now holds a `pw_join::RateLimiter` (10/60s in production); `login_submit`
    checks it (→ `429` when exceeded), records failures, and resets on success (a correct login is
    never blocked). Keyed by username; documented account-lockout tradeoff. Test added.
  - References: Requirement 1

- [x] [NIT] `GET /web/logout` performs a side effect (session revoke).
  - Why: a GET with a side effect can be triggered by link prefetching/preloading, logging the user
    out unexpectedly. Low risk (logout only), but not idempotent-GET-friendly.
  - Fix (done): `/web/logout` is now `POST`-only; the portal "Log out" is a form button.

### services/webadmin/src/handlers.rs

- [x] [SUGGESTION] SCIM `create_user`/`create_group` silently overwrite an existing record.
  - Why: both use `put_json` (an upsert) with no existence check, unlike `create_webuser` and
    `create_role` which return `409` on duplicate. Re-creating an existing user/group silently
    replaces it (e.g. wiping a group's members), which is surprising and inconsistent.
  - Fix (done): added `ensure_absent`; `create_user`/`create_group` now return `409` on duplicate.
    Test added.
  - References: Requirement 10

- [x] [NIT] `put_group_binding` does not validate that the referenced roles exist.
  - Why: a binding can reference a nonexistent role; RBAC ignores unknown roles so it's harmless, but
    the admin gets no feedback that a role name was mistyped.
  - Fix (done): the response now includes an `unknown_roles` list (warn, not reject) for any bound
    role not present in the role store.

### services/webadmin/src/sso.rs

- [x] [SUGGESTION] OIDC endpoint discovery runs at startup with no timeout.
  - Why: `build_connectors` calls `discover_endpoints(issuer)` (a network request) during server
    startup when explicit endpoints aren't configured. `reqwest::get` has no default timeout, so an
    unreachable/slow IdP can stall startup; it logs-and-skips only after the request resolves or
    errors.
  - Fix (done): discovery is wrapped in a 5s `tokio::time::timeout`; on timeout the connector is
    logged and skipped, so a flaky IdP can't delay process start.
  - References: Requirement 14

### crates/webuser/src/lib.rs

- [x] [NIT] bcrypt silently truncates passwords beyond 72 bytes.
  - Why: `bcrypt::hash`/`verify` ignore bytes past 72; an extremely long passphrase is effectively
    truncated, which can surprise users (and slightly weaken very long secrets).
  - Fix (done): `validate_password` rejects passwords > 72 bytes; test added (72 ok, 73 rejected).

## Positive observations

- The login flow correctly issues a fresh session on each login (no session fixation) and the local
  store never persists or returns plaintext/hashes (`WebUserView` excludes the hash; tests assert no
  `$2`/password leakage across endpoints).
- OIDC `state`/`nonce` are single-use, server-stored, and verified+consumed on callback, with the
  ID-token `nonce` checked — the round-trip is CSRF/replay resistant, and the callback rejects an
  unknown state before making any IdP call.
- Retiring the bespoke responder for one Axum web layer is a clean simplification; the oneshot bridge
  is reused and the proxy stays decoupled (serves an injected `Router`).
- The shared `DynamicChecker` is now genuinely cluster-authoritative (auth + orchestrator), with a
  regression test proving an app-access decision flips live on a store edit, and app enforcement is
  opt-in so existing access is preserved.
- Constant-work verify on the unknown-user path mitigates username-enumeration timing leaks — a nice
  touch that's easy to forget.
- Secret hygiene extends to OIDC: config-handle redaction blanks every connector's `client_secret`,
  and `ConnectorInfo` is structurally secret-free (test-asserted).