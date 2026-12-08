# pw-errs — Design

## Purpose
`pw-errs` defines the single, shared error taxonomy for the entire pathwarden workspace. Every
fallible operation returns its `Result<T>` alias, and every error variant maps deterministically to
one HTTP/RPC status code. The mapping is deliberately **fail-closed**: dependency failures surface as
`Unavailable` (503) or `AccessDenied` (403) rather than a permissive default, and there is
intentionally no blanket `From<_>` conversion that could silently downgrade a security check. This
keeps status semantics consistent across all current and future transports (HTTP today, gRPC/SPIFFE
later). (design.md §3.1, §5; Requirement 23.3.)

## Public API
- `enum Error` — the canonical error type, `#[derive(Debug, thiserror::Error)]`. Variants, each
  wrapping a `String` context message:
  - `NotFound(String)` — 404
  - `AccessDenied(String)` — 403
  - `BadParameter(String)` — 400
  - `AlreadyExists(String)` — 409
  - `Unavailable(String)` — 503
  - `Unauthenticated(String)` — 401
  - `Internal(String)` — 500
- `Error::http_status(&self) -> http::StatusCode` — exhaustive `match` mapping each variant to its
  status code.
- Display-based convenience constructors, each `pub fn name(m: impl std::fmt::Display) -> Self`:
  - `not_found`, `access_denied`, `bad_parameter`, `already_exists`, `unavailable`,
    `unauthenticated`, `internal`
- `pub type Result<T> = std::result::Result<T, Error>;` — the workspace-wide result alias.

The `#[error("...")]` attributes set Display output, e.g. `Error::not_found("user alice")` renders as
`"not found: user alice"`.

## Architecture & Implementation
This is a pure leaf crate with no internal state, concurrency, or I/O.

- The `Error` enum is a flat, closed set of seven variants, each carrying a single `String` context
  message. `thiserror` derives `std::error::Error` and the `Display` impl from the `#[error(...)]`
  attributes.
- `http_status` is a single exhaustive `match`. Because it is exhaustive, adding a new variant forces
  the author to assign it a status, and a unit test asserts one expected mapping per variant so a
  re-pointed arm fails CI.
- The convenience constructors accept `impl std::fmt::Display` and call `.to_string()` internally.
  This lets call sites pass `&str`, `String`, or even another `Error` (which nests its Display text)
  without manual conversion noise.
- Lint posture: the crate sets `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` and
  `#![forbid(unsafe_code)]`.

## Key Design Decisions & Rationale
- **Fail-closed mapping (no permissive default).** Dependency/availability failures map to 503 or 403,
  never 200/allow. This is a security property: an outage or unexpected state must deny access rather
  than fall open.
- **No blanket `From<_>`.** Conversions are deliberate at each call site so an unrelated lower-level
  error cannot silently become an authorization "pass" or a misleading status. Callers convert with
  intent.
- **One mapping reused across transports.** `http_status` is the single source of truth so that any
  future gRPC/SPIFFE surface keeps identical status semantics — no divergence between transports.
- **`Display`-accepting constructors.** Reduce boilerplate and encourage attaching context messages,
  which improves operability without weakening the type.

## Dependencies
- Internal: none (this is the foundation crate other `pw-*` crates depend on).
- External:
  - `thiserror` — derives `std::error::Error` + `Display` from `#[error(...)]` attributes.
  - `http` — provides `StatusCode` returned by `http_status`.

## Testing
The `#[cfg(test)]` module covers:
- `status_mapping_is_exhaustive_and_correct` — one assertion per variant verifying the exact
  `StatusCode` produced by `http_status` (guards against accidental remapping).
- `display_includes_context_message` — confirms the `#[error]` format embeds the context string.
- `constructors_accept_display_types` — confirms the constructors accept `&str`, `String`, and a
  nested `Error`, and that nesting produces the expected `"internal: not found: inner"` Display text.
