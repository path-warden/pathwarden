# pw-kube — Design

## Purpose
The Kubernetes relay service (`pw-kube`) owns one focused concern: mapping a caller's pathwarden
identity and roles into Kubernetes **impersonation headers**. After the relay derives identity from the
verified client certificate and passes the RBAC kube check, it forwards the request to the upstream API
server using `Impersonate-User` and the de-duplicated union of `Impersonate-Group` headers derived from
the caller's roles. This crate produces that header set; the HTTP forwarding (and the RBAC decision)
live elsewhere and compose it.

## Public API
- `pub fn impersonation_groups(roles: &[String], role_kube_groups: &BTreeMap<String, Vec<String>>) -> Vec<String>`
  — the de-duplicated, sorted union of Kubernetes groups for the caller's roles.
- `pub fn impersonation_headers(username: &str, roles: &[String], role_kube_groups: &BTreeMap<String, Vec<String>>) -> Vec<(String, String)>`
  — the full impersonation header list to attach to the upstream request.

## Architecture & Implementation
- `impersonation_groups` walks each role, looks it up in the `role_kube_groups` mapping, and inserts
  every mapped group into a `BTreeSet<String>`. The set yields a de-duplicated, deterministically
  ordered `Vec<String>`. Roles with no mapping contribute nothing.
- `impersonation_headers` always emits `("Impersonate-User", username)` first, then one
  `("Impersonate-Group", group)` pair for each group from `impersonation_groups`. A caller with no
  mapped groups still gets exactly the `Impersonate-User` header.

The crate is pure, allocation-light, and side-effect-free (no I/O, no async): given identity + role→
group config, it returns headers. It is intentionally small (~90 LOC) so the impersonation mapping is
isolated and trivially testable, decoupled from RBAC evaluation and HTTP forwarding.

## Key Design Decisions & Rationale
- **Impersonation, not credential proxying.** Forwarding the caller's identity via Kubernetes
  `Impersonate-User` / `Impersonate-Group` headers (rather than minting per-user kube credentials) lets
  the cluster's own RBAC be the final authority while the relay presents a single privileged identity.
  This is the standard, auditable Kubernetes impersonation pattern.
- **Group set is the union across roles, de-duplicated.** A user with multiple roles should receive the
  combined privileges; the `BTreeSet` guarantees no duplicate `Impersonate-Group` headers and stable
  ordering (deterministic output for testing and caching).
- **User header always present.** Identity must always be asserted even when a role maps to no groups,
  so `Impersonate-User` is unconditional.
- **Mapping isolated in its own crate.** Separating the role→group mapping from RBAC and HTTP keeps the
  security-relevant translation small and independently verifiable.

## Dependencies
- **Internal:** none (the `[dependencies]` table is empty).
- **External:** none beyond the standard library (`std::collections::{BTreeMap, BTreeSet}`).

The crate header references the RBAC kube check and identity derivation as upstream/peer concerns, but
those are implemented in other components and are not dependencies of this crate.

## Testing
All tests are pure unit tests:
- a single role maps to its groups;
- multiple roles produce the union with duplicates removed;
- an unmapped role contributes nothing;
- `impersonation_headers` includes both the `Impersonate-User` and `Impersonate-Group` entries;
- a caller whose role maps to no groups still gets exactly one header (`Impersonate-User`).

No `#[ignore]`d tests.
