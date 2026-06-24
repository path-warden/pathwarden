# pw-scim — Design

## Purpose
SCIM 2.0 data model and group→role resolution for user-group provisioning. This crate owns the
`ScimUser` / `UserGroup` types and the logic that, at certificate-issuance time, computes the roles a
user gains from group membership and merges them into the user's role set. The HTTP CRUD surface
(`/scim/v2/Users`, `/scim/v2/Groups`) lives elsewhere and composes this crate with the backend
(groups are stored at `/usergroups/default/<name>`). (design.md §3.10; Requirement 19.)

## Public API
- `pub struct ScimUser { name: String /*rename "userName"*/, display_name: String /*"displayName", default ""*/, external_id: String /*"externalId", default ""*/, active: bool /*default true*/ }`.
- `pub struct UserGroup { name: String, display_name: String /*default ""*/, external_id: String /*default ""*/, members: Vec<String> /*default []*/ }`.
  - `pub fn new(name: impl Into<String>) -> Self` — empty display/external id and members.
  - `pub fn contains(&self, username: &str) -> bool` — membership test.
- `pub fn resolve_group_roles(groups: &[UserGroup], username: &str, bindings: &BTreeMap<String, Vec<String>>) -> Vec<String>`.
- `pub fn merge_roles(base: &[String], extra: &[String]) -> Vec<String>`.

## Architecture & Implementation
- **Data model.** `ScimUser` uses serde `rename`s for SCIM JSON field names (`userName`,
  `displayName`, `externalId`) and `#[serde(default)]` for optional fields; `active` defaults to
  `true` via a `default_active()` fn. `UserGroup` defaults `display_name`, `external_id`, and
  `members`.
- **resolve_group_roles.** For each group whose `members` contain `username` (`group.contains`), look
  up `bindings[group.name]` (a group-name → roles map) and union those roles into a `BTreeSet`. Groups
  the user isn't in, and groups with no binding, contribute nothing. Returns a de-duplicated,
  sorted `Vec<String>`.
- **merge_roles.** Unions `base` and `extra` into a `BTreeSet`, returning de-duplicated, stably-ordered
  roles — used to fold group-derived roles into a user's existing roles (Requirement 19.3).
- Both functions are pure (no I/O); the crate is deliberately minimal so callers own storage and the
  HTTP surface.

## Key Design Decisions & Rationale
- **Model/logic only, no HTTP/storage.** Keeping the data types and merge logic in a small, pure crate
  makes the role-resolution behavior independently testable and reusable by the SCIM HTTP handlers.
- **`BTreeSet`-based union.** Group→role resolution and merging both dedup and produce a stable
  (sorted) order, giving deterministic role sets regardless of group/binding iteration order.
- **Bindings are external.** The group-name→roles map is passed in rather than stored on the group, so
  policy (which groups grant which roles) is decoupled from provisioned membership data.
- **Serde defaults / `active` defaulting true.** Tolerates partial SCIM payloads from IdPs; a user is
  active unless explicitly deactivated.

## Dependencies
- Internal: none.
- External: `serde` (derive). Dev: `serde_json` (serde round-trip test).
- `#![deny(clippy::unwrap_used, expect_used, panic)]`, `#![forbid(unsafe_code)]`.

## Testing
- `member_gains_bound_roles` — a member receives the roles bound to its group.
- `multiple_group_memberships_union` — roles across multiple groups are unioned/deduped.
- `non_member_gains_nothing` — non-members get no roles.
- `group_without_binding_yields_nothing` — a membership with no binding yields nothing.
- `merge_roles_dedups` — merge unions and dedups.
- `usergroup_serde_roundtrip` — `UserGroup` JSON round-trips.
