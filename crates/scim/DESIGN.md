# pw-scim — Design

## Purpose
SCIM 2.0 data model, audited provisioning store, and group-to-role resolution. This crate owns
`ScimUser`, `UserGroup`, accepted provisioning records, and membership-derived roles. The HTTP
surface composes it with `pw_adminops::accounts::AccountLifecycle`; deletion and deactivation
must not publish an account change independently of revocation.

## Public API
- `pub struct ScimUser { name: String /*rename "userName"*/, display_name: String /*"displayName", default ""*/, external_id: String /*"externalId", default ""*/, active: bool /*default true*/ }`.
- `pub struct UserGroup { name: String, display_name: String /*default ""*/, external_id: String /*default ""*/, members: Vec<String> /*default []*/ }`.
  - `pub fn new(name: impl Into<String>) -> Self` — empty display/external id and members.
  - `pub fn contains(&self, username: &str) -> bool` — membership test.
- `pub fn resolve_group_roles(groups: &[UserGroup], username: &str, bindings: &BTreeMap<String, Vec<String>>) -> Vec<String>`.
- `pub fn merge_roles(base: &[String], extra: &[String]) -> Vec<String>`.
- `ScimStore::new(backend, audit)` rejects an audit log bound to another backend.
- `prepare_disable_user(user, release)` and `prepare_delete_user(name, release)` return conditional
  batches without committing. The lifecycle owner combines them with the account tombstone,
  subject epoch, immutable serving cutoff, and mandatory audit intent.
- Active user writes can reactivate an account by clearing its account/SCIM tombstones. They
  preserve the subject epoch, so old sessions, certificates, and join outcomes stay revoked.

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
- The role-resolution functions remain pure. `ScimStore` owns accepted storage records; ordinary
  user writes reject `active: false`, which must use the lifecycle transition instead.

## Key Design Decisions & Rationale
- **One restrictive transition owner.** Account unusability and revocation share one conditional
  batch. Audit acceptance and physical-stop acknowledgements gate administrative success.
- **`BTreeSet`-based union.** Group→role resolution and merging both dedup and produce a stable
  (sorted) order, giving deterministic role sets regardless of group/binding iteration order.
- **Bindings are external.** The group-name→roles map is passed in rather than stored on the group, so
  policy (which groups grant which roles) is decoupled from provisioned membership data.
- **Serde defaults / `active` defaulting true.** Tolerates partial SCIM payloads from IdPs; a user is
  active unless explicitly deactivated.

## Dependencies
- The store shares backend transactions, audit releases, and subject keys with `pw-backend`,
  `pw-audit`, and `pw-locks`. Models and accepted envelopes use `serde`/`serde_json`.
- `#![deny(clippy::unwrap_used, expect_used, panic)]`, `#![forbid(unsafe_code)]`.

## Testing
- `member_gains_bound_roles` — a member receives the roles bound to its group.
- `multiple_group_memberships_union` — roles across multiple groups are unioned/deduped.
- `non_member_gains_nothing` — non-members get no roles.
- `group_without_binding_yields_nothing` — a membership with no binding yields nothing.
- `merge_roles_dedups` — merge unions and dedups.
- `usergroup_serde_roundtrip` — `UserGroup` JSON round-trips.
