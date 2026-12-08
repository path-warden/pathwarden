# pw-rbac — Design

## Purpose
Role-based access control as a pure, dependency-light decision function. Given an `Identity` (roles +
traits) and a target resource, it evaluates deny-by-default, deny-precedence policy. Pure policy
evaluation is separate from authority: `DynamicChecker` returns retained `AdmissionChecks`, and
`BackendRoleStore` publishes mutations through accepted audit commits. Callers own denial events.

## Public API
Type aliases and core data model:
- `pub type Labels = BTreeMap<String, String>;`
- `pub enum ResourceKind { Node, App, KubeCluster, Role, User, Token, Lock, AccessRequest, CertAuthority, Pathway }`
  — serializes `snake_case` (e.g. `kube_cluster`, `cert_authority`, `pathway`). `Pathway` gates an
  ephemeral Pathways runtime (specs/pathways; Requirement 11.1).
- `pub enum Action { Read, Write, List, Create, Delete, Ssh, Exec }` — `snake_case`.
- `pub struct LabelSelector(pub BTreeMap<String, String>)` — `#[serde(transparent)]`.
- `pub struct Rule { pub resources: Vec<ResourceKind>, pub actions: Vec<Action>, pub labels: LabelSelector }`.
- `pub struct Role { pub name: String, pub allow: Vec<Rule>, pub deny: Vec<Rule> }`.
- `pub struct Node { pub name: String, pub labels: Labels }`, plus identical `App` and `KubeCluster`.

Traits and the decision contract:
- `pub trait Labeled { fn labels(&self) -> &Labels; }` — implemented for `Node`, `App`, `KubeCluster`.
- `pub trait Checker: Send + Sync` — object-safe for `Arc<dyn Checker>`. Final checks return
  `Result<AdmissionChecks>`; callers must consume the returned predicates through their existing
  atomic commit boundary.
  - `check_access(...) -> Result<AdmissionChecks>`
  - `check_login(...) -> Result<AdmissionChecks>` (default; preserves the access proof after login validation)
  - `check_kube_access(...) -> Result<AdmissionChecks>` (default)
  - `check_app_access(...) -> Result<AdmissionChecks>` (default)
- `RoleChecker` is not a `Checker`; it is a pure synchronous evaluator exposing `prefilter_access`,
  `prefilter_login`, `prefilter_kube`, `prefilter_app`, and `prefilter_resources`.

Implementation and helpers:
- `pub struct RoleChecker` with `pub fn new(roles: Vec<Role>) -> Self`.
- `pub fn builtin_roles() -> Vec<Role>`.
- `pub fn assemble_roles(operator: Vec<Role>) -> Vec<Role>`.

Runtime-editable role catalog (specs/admin-web-ui; Requirements 7, 8):
- `pub enum RoleOrigin { Builtin, Config, Editable }` (`snake_case` serde) — where a role originates,
  governing whether the console may edit it. `RoleOrigin::editable(self) -> bool` is true only for
  `Editable`.
- `pub struct StoredRole { pub role: Role, pub origin: RoleOrigin }` — a role plus its origin, as
  surfaced to the console.
- `pub trait RoleStore: Send + Sync` (`#[async_trait]`):
  - `async fn list(&self) -> Result<Vec<StoredRole>>` / `async fn get(&self, name: &str) -> Result<Option<StoredRole>>`
    expose every role (immutable and editable).
  - `put_audited(role, audit, intent)` / `delete_audited(name, audit, intent)` return an accepted
    receipt, affect only editable roles, and reject shadowing or mutating an immutable role.
- `pub struct DynamicChecker` — a `Checker` created through `BackendRoleStore::checker`, retaining
  accepted runtime role authority rather than accepting a caller-provided catalog as authority.
- `pub struct BackendRoleStore` (a `RoleStore`):
  - `pub async fn new(backend: Arc<dyn Backend>, audit: Arc<dyn Log>, config_roles: Vec<Role>) -> Result<Arc<Self>>`.
  - `pub fn checker(self: &Arc<Self>) -> Arc<DynamicChecker>` — creates a checker retaining the
    store while its monitor remains independently owned.
The pure `RoleChecker` evaluator is intentionally not an authority source. `DynamicChecker` obtains
fresh role rows and returns their `AdmissionChecks`; the caller must fence its operation with them.

Decision flow (`decide_access(roles, id, kind, action, labels)` — shared by every `Checker`):
1. Walk `id.roles`, look each up in the catalog, and concatenate all `allow` and all `deny` rules into
   two flat `Vec<&Rule>` (unknown role names are silently skipped).
2. Deny precedence: if any deny rule matches, return `Error::access_denied("denied by deny rule: ...")`.
3. Otherwise, if any allow rule matches, return `Ok(())`.
4. Otherwise default-deny: `Error::access_denied("no allow rule grants ...")`.

Factoring the algorithm into `decide_access` keeps synchronous prefilters and the dynamic authority
decision identical while ensuring only the latter can grant with fresh evidence.

Rule matching (`rule_matches`) requires all three: `rule.resources.contains(&kind)` AND
`rule.actions.contains(&action)` AND `selector_matches(&rule.labels, labels, traits)`.

Label selector semantics (`selector_matches`), iterating each `(key, pattern)` in the selector:
- An empty selector matches every resource of the kind (vacuously true loop).
- `"*": "*"` short-circuits to match everything.
- If the resource lacks the `key`, no match.
- If `pattern == "*"`, the key need only be present (any value).
- Otherwise the pattern is interpolated and the resource's label value must equal one of the results.

Trait interpolation (`expand_pattern`): a pattern of the form `{{...}}` is treated as a trait
reference. The inner text is split on `.` and the final segment is used as the trait key (so
`{{internal.logins}}` and `{{external.logins}}` both resolve to trait `logins`). The expansion is the
identity's values for that trait (empty if absent). Any non-`{{...}}` string is a literal.

Convenience methods:
- `check_login`: first `check_access(Node, Ssh, node.labels)`, then requires the `login` argument to
  appear in the identity's `logins` trait; else `access_denied`.
- `check_kube_access`: delegates to `check_access(KubeCluster, Read, cluster.labels)`; the `groups`
  argument is currently unused (`_groups`).
- `check_app_access`: delegates to `check_access(App, Read, app.labels)`.
- `filter_resources`: keeps resources for which `check_access(kind, Read, labels())` is `Ok` — used to
  hide resources a caller may not see.

Built-in roles (`builtin_roles`): `bot` (allow `Read` on `CertAuthority`, no labels) plus three
grant-nothing roles `app`, `proxy`, `node`. `assemble_roles` returns `builtin_roles()` followed by the
operator's roles; because `RoleChecker::new` lets later names win, operator definitions override
built-ins of the same name.

Pathways authorization reuses the generic `check_access(Pathway, action, labels)` path with no new
contract methods. A Pathway is authorized via `ResourceKind::Pathway` plus an `owner=<username>`
label: an operator scopes a Pathways-granting role with a selector such as
`owner: {{internal.username}}`, so the existing trait-interpolation machinery resolves `owner` to the
caller's `username` trait. The effect is that a non-admin can act only on the Pathways they own —
`check_access(Pathway, Read, {owner: "alice"})` succeeds for Alice but `check_access(Pathway, Delete,
{owner: "bob"})` is denied — while creation remains default-deny for any identity lacking a
Pathway-granting role.

### Runtime-editable role catalog
The admin console can create, edit, and delete roles and have those changes affect authorization
**without a restart**. Three pieces make that work:

- **`DynamicChecker`** retains its role authority store. It obtains accepted current roles and
  continuity guards for each decision; a pure evaluator or stale snapshot is not authority.
- **`RoleOrigin` / `StoredRole`** classify each role as `Builtin`, `Config`, or `Editable`. Only
  `Editable` roles (created through the console, persisted in the backend) may be changed or deleted;
  built-in and config-derived roles are immutable and cannot be shadowed.
- **`BackendRoleStore`** seeds an in-memory `immutable` map from `builtin_roles()` then `config_roles`
  (config overrides built-ins by name) and persists editable roles in the backend under
  `ROLE_PREFIX = "/roles/"`. Each accepted mutation conditionally changes the role and authority
  generation in one batch. Cached authority is invalidated before publication; consumers retain
  the original role and generation predicates through their own effect.
  - `put_audited` validates names and role policy and rejects immutable names with `AlreadyExists`.
  - `delete_audited` rejects immutable names with `BadParameter`; a new operation against a
    missing editable role returns `NotFound`.
  - A scope hash binds immutable role/name, event kind, actor/fields, and expiry. Accepted retries
    recover the same receipt before rebuilding commit-time revision predicates. Changed payloads
    conflict. Retrying an old put/delete cannot restore old grants or delete a later replacement.
  - `get` checks `immutable` first, then the backend; `list` returns immutable ∪ editable sorted by
    name. `role_range` computes the half-open `[start, end)` prefix scan over `ROLE_PREFIX`.

## Key Design Decisions & Rationale
- **Default-deny + deny-precedence**: the only path to `Ok` is an explicit allow with no overriding
  deny. Unknown roles, missing rules, and empty catalogs all fail closed. Deny rules let an operator
  carve exceptions (e.g. allow App reads generally, deny `env=prod`).
- **Evaluation and audited authority are distinct**: policy evaluation stays pure; runtime role
  authority requires accepted, revision-fenced mutations. The caller owns audit emission on denial.
- **Trait interpolation by last path segment**: `{{internal.X}}`/`{{external.X}}` collapse to trait
  `X`, so the same selector works regardless of trait origin namespace.
- **`#![forbid(unsafe_code)]` and `deny(unwrap/expect/panic)`**: a security decision point must not
  panic; errors are always values.
- **Object-safe `Checker`**: defaulting the convenience methods on `check_access` and confining the
  generic `filter_resources` behind `where Self: Sized` keeps the trait usable as `Arc<dyn Checker>`,
  which the admin console (and the hot-swappable `DynamicChecker`) need. It also means every
  implementation shares one decision algorithm rather than re-deriving login/kube/app checks.
- **One decision algorithm via `decide_access`**: static and dynamic checkers must never diverge, so
  the algorithm is a single free function over a catalog reference. Changing where the catalog comes
  from (fixed vs. `ArcSwap`) cannot change authorization semantics.
- **Immutable built-in/config roles vs. editable backend roles**: making console-managed roles a
  distinct, name-disjoint set (validated, prefix-scoped) means runtime edits can never weaken or
  redefine a built-in or operator-config role — only add/adjust new ones.
- **Live refresh on write**: rebuilding and atomically swapping the checker's catalog on every
  `put`/`delete` is what lets the console change authorization without a restart, while reads stay
  lock-free.

## Dependencies
- Internal: `pw-errs` (`Error`, `Result`, `Error::access_denied`/`bad_parameter`/`already_exists`),
  `pw-identity` (`Identity`, `Traits`), `pw-backend` (`Backend`, `Item` — persisting editable roles).
- External: `serde` (derive on the model types), `arc-swap` (the `DynamicChecker` catalog snapshot),
  `async-trait` (the `RoleStore` trait). Dev: `serde_json` (serialization tests), `tokio`.

## Testing
Inline `#[cfg(test)]` unit tests cover: an allow rule granting access; default-deny when no rule
matches; deny rule beating an allow rule for a specific label; label-selector equality matching; trait
interpolation matching a label (and not matching a non-trait value); the built-in `bot` role allowing
only `CertAuthority` reads; `check_login` requiring the login to be present in traits; `assemble_roles`
appending operator roles alongside built-ins; `ResourceKind` serializing to `snake_case` (including
`Pathway` → `"pathway"`); the Pathway owner-label scope (an owner may act on their own Pathway via
`owner: {{internal.username}}` but not on another user's); and Pathway creation being denied by default
without a granting role.

The runtime-editable catalog adds: `dynamic_checker_matches_role_checker` — `DynamicChecker` decides
identically to `RoleChecker` across a matrix of identities/resources/labels (so the dynamic path does
not change authorization semantics); `dynamic_checker_replace_changes_next_decision` — `replace`
makes the very next decision see the new (or removed) role. The `BackendRoleStore` tests (over
`MemoryBackend`) cover: `store_seeds_builtin_and_config_roles` (origins + the seeded checker knowing
config roles); `store_put_get_delete_roundtrip_and_live_effect` (a created role authorizes on the
shared checker immediately and deletion revokes live); `store_rejects_shadowing_immutable`
(`AlreadyExists` for a built-in/config name); `store_rejects_deleting_immutable` (`BadParameter`);
`store_rejects_malformed_name_with_no_write` (empty / prefix-escaping names rejected, nothing
persisted); and `store_delete_missing_editable_is_not_found`.
