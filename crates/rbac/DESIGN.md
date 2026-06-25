# pw-rbac — Design

## Purpose
Role-based access control as a pure, dependency-light decision function. Given an `Identity` (roles +
traits) and a target resource, it answers "is this action allowed?" with a `Result<()>`. Evaluation is
deny-by-default and deny-precedence. The crate deliberately has no audit dependency: it returns errors,
and the calling service emits the `access.denied` audit event on `Err`, avoiding a crate cycle
(`rbac -> audit -> ...`).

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
- `pub trait Checker: Send + Sync` with:
  - `fn check_access(&self, id: &Identity, kind: ResourceKind, action: Action, labels: &Labels) -> Result<()>`
  - `fn check_login(&self, id: &Identity, node: &Node, login: &str) -> Result<()>`
  - `fn check_kube_access(&self, id: &Identity, cluster: &KubeCluster, groups: &[String]) -> Result<()>`
  - `fn check_app_access(&self, id: &Identity, app: &App) -> Result<()>`
  - `fn filter_resources<'a, T: Labeled>(&self, id: &Identity, kind: ResourceKind, rs: &'a [T]) -> Vec<&'a T>`

Implementation and helpers:
- `pub struct RoleChecker` with `pub fn new(roles: Vec<Role>) -> Self`.
- `pub fn builtin_roles() -> Vec<Role>`.
- `pub fn assemble_roles(operator: Vec<Role>) -> Vec<Role>`.

## Architecture & Implementation
`RoleChecker` holds `roles: BTreeMap<String, Role>`. `new` inserts each role by name, so later
definitions win on collision.

Decision flow (`check_access`):
1. `rules_for(id)` walks `id.roles`, looks each up in the catalog, and concatenates all `allow` and all
   `deny` rules into two flat `Vec<&Rule>` (unknown role names are silently skipped).
2. Deny precedence: if any deny rule matches, return `Error::access_denied("denied by deny rule: ...")`.
3. Otherwise, if any allow rule matches, return `Ok(())`.
4. Otherwise default-deny: `Error::access_denied("no allow rule grants ...")`.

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

## Key Design Decisions & Rationale
- **Default-deny + deny-precedence**: the only path to `Ok` is an explicit allow with no overriding
  deny. Unknown roles, missing rules, and empty catalogs all fail closed. Deny rules let an operator
  carve exceptions (e.g. allow App reads generally, deny `env=prod`).
- **No audit dependency**: keeping RBAC a pure function returning `Result` avoids a crate cycle and
  makes decisions trivially testable; the caller owns audit emission on denial.
- **Trait interpolation by last path segment**: `{{internal.X}}`/`{{external.X}}` collapse to trait
  `X`, so the same selector works regardless of trait origin namespace.
- **`#![forbid(unsafe_code)]` and `deny(unwrap/expect/panic)`**: a security decision point must not
  panic; errors are always values.

## Dependencies
- Internal: `pw-errs` (`Error`, `Result`, `Error::access_denied`), `pw-identity` (`Identity`, `Traits`).
- External: `serde` (derive on the model types). Dev: `serde_json` (serialization tests).

## Testing
Inline `#[cfg(test)]` unit tests cover: an allow rule granting access; default-deny when no rule
matches; deny rule beating an allow rule for a specific label; label-selector equality matching; trait
interpolation matching a label (and not matching a non-trait value); the built-in `bot` role allowing
only `CertAuthority` reads; `check_login` requiring the login to be present in traits; `assemble_roles`
appending operator roles alongside built-ins; `ResourceKind` serializing to `snake_case` (including
`Pathway` → `"pathway"`); the Pathway owner-label scope (an owner may act on their own Pathway via
`owner: {{internal.username}}` but not on another user's); and Pathway creation being denied by default
without a granting role.
