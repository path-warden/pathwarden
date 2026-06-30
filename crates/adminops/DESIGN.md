# pw-adminops — shared admin command cores

`pw-adminops` is the single home for administrative operations that are reachable from **both** front
doors — the CLI (`pathwardctl` → the auth service `/auth/v1`) and the web console (the SPA → the
webadmin service `/admin/v1`). Putting the logic here (rather than duplicating it in each service's
handlers) means the two interfaces can never drift in behavior, validation, or audit
(specs/resources-console, Requirement 9).

## Principle

Each function takes the domain handles it needs (`RoleStore`, `LockStore`, `Log`, `FederationTokens`,
`TrustStore`, `Backend`), the **actor** (acting admin username), and the request; it performs
validation + mutation + side effects, **emits its own audit event** (so the event kind and fields are
identical from either door), and returns a domain value. The service handlers keep only what is
genuinely interface-specific: authentication/authorization (certificate vs. session + CSRF) and
presentation projection (interface-specific DTOs).

## Modules

- `random_token()` — the one definition of the 256-bit hex token generator (replaced the copies
  previously duplicated in both services).
- `relays` — relay provisioning: `provision_relay` (validate → mint a single-use, TTL'd node-join
  token via `pw-join`'s `NodeTokenStore` → persist a `RelayDef` → render YAML) and `render_relay_yaml`
  (a `RelayConfig`-shaped document with **no** token). `MIN/MAX/DEFAULT_TTL_SECS` bound the validity.
- `roles` — `create` / `list` / `delete` over a `RoleStore`.
- `locks` — `create` (with TTL) / `delete` / `list`; the TTL converged the web door, which previously
  could not set one.
- `audit_ops` — `search` with the shared default limit.
- `federation` — `mint_token` (persistent-CA gate, default TTL), `list_remote` / `list_trusted`,
  `delete_remote` / `delete_trusted`. The previously copy-pasted `random_token` and default-TTL
  constant now live here once.

## Not here

Pathways are already unified at the orchestrator (`pw_pathways_svc::Orchestrator`) — both doors call
its `create`/`list`/`admin_terminate` directly; only DTO projection differs, which stays per-adapter.
SCIM provisioning (auth) and admin user/group CRUD (webadmin) are different operations over the same
keyspace, not duplicates, so they are not merged.

## Invariants

- No `unwrap`/`expect`/`panic` in non-test code; `#![forbid(unsafe_code)]`.
- Secrets (join tokens) are returned once, stored only as a hash (or not at all), never logged, never
  written into any generated config/YAML.
- Audit events carry the `actor` field uniformly across interfaces.
