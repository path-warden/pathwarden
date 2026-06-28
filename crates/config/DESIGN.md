# pw-config — Design

## Purpose
`pw-config` is the strict YAML configuration loader for pathwarden. It defines the typed configuration
document (`Root` plus per-service sections), parses it with strict semantics so typos and
misplaced fields are hard errors, applies `PATHWARD_*` environment-variable overrides while
preserving scalar types, and runs cross-field validation. The strictness is a correctness/safety
feature: a field placed on the wrong service (e.g. `auth_addr` under `ssh`) is rejected rather than
silently ignored. (design.md §4; Requirement 20.3-4.)

It additionally provides a **runtime configuration handle** ([`handle`] module) that lets the admin
console inspect the effective config (secrets redacted) and mutate a bounded, safe subset live while
staging everything else for the next restart (specs/admin-web-ui; Requirements 10, 11). Every config
struct now also derives `Serialize` (not just `Deserialize`) so the handle can round-trip the document
through a mutable JSON view for redaction and patch application.

## Public API
- `struct Root` — the top-level document. Required fields `version: String`, `cluster_name: String`;
  optional sections (each `#[serde(default)] Option<…>`): `auth`, `proxy`, `ssh`, `kube`, `app`,
  `connector`, `debug`, `pathways`, `sso`.
- Per-service config structs, all `#[serde(deny_unknown_fields)]`, `Debug + Clone + Serialize +
  Deserialize + PartialEq` (the `Serialize` derive is what lets the runtime handle round-trip the
  document to JSON):
  - `AuthConfig` — `listen_addr`, optional `max_join_attempts_per_ip: u32`, `cert_ttl: String`.
  - `ProxyConfig` — `listen_addr`, `public_addr`, `auth_addr`, optional `join_token`, `data_dir`, and
    `admin_ui_enabled: bool` (`#[serde(default)]`, **off** by default). Gates serving the admin web
    console on the proxy public ingress so the console — and the backend surface that supports it — is
    inert until an operator opts in (specs/admin-web-ui; Requirements 15.2, 16.1).
    The **only** section carrying `auth_addr`.
  - `SshConfig` — `proxy_addr`, optional `labels: BTreeMap<String, String>`.
  - `KubeConfig` — `proxy_addr`.
  - `AppConfig` — `proxy_addr`, optional `join_token`, `data_dir`.
  - `ConnectorConfig` — `proxy_addr`, optional `destination_dir`.
  - `DebugConfig` — `listen_addr`.
  - `PathwaysConfig` (also `Default`) — the Pathways orchestrator section (specs/pathways;
    Requirements 10, 11). Scalar fields, all `#[serde(default)]`: `enabled: bool`,
    `default_backend: Option<String>`, `readiness_timeout_secs: Option<u64>`, `max_total: Option<u32>`
    (cluster-wide cap on concurrently-live Pathways; `0`/absent = uncapped). Nested maps (YAML-only,
    not env-overridable): `host_select_labels: BTreeMap<String, String>` (labels a host agent must
    carry to be eligible for selection) and `role_limits: BTreeMap<String, PathwayLimitsConfig>`
    (per-role resource ceilings, keyed by role name).
  - `PathwayLimitsConfig` (also `Default`) — per-role Pathway resource ceilings (Requirement 11.3); a
    `0`/empty field means "no restriction from this role". All `#[serde(default)]`: `backends:
    Vec<String>` (targetable backends, empty = any registered), `max_vcpus: u32`, `max_mem_mib: u32`,
    `max_disk_mib: u32`, `max_per_owner: u32` (max concurrently-live Pathways for an owner holding the
    role, `0` = unset), `egress_modes: Vec<String>` (`restricted`/`unrestricted`, empty = any), and
    `delegatable_roles: Vec<String>` (roles this role may delegate into a Pathway, empty = none).
  - `SsoConfig` (also `Default`) — optional OIDC SSO federation (specs/admin-console-completion;
    Requirement 14); absent → no SSO. One field `connectors: Vec<SsoConnectorConfig>`
    (`#[serde(default)]`).
  - `SsoConnectorConfig` — one configured OIDC connector. Required: `name`, `issuer`, `client_id`,
    `client_secret`, `redirect_uri`. Defaulted: `scopes` (`"openid email profile groups"`),
    `username_claim` (`"sub"`), `claim_key` (`"groups"`), `claim_mappings: Vec<ClaimMappingConfig>`,
    and optional explicit endpoints `authorization_endpoint`/`token_endpoint`/`jwks_uri`
    (discovered from `issuer` when absent).
  - `ClaimMappingConfig` — maps an IdP claim value to cluster roles: `claim`, `value`, and
    `roles: Vec<String>` (`#[serde(default)]`).
- `Root` methods:
  - `from_yaml_str(s: &str) -> Result<Root>` — strict parse, **no** env overrides, no validation step
    invoked.
  - `validate(&self) -> Result<()>` — cross-field checks beyond serde's structural enforcement.
  - `load(path: &Path) -> Result<Root>` — read file, apply `std::env::vars()` overrides, decode,
    validate.
  - `load_str_with_env<I: IntoIterator<Item = (String, String)>>(raw: &str, env: I) -> Result<Root>`
    — the testable core of `load`.

Runtime configuration handle (`handle` module, re-exported from the crate root):
- `struct ConfigHandle` — a live, swappable view of the effective `Root` (an `ArcSwap<Root>`) plus a
  backend overlay holding pending-restart patches.
  - `new(root: Root, overlay: Arc<dyn Backend>) -> Self` — wrap an already-loaded `Root` (no overlay
    merged).
  - `async restore(base: Root, overlay: Arc<dyn Backend>) -> Result<Self>` — build a handle whose
    effective config is `base` with every staged overlay patch merged over it, then validated
    strictly. Called at startup so pending-restart changes take effect on the next boot.
  - `snapshot(&self) -> Arc<Root>` — the current effective config; consumers wanting live updates read
    through this on each use rather than caching a clone.
  - `async apply(&self, patch: ConfigPatch) -> Result<ApplyOutcome>` — validate then apply a patch:
    runtime-mutable fields swap into the live snapshot (`AppliedLive`); all others are persisted to
    the overlay (`StagedPendingRestart`). An invalid patch is rejected with no change to either the
    snapshot or the overlay.
  - `redacted_value(&self) -> Result<Value>` — the effective config as JSON with secret-bearing fields
    replaced by `"***"` (proxy/app `join_token` plus **every** SSO connector `client_secret`).
  - `async pending_paths(&self) -> Result<Vec<String>>` — the dotted field paths currently staged
    pending-restart.
- `struct ConfigPatch { path: String, value: serde_json::Value }` (`Serialize`/`Deserialize`) — a
  single change: a dotted field path and its new JSON value.
- `enum ApplyOutcome { AppliedLive, StagedPendingRestart }` (`snake_case` serde) — the result of
  `apply`.
- `const RUNTIME_MUTABLE_PATHS: &[&str]` — the dotted field paths an admin may change live (the
  `pathways.*` orchestration knobs and `auth.max_join_attempts_per_ip`/`auth.cert_ttl`).
- `fn is_runtime_mutable(path: &str) -> bool` — whether `path` equals or is nested beneath a
  `RUNTIME_MUTABLE_PATHS` entry.

## Architecture & Implementation
- **Strict parsing.** Every config struct is annotated `#[serde(deny_unknown_fields)]`. Unknown keys
  at any level become a deserialization error. Required scalar fields are non-`Option`, so serde
  rejects their absence; only genuinely optional fields use `#[serde(default)] Option<…>`.
- **Two parse paths.** `from_yaml_str` is a direct `serde_yaml::from_str`. `load_str_with_env` instead
  parses into an intermediate `serde_yaml::Value`, mutates it with env overrides, then
  `serde_yaml::from_value` into the typed `Root`, and finally calls `validate`. This ordering means
  overrides are applied as untyped YAML before strict typed decoding, so an override that introduces
  an unknown field is still caught by `deny_unknown_fields`.
- **Env overrides** (`apply_env_overrides`): iterates `(name, value)` pairs, keeps only those with the
  `PATHWARD_` prefix, splits the remainder on the **first** `_` into `SECTION` and `KEY`, then
  lowercases both. The value string is re-parsed as a YAML scalar via `serde_yaml::from_str`, falling
  back to a plain `Value::String` if that fails — so `"25"` becomes an integer and a host:port string
  stays a string. It then navigates the root `Value` mapping, creating the section sub-mapping if
  absent (`entry(...).or_insert_with(Mapping::new)`), and inserts the key/scalar. A non-mapping root
  or non-mapping section yields `Error::bad_parameter`.
- **Pathways overrides.** Because env overrides operate on the untyped `Value` before typed decode,
  the `PathwaysConfig` scalar fields are `PATHWARD_PATHWAYS_<KEY>`-overridable (e.g.
  `PATHWARD_PATHWAYS_ENABLED`, `PATHWARD_PATHWAYS_DEFAULT_BACKEND`, `PATHWARD_PATHWAYS_MAX_TOTAL`,
  `PATHWARD_PATHWAYS_READINESS_TIMEOUT_SECS`), with scalar types preserved. The nested maps
  (`host_select_labels`, `role_limits`) are not addressable by a single-key override and so come from
  YAML only; the orchestrator converts `role_limits` into its effective per-role `PathwayLimits` (a
  most-permissive union across the caller's roles).
- **Validation** (`validate`): rejects empty/whitespace-only `version` and `cluster_name`. Structural
  requirements (presence/type of fields) are left to serde; `validate` only adds checks serde cannot
  express.
- **Error mapping.** Read failures map to `Error::not_found` (with path context); parse/decode/
  validation failures map to `Error::bad_parameter`, i.e. HTTP 400. No panics; lint posture is
  `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`, `#![forbid(unsafe_code)]`.

### Runtime configuration handle (`handle` module)
- **Live snapshot via `ArcSwap`.** `ConfigHandle` stores the effective `Root` in an `ArcSwap`;
  `snapshot()` does `load_full()`, so consumers that re-read on each use observe live changes
  immediately and lock-free, while a swap is a single atomic store.
- **One validation path for patches.** `apply` round-trips the *current* config to a mutable JSON
  `Value` (`to_doc`/`serde_json::to_value`), applies the patch with `set_path` (dotted traversal,
  creating intermediate objects and replacing `null` with `{}` as needed), then re-decodes strictly
  with `from_doc` (`serde_json::from_value` + `Root::validate`). This reuses the loader's
  `deny_unknown_fields` and cross-field validation, so a patch introducing an unknown field or a bad
  type is rejected exactly as file content would be.
- **Runtime-mutable subset vs. pending-restart.** After validation, `is_runtime_mutable(path)` decides
  the outcome: a matching path is swapped into the live snapshot (`AppliedLive`); anything else is
  serialized and `put` into the backend overlay under `OVERLAY_PREFIX = "/config/overlay/"`, keyed by
  the patch path, and reported `StagedPendingRestart`. Persistence happens **only after** validation
  succeeds, so a bad patch never reaches the overlay — nothing is ever half-applied.
- **Overlay merge on startup.** `restore` loads all staged patches via a prefix range scan over
  `OVERLAY_PREFIX` (`load_overlay`/`prefix_range`), replays each onto a JSON view of `base` with
  `set_path`, and decodes+validates the merged result, so pending-restart edits take effect on the
  next boot. `pending_paths` surfaces the staged paths for the console.
- **Redaction.** `redacted_value` serializes the live config to JSON and replaces secret leaves with
  `"***"`: `proxy.join_token` and `app.join_token` via the generic `redact` helper, plus a walk over
  `sso.connectors[*].client_secret` so **every** connector secret is hidden. Non-secret fields
  (including `client_id`) are untouched.

## Key Design Decisions & Rationale
- **`deny_unknown_fields` everywhere** catches typos and, crucially, fields placed on the wrong
  service. Because only `ProxyConfig` declares `auth_addr`, putting `auth_addr` under `ssh` is a hard
  error — encoding a structural invariant ("only the proxy dials auth directly") into the type system.
- **Override before typed decode.** Applying overrides on the untyped `Value` and decoding strictly
  afterward keeps env overrides subject to the same strictness as file content (an override can't
  smuggle in an unknown field).
- **Scalar type preservation.** Re-parsing the override value as YAML keeps numeric/boolean types
  intact, so `PATHWARD_AUTH_MAX_JOIN_ATTEMPTS_PER_IP=25` deserializes into the `u32` field.
- **First-underscore split** defines the section/key boundary; multi-word keys (e.g.
  `LISTEN_ADDR` → `listen_addr`) are reconstructed by lowercasing the remainder, matching snake_case
  field names.
- **Testable core (`load_str_with_env`)** takes the env as a parameter rather than reading the process
  environment, making override behavior unit-testable without global state.
- **Bounded runtime mutability.** Only an explicit allow-list (`RUNTIME_MUTABLE_PATHS`) may change
  live; everything else stages for restart. This lets operators tune low-risk orchestration knobs
  (Pathways limits, join-attempt caps, cert TTL) without a bounce, while structural fields that other
  components capture at startup (listen addresses, auth wiring) never change underneath a running
  service.
- **Validate-before-persist on patches.** Reusing the strict loader path for every patch means the
  runtime surface can never write a config the static loader would reject, and an invalid patch leaves
  both the live snapshot and the overlay untouched.
- **Overlay-on-restart for unsafe changes.** Staging non-live changes in a backend overlay and merging
  them at startup gives the console a uniform "edit anything" UX without the risk (or complexity) of
  hot-swapping fields the process only reads once.

## Dependencies
- Internal: `pw-errs` (for `Error` / `Result`), `pw-backend` (`Backend`, `Item` — the overlay store
  for staged patches).
- External:
  - `serde` (derive) — (de)serialization of the config structs (`Serialize` added so the handle can
    round-trip to JSON).
  - `serde_yaml` — YAML parsing, the intermediate `Value`/`Mapping` manipulation for overrides, and
    `from_value` typed decode.
  - `serde_json` — the mutable JSON `Value` the handle uses for redaction and patch application.
  - `arc-swap` — the live-swappable `ArcSwap<Root>` behind `ConfigHandle`.
  - `async-trait` — async backend interaction in the handle.

## Testing
The `#[cfg(test)]` module exercises:
- `valid_config_loads` — a minimal multi-section document parses and fields read back correctly.
- `unknown_top_level_field_is_rejected` — `deny_unknown_fields` at the root.
- `auth_addr_on_non_proxy_service_is_rejected` — the structural rule that `auth_addr` only exists on
  the proxy.
- `missing_required_field_is_rejected` — serde rejects an absent required field (`proxy.public_addr`).
- `empty_cluster_name_fails_validation` — `validate`'s emptiness check.
- `env_override_replaces_scalar_value` — override replaces a string and leaves siblings untouched.
- `env_override_preserves_numeric_type` — override of a `u32` field keeps its numeric type.
- `unrelated_env_vars_are_ignored` — non-`PATHWARD_` vars (e.g. `HOME`) have no effect.
- `pathways_section_parses` — a full `[pathways]` document (scalars, `host_select_labels`, and a
  `role_limits` entry) parses and every field reads back, including the nested `PathwayLimitsConfig`.
- `pathways_env_overrides_scalar_fields` — `PATHWARD_PATHWAYS_*` overrides for `default_backend`,
  `enabled`, and `max_total` apply, with the numeric type preserved through the YAML scalar reparse.
- `pathways_unknown_field_is_rejected` — `deny_unknown_fields` on the `pathways` section.
- `admin_ui_enabled_defaults_to_false` / `admin_ui_enabled_parses_true` /
  `admin_ui_enabled_env_override` — the new proxy flag defaults off, parses `true` from YAML, and is
  flippable via `PATHWARD_PROXY_ADMIN_UI_ENABLED` with the bool type preserved.
All error assertions check for `Error::BadParameter`.

The `handle` module's `#[cfg(test)]` tests (over `MemoryBackend`) cover:
- `runtime_mutable_patch_applies_live` — a `pathways.max_total` patch is `AppliedLive` and visible in
  the next `snapshot`, with nothing staged.
- `non_mutable_patch_stages_and_merges_on_restore` — a `proxy.public_addr` patch is
  `StagedPendingRestart` (live snapshot unchanged), appears in `pending_paths`, and a fresh handle
  `restore`d over the same overlay sees the merged value.
- `invalid_patch_rejected_with_no_write` — an unknown field and an empty-`cluster_name` validation
  failure are both rejected (`Error::BadParameter`) leaving snapshot and overlay untouched.
- `redacted_value_hides_secrets` / `redacted_value_hides_sso_client_secrets` — `proxy.join_token` and
  every SSO connector `client_secret` are replaced by `"***"` while non-secret fields remain.
- `runtime_mutable_classification` — `is_runtime_mutable` accepts the allow-listed paths (and nested
  sub-paths) and rejects others.
