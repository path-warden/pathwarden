# pw-config — Design

## Purpose
`pw-config` is the strict YAML configuration loader for pathwarden. It defines the typed configuration
document (`Root` plus per-service sections), parses it with strict semantics so typos and
misplaced fields are hard errors, applies `PATHWARD_*` environment-variable overrides while
preserving scalar types, and runs cross-field validation. The strictness is a correctness/safety
feature: a field placed on the wrong service (e.g. `auth_addr` under `ssh`) is rejected rather than
silently ignored. (design.md §4; Requirement 20.3-4.)

## Public API
- `struct Root` — the top-level document. Required fields `version: String`, `cluster_name: String`;
  optional sections (each `#[serde(default)] Option<…>`): `auth`, `proxy`, `ssh`, `kube`, `app`,
  `connector`, `debug`, `pathways`.
- Per-service config structs, all `#[serde(deny_unknown_fields)]`, `Debug + Clone + Deserialize + PartialEq`:
  - `AuthConfig` — `listen_addr`, optional `max_join_attempts_per_ip: u32`, `cert_ttl: String`.
  - `ProxyConfig` — `listen_addr`, `public_addr`, `auth_addr`, optional `join_token`, `data_dir`.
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
- `Root` methods:
  - `from_yaml_str(s: &str) -> Result<Root>` — strict parse, **no** env overrides, no validation step
    invoked.
  - `validate(&self) -> Result<()>` — cross-field checks beyond serde's structural enforcement.
  - `load(path: &Path) -> Result<Root>` — read file, apply `std::env::vars()` overrides, decode,
    validate.
  - `load_str_with_env<I: IntoIterator<Item = (String, String)>>(raw: &str, env: I) -> Result<Root>`
    — the testable core of `load`.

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

## Dependencies
- Internal: `pw-errs` (for `Error` / `Result`).
- External:
  - `serde` (derive) — deserialization of the config structs.
  - `serde_yaml` — YAML parsing, the intermediate `Value`/`Mapping` manipulation for overrides, and
    `from_value` typed decode.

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
All error assertions check for `Error::BadParameter`.
