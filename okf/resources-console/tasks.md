---
type: "Documentation Page"
title: "Implementation Plan"
description: "Tasks are sequenced so the new relay/token flows land first (establishing the unifiedcore pattern), then the broader CLI/web unification refactor, then the frontend, then docs/veri"
resource: "resources-console/tasks.md"
tags:
  - "resources"
  - "console"
  - "tasks"
  - "implementation"
  - "plan"
timestamp: "2026-06-30T22:30:32Z"
---
# Implementation Plan

> [!summary]
> - [x] 8.5 adminops::federation::{minttoken,listremote,listtrusted,deleteremote,deletetrusted}; rewired both (webadmin keeps the online projection + enriched mint response); folded the duplicated...

Tasks are sequenced so the new relay/token flows land first (establishing the unified-core pattern),
then the broader CLI/web unification refactor, then the frontend, then docs/verification. Each task is
test-first (write the failing test, then the code). Standing constraints apply throughout: no
`unwrap`/`expect`/`panic!` in non-test code, `#![forbid(unsafe_code)]`, `scripts/check-no-panic.sh`
clean, `cargo clippy --workspace --all-targets -- -D warnings` clean, per-crate TDD cadence.

- [x] 1. Dynamic node-join-token store (`crates/join`)
  - Add a backend-keyed, single-use, TTL'd node-token store and teach the validator to consult it,
    without changing the existing static-token behavior.
  - References: Requirement 4.6, 4.9, 7.6, 8
  - [x] 1.1 Write failing tests for `NodeTokenStore`: `mint` then `consume` returns the record;
    second `consume` → denied (single-use); expired record → denied; a fresh store over the same
    backend still rejects a consumed token (restart); plaintext is never stored (key is the hash).
  - [x] 1.2 Implement `NodeTokenRecord` (roles, impersonate_roles, allowed_node_names,
    allowed_bot_names, kind, expires_at_unix) + `NodeTokenStore { mint, consume }` keyed by
    `sha256(secret)` under `/node_join_tokens/`.
  - [x] 1.3 Write failing tests for `TokenValidator::with_dynamic(true)`: a minted dynamic token
    validates and yields its roles; node-name allowlist enforced; with `dynamic=false` behavior is
    unchanged (all existing `TokenValidator` tests still pass).
  - [x] 1.4 Add the optional dynamic path to `TokenValidator` (static list first, then hash-lookup in
    `NodeTokenStore`), preserving the constant-time static path.

- [x] 2. Shared relay-provisioning core (`crates/adminops`)
  - One implementation of "create a relay" used by both service doors. Consolidated into
    `crates/adminops` (module `relays`) — the single shared-core crate Task 8 also extends — rather
    than a separate `relayprov` crate, so `random_token` and future cores have one home (Req 9.4).
  - References: Requirement 4.4, 4.5, 4.7, 7.4, 7.5, 9.6
  - [x] 2.1 Create the crate with `RelayDef`, `AppEntryDto`, `ProxyParams`, `ProvisionRelayReq/Out`,
    `MIN_TTL_SECS`/`MAX_TTL_SECS`/`DEFAULT_TTL_SECS`, and the shared `random_token`.
  - [x] 2.2 Write failing tests for `render_relay_yaml`: output round-trips through a deny-unknown
    RelayConfig mirror; contains node name + apps; contains **no** token; carries the
    "token supplied separately" comment header.
  - [x] 2.3 Implement `render_relay_yaml` (RelayConfig-shaped, field names matching `bins/relay`).
  - [x] 2.4 Write failing tests for `provision_relay`: persists `/relay_defs/<name>`, mints a token,
    returns `{token, yaml}`; duplicate name → `AlreadyExists` (no orphan token); TTL `0`→default and
    out-of-range rejected; invalid name/app → `bad_parameter`.
  - [x] 2.5 Implement `provision_relay` (validate → mint node token bound to `[node_name]` with TTL →
    ensure-absent + persist def → render YAML; mint before def-create per the atomicity note) +
    `list_relay_defs`.
  - [x] 2.6 Cross-crate test: a token from `provision_relay` is accepted by
    `TokenValidator::with_dynamic(true)` over the same backend and grants the requested roles.

- [x] 3. State and server wiring (`services/webadmin`, `services/auth`, `bins/pathward-server`)
  - References: Requirement 4.6, 8
  - [x] 3.1 Added `proxy_public_addr` + `proxy_sni` to both `AdminState` and `AuthState` (auth had no
    proxy coords of its own); updated all test-helper constructors.
  - [x] 3.2 In `pathward-server`, populate those fields from the proxy settings, and construct the
    join `TokenValidator` with `.with_dynamic(true)`.
  - [x] 3.3 Verified by building `pathward-server` and re-running auth + webadmin test suites (green).

- [x] 4. Relay endpoints on both doors + Resources read endpoints
  - References: Requirement 1.2, 1.6, 1.7, 2.1, 2.4, 3.1, 3.4, 4.1–4.8, 7.1, 7.2, 7.3
  - [x] 4.1 Tests for webadmin `create_relay` (POST `/admin/v1/relays`): returns `{token, yaml}` (no
    token in YAML), persists a def; duplicate → 409; bad TTL → 400; CSRF required.
  - [x] 4.2 Implemented webadmin `create_relay` (thin adapter over `provision_relay`) + route (merged
    `post` onto the existing `/admin/v1/relays` GET).
  - [x] 4.3 Test for auth `provision_relay` (POST `/auth/v1/relays`): cert-admin gated, returns
    `{token, yaml}`, minted token accepted by the dynamic validator, non-admin → 403.
  - [x] 4.4 Implemented the auth handler + route (DTOs in `dto.rs`).
  - [x] 4.5 Test for `GET /admin/v1/resources/summary` (counts) + implemented `resources_summary`.
  - [x] 4.6 Test for `GET /admin/v1/connector_agents` (maps `/bots/`; empty → `[]`; online/last-join)
    + implemented `connector_agents` (deny-unknown `BotRecordView` mirror; documented online heuristic).
  - [x] 4.7 `GET /admin/v1/relays/defs` + `GET /auth/v1/relays/defs` implemented; covered by the
    create-relay def-listing assertion.

- [x] 5. Federation token enrichment (both doors)
  - References: Requirement 5.1, 5.2, 5.3, 9.3
  - [x] 5.1 Tests: both `federation_mint_token` handlers return
    `{token, cluster_name, root_addr, tunnel_addr}` and keep the `persistent_ca` gate.
  - [x] 5.2 Extended both response DTOs + handlers with the non-secret leaf params (cluster name +
    proxy coordinates from state).

- [x] 6. Pathway creation endpoint (web door)
  - References: Requirement 6.1–6.7
  - [x] 6.1 Tests: `build_create_req` defaults/explicit-values/unknown-network (pure unit tests) +
    `POST /admin/v1/pathways` pathways-disabled → 404. (Full orch.create success path is covered by the
    already-tested auth door + orchestrator tests; building an orchestrator in the webadmin harness
    would require pulling pw-ca/stub delegators as dev-deps — deferred to the optional e2e.)
  - [x] 6.2 Implemented `create_pathway` (synthesizes a `CertIdentity` from the `Caller`, calls
    `orch.create`) + friendly `CreatePathwayReq` → `build_create_req` with per-backend defaults;
    registered `post` on `/admin/v1/pathways`. Derived `Debug` on `AdminError`.

- [x] 7. `pathwardctl` relay subcommand (the CLI door)
  - References: Requirement 4.2, 4.3, 9.2, 9.6
  - [x] 7.1 `parse_app` (`name=uri`) unit tests: valid (single + multiple), missing `=`, empty
    name/uri rejected.
  - [x] 7.2 Added `relay create` (`--node-name`, `--role` repeatable/comma-split, `--app name=uri`
    repeatable, `--ttl-secs`) → `POST /auth/v1/relays` (prints YAML + one-time token) and `relay ls`.
  - [x] 7.3 `federation token` prints the enriched JSON response unchanged in invocation (the CLI
    prints the raw body; no code change needed).

- [x] 8. Unified command cores — migrate existing duplicated operations (`crates/adminops`)
  - Moved the business logic of every genuinely dual-exposed, duplicated operation into shared cores;
    both services' handlers are now thin adapters; copy-pasted helpers removed. Done one op at a time,
    suite green between each.
  - References: Requirement 9.1, 9.2, 9.3, 9.4, 9.5, 9.7, 9.8
  - [x] 8.1 `adminops::random_token` (single definition) + test; replaced both services' local copies
    (auth had two call sites: federation mint + login session-id).
  - [x] 8.2 `adminops::roles::{create,list,delete}` (dup→AlreadyExists, audits `role.created/deleted`
    with `actor`); rewired auth + webadmin (webadmin keeps `RoleDto` projection; auth keeps its 201/204
    + Role projection). Existing handler tests green.
  - [x] 8.3 `adminops::locks::{create,delete,list}` with TTL; converged the web door to accept
    `ttl_secs` (it previously couldn't); rewired both; core tests cover TTL + no-TTL + empty-target.
  - [x] 8.4 `adminops::audit_ops::search` (default-100); rewired both handlers.
  - [x] 8.5 `adminops::federation::{mint_token,list_remote,list_trusted,delete_remote,delete_trusted}`;
    rewired both (webadmin keeps the `online` projection + enriched mint response); folded the
    duplicated `random_token` + `DEFAULT_FED_TOKEN_TTL_SECS` into the core.
  - [~] 8.6 Pathways are **already** unified at the orchestrator core (`pw_pathways_svc::Orchestrator`):
    both doors call `orch.create/list/get/admin_terminate` directly; only DTO projection differs (an
    interface concern that stays per-adapter). No `adminops` wrapper added — it would add indirection
    without removing duplication.
  - [~] 8.7 Not applicable: `list_typed`/`put_json`/`ensure_absent` are webadmin-internal helpers and
    are not duplicated in the auth service (auth's SCIM is the separate inbound-protocol surface), so
    there is no cross-service duplication to extract.
  - [x] 8.8 Audit actor field standardized on `actor` across all cores.
  - [x] 8.9 Core parity tests in `adminops` (roles, locks, federation) assert persisted record + audit
    event kind/`actor` once at the shared core; both doors call it, and the retained per-service
    handler tests (auth: 40, webadmin: 56) lock the HTTP contracts.

- [x] 9. Frontend — Resources area and creation flows (`services/webadmin/ui`)
  - References: Requirement 1.1–1.7, 2.1–2.5, 3.1–3.4, 4.1–4.10, 5.1–5.6, 6.1–6.7
  - [x] 9.1 Add API types (`ResourceSummary`, `ConnectorAgent`, `CreateRelayResp`; extend
    `FederationToken`) in `src/lib/api/types.ts`.
  - [x] 9.2 Restructure the sidebar in `admin/+layout.svelte`: nested **Resources** group (summary +
    four children), remove the flat entries, preserve leaf/root mutual-exclusivity, expand-on-active;
    rename the SSO entry; verify desktop + mobile (`Sheet`) rendering and active highlighting.
  - [x] 9.3 `admin/resources/+page.svelte` — summary cards from `/resources/summary`, each linking to
    its child, with a per-load error state.
  - [x] 9.4 `admin/connector-agents/+page.svelte` — `DataTable` over `/connector_agents` (name,
    impersonate roles, last seen, online badge) with empty state.
  - [x] 9.5 `admin/relays/+page.svelte` — **Add Relay** dialog (node name, roles, apps repeater,
    bounded token-validity `Select`) → `POST /relays` → result dialog showing token (once, copy) and
    YAML (`<pre>`, copy + download) with the "won't be shown again" warning.
  - [x] 9.6 `admin/pathways/+page.svelte` — **Add Pathway** dialog (backend default, core spec fields,
    roles) → `POST /pathways` → toast/reload, surfacing provisioning/failure status.
  - [x] 9.7 `admin/remote-clusters/+page.svelte` — extend the mint flow into a form (leaf name,
    optional role map, bounded token-validity `Select`) → result dialog assembling the full leaf config
    (Helm `federation:` snippet + `pathwardctl federation join` invocation) from the enriched response,
    token marked secret/excluded from any persisted snippet.

- [x] 10. Rebuild embedded assets and update docs
  - References: Requirement 8.4, 8.5
  - [x] 10.1 `npm --prefix services/webadmin/ui ci && npm --prefix services/webadmin/ui run build` so
    the `embedded_assets_contain_index` contract test passes; run `npm run check`.
  - [x] 10.2 Update DESIGN docs (`services/webadmin/DESIGN.md`, `bins/pathward-server/DESIGN.md`,
    `bins/pathwardctl/DESIGN.md`, the new crate DESIGN files) + `ARCHITECTURE.md` to describe the
    Resources console, the relay-token flow, and the unified command cores. Confirm no secret enters
    any ConfigMap.

- [x] 11. Full verification
  - References: Requirement 7, 8, 9.7
  - [x] 11.1 `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`,
    `bash scripts/check-no-panic.sh` — all clean.
  - [x] 11.2 Confirm no `unwrap`/`expect`/`panic!` in any new non-test code and `forbid(unsafe_code)`
    on new crates.
  - [ ] 11.3 (Optional, manual — NOT run) bring up the kind chart; Add a Relay from the console, start
    a relay with the generated YAML + token, confirm it appears in the Relays table; mint a leaf config
    and confirm a leaf can join with it; run the same relay create via `pathwardctl relay create`.
    (Requires Docker/kind; not executed in this environment.)