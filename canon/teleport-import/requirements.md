---
schema_version: 1
id: OKF-XFQVJWE942XV
type: requirement
---

# Requirements Document

## Problem

PathWarden's entire target market is running Teleport today. The single biggest barrier to switching is not a missing feature — it is the manual work of re-authoring an existing Teleport RBAC configuration (roles, user role-assignments, node labels) by hand. Lowering that switch cost is worth more than any one feature (internal v1.0.0 gameplan, Phase 2 #10).

This feature adds `pathwardctl import --from-teleport <file>`: it reads a Teleport resource export (the YAML/JSON that `tctl get roles/users/nodes` produces) and translates the mechanically-mappable subset into PathWarden objects. Following the compatibility analysis' guidance, it is **honest and fail-loud**: it applies what maps cleanly, and for everything it cannot map it prints exactly which field was dropped and why, so the admin has a precise to-do list rather than a silently wrong configuration.

Scope decisions (v1.0, deliberately narrow and safe):
- **Roles are the deliverable.** Teleport role rules, `max_session_ttl`, `require_session_mfa`, and single-valued label selectors map onto `pw_rbac::Role`. Roles can be **applied** via the existing admin roles API.
- **Users and nodes are reported, not applied.** A Teleport `user` export carries a role assignment and traits but no password; PathWarden identities are established via SSO or join, and a local web account needs a password the export does not contain. A Teleport `node` is a self-registered resource that acquires its labels at join. So for both, the importer emits an actionable **plan** (what to configure in SSO/bindings, which node labels exist) rather than fabricating accounts or node records.
- **Dry-run by default.** Nothing is created unless the admin passes `--apply`.

Non-goals (documented, not silently dropped): creating local user accounts from a Teleport user export; importing SAML/GitHub/OIDC connectors, provision tokens, databases, apps, or Windows desktops; two-way sync or ongoing reconciliation; importing directly from a live Teleport API (the input is an exported file).

## Requirements

### Requirement 1 — Parse a Teleport resource export

#### User Story: As an admin migrating from Teleport, I want to feed `tctl get` output straight into the importer, so that I do not reformat anything by hand.

#### Acceptance Criteria

[REQ-169] WHEN given a path (or `-` for stdin) to a Teleport export containing resources as a YAML/JSON list or a stream of `---`-separated documents THEN the importer SHALL parse every resource and dispatch each by its `kind`.
[REQ-170] IF a resource's `kind` is not one the importer handles (`role`, `user`, `node`) THEN the importer SHALL record it as skipped with its kind and name and continue processing the rest.
[REQ-171] IF the input is not valid YAML/JSON, or a resource is missing `metadata.name` THEN the importer SHALL report the error and exit non-zero without applying anything.

### Requirement 2 — Translate roles

#### User Story: As an admin, I want my Teleport roles turned into PathWarden roles, so that my access rules carry over.

#### Acceptance Criteria

[REQ-172] WHEN importing a Teleport `role` THEN the importer SHALL map `metadata.name` to the PathWarden role name.
[REQ-173] WHEN a Teleport role's `spec.allow.rules[]` or `spec.deny.rules[]` names resources and verbs that have PathWarden equivalents THEN the importer SHALL translate them into the PathWarden role's `allow`/`deny` rules, mapping the Teleport verb `update` to `write` and the wildcard verb `*` to the full supported action set.
[REQ-174] IF a rule names a resource or verb with no PathWarden equivalent THEN the importer SHALL omit only that resource/verb and record it as a skipped field, never dropping it silently.
[REQ-175] WHEN a Teleport role sets `spec.options.max_session_ttl` (e.g. `8h`, `30m`) THEN the importer SHALL translate it to the role's `session_ttl` in whole seconds.
[REQ-176] WHEN a Teleport role sets `spec.options.require_session_mfa` to true THEN the importer SHALL set the PathWarden role's `require_mfa`.
[REQ-177] WHEN a Teleport role carries label-based allow selectors (`node_labels`, `app_labels`, `kubernetes_labels`) with single-valued matchers THEN the importer SHALL translate them into label selectors on the corresponding resource rules, and SHALL record any multi-valued or glob-list selector as a skipped field.
[REQ-178] WHEN a role has been translated THEN it SHALL pass `pw_rbac::Role::validate()` before it is counted as importable.

### Requirement 3 — Report users and nodes (no account/record creation in v1.0)

#### User Story: As an admin, I want to see how my Teleport users and nodes correspond to PathWarden, so that I know what to configure in SSO and what labels my nodes will need.

#### Acceptance Criteria

[REQ-179] WHEN importing a Teleport `user` THEN the importer SHALL report the user's name and its mapped role assignments and SHALL NOT create any account.
[REQ-180] WHEN importing a Teleport `node` THEN the importer SHALL report the node's name and labels as informational and SHALL NOT create any node record.

### Requirement 4 — Dry-run by default, explicit apply for roles

#### User Story: As a cautious admin, I want to preview exactly what will change before anything is created, so that I can review the migration safely.

#### Acceptance Criteria

[REQ-181] WHEN the importer runs without `--apply` THEN it SHALL print the full translation plan (roles that would be created, users/nodes reported, and every skipped field with its reason) and SHALL make no changes.
[REQ-182] WHEN the importer runs with `--apply` THEN it SHALL create each importable role via the admin roles API and report each role's apply result, still printing the skipped-field report.
[REQ-183] IF applying one role fails (for example its name already exists) THEN the importer SHALL report that failure and continue applying the remaining roles, exiting non-zero if any apply failed.

### Requirement 5 — Honest, actionable reporting

#### User Story: As an admin, I want a precise list of what did not carry over and why, so that I have a concrete migration to-do list.

#### Acceptance Criteria

[REQ-184] WHEN the importer finishes THEN it SHALL print a summary counting roles mapped, applied, and failed, users and nodes reported, and fields skipped.
[REQ-185] WHEN a field is skipped THEN the report SHALL name the source field and the reason (unsupported resource, unsupported verb, multi-valued label selector, or unsupported option).

### Requirement 6 — Safety gates

#### User Story: As a maintainer, I want the importer held to the same quality bar as the rest of the code.

#### Acceptance Criteria

[REQ-186] WHEN this feature is built THEN it SHALL introduce no `unwrap`, `expect`, or `panic` outside `#[cfg(test)]` so that `cargo clippy --workspace --all-targets -- -D warnings` and the no-panic gate stay clean.

## Success Metrics

TODO

## Risks

TODO

## Assumptions

TODO

