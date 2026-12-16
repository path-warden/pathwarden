<!-- doc: reference -->
# SSO connector resources

The typed connector resources, by kind. These are **not** entries in the server configuration's connector list.

`schema_version` is `1`. Submit revision `0` for a new backend resource and the current revision for an update; published revisions advance on write. `logout_policy` defaults to `local_only`.

For file-owned connectors, place typed resources under the configuration's resources list with revision `0` and `env:VARIABLE_NAME` references instead of backend secret references, configured on **every replica**. Names must be unique across both lists.

## Common fields

| Field | Meaning |
|---|---|
| `schema_version` | Always `1` |
| `name` | Connector name, unique across static and managed lists |
| `revision` | Optimistic-concurrency revision |
| `enabled` | Whether the connector is active |
| `kind` | `oidc`, `github` or `saml` |
| `logout_policy` | `local_only`, `oidc_rp_initiated` or `saml_single_logout` |
| `mappings` | Claim, value and the existing local roles that match selects |

Secrets are stored as **references**, resolved at activation and redacted from summaries, diagnostics, audit records and errors.

## `kind: oidc`

`issuer`, `client_id`, `client_secret`, `redirect_uri`, `scopes`, `username_claim`, `groups_claim`, `allowed_signing_algorithms`, `required_acr`.

The issuer is pinned. `required_acr` requests and checks the returned authentication context, recording provider methods for provenance rather than establishing local multi-factor.

## `kind: github`

`client_id`, `client_secret`, `redirect_uri`, `organization_roles` (keyed on organization login), `team_roles` (keyed on `organization/team`).

`required_acr` **fails closed** here: GitHub supplies no verifiable authentication context in this flow. Only `local_only` logout is available.

## `kind: saml`

`metadata_url` or inline metadata, `issuer`, `audience`, `assertion_consumer_url`, `signing_certificates`, `binding`, `request_binding`, `signing_key_slot`, and **one** of `username_attribute` or `use_email_name_id`.

Metadata must verify against a pinned certificate. Requests are solicited only, and unsolicited assertions are rejected even when signed. `required_authn_context` lists accepted class URIs; `authn_context_comparison` defaults to `exact`.

## v2 SAML resource

The v2 shape uses `spec.issuer`, `spec.entity_descriptor_url` **or** `spec.entity_descriptor` (never both), `spec.service_provider_issuer`, `spec.audience`, `spec.acs` and `spec.attributes_to_roles`, with destination settings under `spec.pathwarden` including `stable_subject_attribute` and `trait_allowlist`.

[Stage a v2 SAML resource](../../zero-trust-access/sso/saml.md#stage-a-v2-saml-resource) has the field-by-field contract.

## Related

- [Single sign-on](../../zero-trust-access/sso/index.md) — the rules common to every connector.
- [Generic OIDC](../../zero-trust-access/sso/oidc.md), [GitHub OAuth](../../zero-trust-access/sso/github.md), [SAML 2.0](../../zero-trust-access/sso/saml.md).
- [pathwardctl reference](../cli/pathwardctl.md) — the revision-gated `sso` commands.
