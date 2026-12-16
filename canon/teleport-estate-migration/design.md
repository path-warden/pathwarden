---
schema_version: 1
id: OKF-P6WZ25ET9J4Z
type: design
---

# Teleport-style configuration for a fresh Pathwarden installation

## Context

Follow [approved migration requirements](requirements.md), [inbound SSO design](../cross-provider-sso-parity/design.md) `OKF-EW26SKVTQ9SD`, and [relay ownership](../../canon/external-relay-config/design.md) `OKF-3QY5N5RBE80Z`. Pathwarden does not serve Teleport's wire protocols merely because both products use Helm, TLS or SAML. The baseline and field-level differences are in a private migration assessment kept outside this repository.

## User Need

A Teleport operator starts from an empty namespace and a text editor. They should recognize the service sections, resource envelope, chart names, values hierarchy, IdP registration steps and deployment order. No source cluster or migration software is involved.

## Design

**D1 — One directly authored config per concern (REQ-001,003,006).** Publish three examples: `pathwarden.yaml` (versioned instance, `auth_service` and `proxy_service` sections), `agent.yaml` (instance/join settings and `app_service.apps[]`), and `resources/okta-saml.yaml` (a cluster resource). Make these first-class inputs of the binary or administration command, not source files for a generator. Use the service keys only where effective; reject disabling or separately scaling one half of the combined server when unsupported. Dispatch explicitly by document version into existing typed settings; use one validator and one runtime model, reject unknown fields and mixed shapes. Keep the documented earlier schema readable by version. Preserve config/environment/persisted-policy precedence and show the effective owner for every setting.

**D2 — First-class SAML document (REQ-002,003,007).** Accept the manually authored `kind: saml`, `version: v2`, `metadata.name`, `spec` envelope at the resource-file boundary for staged operations. Familiar keys: `acs`, `audience`, `service_provider_issuer`, `entity_descriptor` or `entity_descriptor_url`, `attributes_to_roles[].{name,value,roles}`. Model IdP issuer and SP entity ID separately from audience throughout request construction, metadata and verification; reject a combination until those semantics are supported. Clearly namespace Pathwarden-only signer pin/secret-reference and stable-subject settings. No inline private key, automatic signer trust, raw policy downgrade, extra ACS alias or unsolicited response. Use existing candidate test/publish/default fencing; static and managed ownership of the same connector are mutually exclusive. Pair the YAML with exact Okta custom-app fields, new URLs, a SP-initiated tile and a dry-run/test workflow that does not publish. No new auth engine.

**D3 — Helm releases by operational owner (REQ-004,005).** Keep the integration chart. Ship separate production-facing `pathwarden-cluster` (combined Auth/Proxy) and `pathwarden-kube-agent` (app-serving role first). The values files themselves use familiar chart keys such as `clusterName`, `chartMode`, `service.type`, `roles`, `proxyAddr`, and `joinParams.method` for supported cases. No alternative aliases for the same setting within a chart. Publish paired `values.yaml` examples, `values.schema.json`, templates and limitations for each. The operator writes the immutable app-service ConfigMap; the agent chart takes `relay.config.existingConfigMap` and `key`, never a competing `apps` list. Use `proxyAddr` as the advertised/validated endpoint of enrollment, with an explicit consistency check against the owner-supplied relay file rather than two different effective endpoints. Document standalone machine identity and the scoped SSO controller separately from the app agent, and gate any proposed independent packaging on real operations.

**D4 — Trust, enrollment and availability (REQ-004,005,007).** Publish independent CA-only trust, referenced credentials and durable per-agent identity, scoped join procedures, a reviewed L4/TLS topology and readiness that proves service availability. Single-instance persistent storage first; PostgreSQL and explicit multi-instance mode for HA. Do not scale until cross-replica relay routing, safe recovery of recording writers and revocation are demonstrated. Distinguish ingress TLS, internal CA and recovery anchor. A delegated attestation profile is supported only when both client and server validate it end to end. Do not translate provider storage names to lookalike backends.

**D5 — Other configuration differences (REQ-001,003,006,007).** Publish worked pairs for roles/labels/OS logins, client profiles, joins, resource declarations, federation maps and anchors, audit and retention, governance hooks and controller ownership. For each, specify a supported configuration and real allow/deny or recovery test, or show the exact unsupported key/behavior and prerequisite engineering. Do not add cosmetic values for unavailable data paths. Unimplemented protocols or hardware custody need independent approval before being advertised. No importer change, inventory service, session transfer or data conversion.

**D6 — Two independent trust domains (REQ-005,006,007).** Distinct DNS names, IdP registrations, signing/sealing keys, trust stores and backups. Keep source default, source locks and replay tooling intact throughout pilot. Test local recovery, then move only approved cohorts. On reversal first stop destination grants, revoke and verify teardown, then restore routing/assignments without deleting old audit history. Retirement requires no residual consumers of source credentials and a legal-retention owner.

## Constraints

No migration utility, source credentials or Teleport installation is required. No unsolicited SAML, inline key material, chart-authored relay configuration, shared admin credentials or implied support for unsupported protocols. Preserve the approved SSO and external relay contracts.

## Rationale

Changing the supported authoring boundary removes recurring operator friction without changing who authenticates a response, owns a published revision or owns the relay file.

## Alternatives

A converter was explicitly rejected: it leaves the operator learning the same different destination configuration on day two. Blindly accepting all Teleport keys was rejected because ignored service flags and denies can look like active controls.

## Accessibility

Provide copyable text files, terminal-only install/test steps, and errors identifying the file, YAML path and supported alternative without printing secrets.

## Style Guidance

Use the pinned Teleport spelling when the semantics match. Mark destination-only fields and group them separately. Put source and destination examples side by side, with one canonical target form per version.

## Open Questions

Edition-specific Okta behavior and secondary workload support remain qualification questions, not reasons to weaken validation. Publish the tested versions and exclusions with each release.

## Related Requirements

- OKF-1Y83CWJ57YDJ

