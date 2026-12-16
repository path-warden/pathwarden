---
schema_version: 1
id: OKF-7WFE4W4DQX47
type: requirement
---

# Cross-provider SSO parity requirements

## Problem

The [source comparison](../../docs/reference/teleport-compatibility/sso-provider-parity.md) found that successful sign-in does not establish equivalent resource access, session lifetime, directory membership, or safe operator cutover. The baseline is the Pathwarden and Teleport commits in that comparison, not every product carrying the Teleport name. Parity means equivalent observable outcomes under a documented provider, edition, version and policy, not identical CLI spelling or default trust.

Preserve the existing [SSO requirements](../../canon/sso-and-client-resilience/requirements.md) (`OKF-KH91573Y4CQB`), [Okta requirements](../../canon/okta-operator-parity/requirements.md) (`OKF-JS464GKZ8ZF9`), and [hardening requirements](../../canon/immediate-security-and-resilience-hardening/requirements.md) (`OKF-765QEJJMF2T2`). This scope extends those efforts; it does not silently change their rules on unsolicited assertions, upstream writes, local recovery or secret handling.

## Requirements

- [REQ-001] A verified identity MUST retain explicitly released traits through web, CLI, renewal and protected resource authorization. Distinguish immutable issuer-scoped subject from username/display name. Do not implicitly merge accounts across connectors or with a local administrator. Email identity needs explicit verification semantics; GitHub renames MUST preserve the stable upstream ID. Ordered, bounded Login Rules and role substitutions MUST NOT create arbitrary roles or replace protected local traits. A candidate MUST explain both a role match and a trait-dependent authorization difference without leaking claims.
- [REQ-002] Login transaction, device delivery, upstream authority and local session/certificate expiry MUST be separate. An expired or used transaction cannot authenticate. A successfully authenticated subject MAY receive the lifetime its source and current policy authorize, not the remainder of the callback window. No renewal or child credential may extend past a real authority cap or survive a current denial. Existing issued credentials MUST NOT be lengthened by an upgrade.
- [REQ-003] GitHub.com and GHES MUST resolve configured organization/team membership across pages; Entra OIDC and SAML MUST resolve group overage via the registered tenant/Graph cloud; Google Workspace MUST support explicit transitive and documented direct-only directory modes. Incomplete or stale required membership cannot authorize access. Restrict network destinations, credentials, result cardinality and latency per enrollment; never treat a token-supplied URL as network authority.
- [REQ-004] Generic OIDC MUST cover Basic/POST, exact registered callback selection, prompt/max age, approved ACR, signed request objects and subject-checked optional claim enrichment as needed by documented profiles. Preserve S256, nonce and issuer/key checks. SAML MUST support POST and Redirect requests, trusted embedded or fetched descriptors, verified key rollover, signed logout, and documented compatibility profiles. Keep correlated browser release; dashboard launch MAY start a solicited flow. A new unsolicited assertion policy would require separate authority and is not silently enabled for parity.
- [REQ-005] Every inbound connector MUST support draft, full callback test without usable credentials, redacted explanation, revision-fenced publication, named/default selection, identifier routing, disable and rollback. The same backend contract MUST serve CLI, web, Terraform and Kubernetes reconciliation without exposing secrets or bypassing candidate proof. Preserve source ownership, diagnostic-only static checks, local break-glass, credential rotation, per-provider health and mandatory static/backend ownership conflict failures.
- [REQ-006] Reusable OIDC and SAML action-bound step-up MUST support protected resource operations and sensitive admin actions without converting ordinary login claims into general MFA. Distinguish local WebAuthn from delegated MFA. Browser signout, local revoke, upstream logout, CLI cleanup, cert expiration and workforce denial MUST have separately testable outcomes. Cross-machine CLI enrollment, single-command headless approval and desktop approval MUST NOT be conflated. Support client-held keys for new CLI flows.
- [REQ-007] Each advertised provider/profile MUST have versioned setup, negative cases and effective-access evidence from the actual client and resource. Separate live qualification from offline conformance. Run existing Okta tenant variants only in an authorized isolated non-production org, A04 locally. Cover GitLab, Keycloak, OneLogin, AD FS, JumpCloud, Ping and NetIQ by recipe or vendor adaptation; report unsupported combinations, including MFA dialects, rather than implying qualification.
- [REQ-008] Migration MUST inventory connector, roles, traits, Login Rules, routing, session limits, assurance and governance, generate secret-free candidates, flag unsupported translations and prevent automatic activation. Require two-replica, persisted-state and rollback evidence, operator observability, and access comparisons for allowed and denied users, not just successful redirects.
- [REQ-009] Advanced workforce and outbound identity capabilities MUST be separately released: generic SCIM/OAuth to governed lists including SailPoint; Entra workforce sync; AWS Identity Center assignment lifecycle; downstream SAML IdP/SP registration; tenant-wide identity telemetry. Each needs its own authority, isolation, offboarding and real-system acceptance. Preserve explicit Okta per-edge write consent: do not adopt Teleport's more expansive ownership policy as an implicit migration default. Distinguish cloud-specific OIDC issuance from a general interactive OIDC IdP. Do not require a proprietary Duo module.

## Success Metrics

TODO

## Risks

TODO

## Assumptions

TODO

## Related Requirements

- OKF-765QEJJMF2T2
- OKF-JS464GKZ8ZF9
- OKF-KH91573Y4CQB

