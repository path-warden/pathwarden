<!-- doc: status -->
# SAML issuance

> **Status:** Not available

Pathwarden does not act as a SAML identity provider. It cannot issue SAML assertions to downstream service providers.

This is the opposite direction from [SAML 2.0](../../zero-trust-access/sso/saml.md), which is fully supported. That page covers Pathwarden **consuming** assertions from a provider to authenticate people. Issuing assertions so other applications can authenticate against Pathwarden is a different capability, and it does not exist.

The distinction is easy to miss because both are called "SAML". Direction is what separates them.

## What is not available

- Acting as a SAML identity provider or asserting party.
- Issuing assertions to a downstream service provider.
- Publishing identity-provider metadata for other applications to consume.
- Single logout initiated by Pathwarden towards a downstream service provider.
- Any downstream issuance, which includes the related requirement sometimes grouped with device posture: a successful sign-in to Pathwarden does not prove either behaviour.

## What is available instead

**Consuming SAML** to authenticate people into Pathwarden, with pinned signed metadata and solicited responses only. See [SAML 2.0](../../zero-trust-access/sso/saml.md) and the [Okta Custom SAML worksheet](../../zero-trust-access/sso/okta-saml.md).

**Application JWTs** for HTTP upstreams. When a relay bridges an `http://` application, it injects a per-request JWT so the upstream can identify the caller without speaking any Pathwarden protocol. That covers the common case of "my application needs to know who is calling it" without Pathwarden being an identity provider. See [HTTP applications](../../zero-trust-access/enroll-resources/applications.md).

**Workload credentials** for machine-to-machine authentication, as X.509 or JWT. See [X.509 and JWT credentials](../../workload-identity/x509-and-jwt-credentials.md).

## If you need Pathwarden to be an identity provider

It cannot be one. Keep your existing identity provider in that role: Pathwarden sits in front of resources and authenticates people **into** itself, rather than replacing the directory that authenticates them everywhere else.

A deployment that needs downstream SAML issuance should preserve that requirement against its current provider rather than planning to move it.

## Related

- [SAML 2.0](../../zero-trust-access/sso/saml.md) — consuming assertions, which is supported.
- [HTTP applications](../../zero-trust-access/enroll-resources/applications.md) — per-request JWT injection for upstreams.
- [Capability status](../../introduction/capability-status.md) — the full capability list.
