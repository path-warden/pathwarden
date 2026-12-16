<!-- doc: landing -->
# Governance

Keeping workforce accounts, group assignments and entitlements in step with the directory of record.

- [Workforce sync and SCIM](workforce-sync-and-scim.md) — scheduled pull, inbound SCIM, and why push alone can miss a suspension.
- [Apps and group assignments](apps-and-groups.md) — reading assignments, and the optional write-back that needs its own consent.
- [AWS assignment workflow](aws-assignment-workflow.md) — the typed workflow with separate requester, reviewer and consenter.
- [Access requests](access-requests.md) — generic just-in-time elevation is not available; the alternative and its gaps.
- [SAML issuance](saml-issuance.md) — Pathwarden is not a SAML identity provider.

## Reading is not writing

Every page here separates observing the directory from changing it, and each direction has its own credential. A deployment doing governance reporting needs only the reader, so compromising the integration cannot alter upstream state.

Write-back and the AWS workflow's writer credential are the exceptions, and both are off until deliberately enabled with recorded consent from whoever owns the upstream directory.

## Observations are inputs, not grants

An assignment observed from the provider is an input to role mapping. It is not access by itself: an observed assignment that maps to no local role grants nothing, exactly as an unmapped group does.

The corollary is that governance data being correct does not mean access is correct. Check the role mapping and the connector's trait allowlist too.

## Denials are durable

A denial recorded from provider evidence does not clear because a later push says the account is active. Reactivation is an explicit operation requiring fresh provider evidence and the denial generation, which is what stops a directory hiccup from silently restoring access.
