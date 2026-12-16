<!-- doc: landing -->
# Identity Governance and Security

Keeping entitlements in step with the directory of record, and the security posture of the system itself.

- [Governance](governance/index.md) — workforce synchronization, application and group assignments, the typed AWS assignment workflow, and the two capabilities that are not available.
- [Security](security/index.md) — the threat model, enforced practices, identity security telemetry, supply chain and vulnerability reporting.

## Governance data is not access

An assignment observed from a provider is an input to role mapping, not a grant. Correct governance data and correct access are separate claims, and checking the first does not establish the second.

## Two capabilities are deliberately absent

[Access requests](governance/access-requests.md) — there is no request-and-approve workflow for just-in-time elevation. Elevation is a role change, with the gaps that implies for provenance and automatic expiry.

[SAML issuance](governance/saml-issuance.md) — Pathwarden consumes SAML assertions to authenticate people into itself. It does not issue them to downstream service providers, which is the opposite direction and a different capability.

Both are recorded here rather than omitted, so the absence is found during evaluation rather than after.
