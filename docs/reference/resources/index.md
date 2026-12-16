<!-- doc: landing -->
# Resource reference

The schemas of the resources operators author, as distinct from the configuration a component reads at startup.

- [Role resource](role.md) — grants, denies, selectors, and the expressions that are deliberately not accepted.
- [SSO connector resources](sso-connectors.md) — the typed connector shapes for OIDC, GitHub and SAML, including the v2 SAML resource.
- [Workload identity resources](workload-identity.md) — identity definitions, the issuance request, bot records and the trust bundle.

## Resources are revision-gated

Each of these carries a revision, and mutating operations take the revision you believe is current and refuse when the real one differs. That makes a concurrent change by another operator fail loudly instead of silently overwriting yours.

Read the current revision before each change rather than assuming it. On a conflict, fetch the current resource and review it; do not retry a stale edit with the old revision.

## Unsupported fields fail

None of these schemas ignores a field it does not recognize. An unsupported expression, an unknown action or a field from another access system is refused rather than dropped.

That is what stops a resource from silently granting more than it appears to, and it is why an export from another system is not a valid input anywhere here.

## Related

- [Configuration reference](../config/index.md) — the environment variables a component reads, generated from the source.
- [CLI reference](../cli/index.md) — the generated commands that manage these resources.
- [Audit event reference](../audit-event-reference.md) — the events their lifecycle produces.
