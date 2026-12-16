<!-- doc: landing -->
# Get Started

This section takes you from nothing to a working, access-controlled deployment. Work through the five steps in order; each one builds on the state the previous one left behind.

- [Local evaluation](local-evaluation.md) — run the whole control plane as a single binary on one machine, with no Kubernetes. Start out if you want to see it work before deploying anything.
- [Step 1: Deploy a cluster](1-deploy-a-cluster.md) — install the standalone control plane, verify browser and native trust, and test local administrator recovery. No identity provider required.
- [Step 2: Connect a resource](2-connect-a-resource.md) — deploy a relay beside a private service and enrol it with a scoped join token.
- [Step 3: Manage access](3-manage-access.md) — write a role, then confirm one allowed request and one denied request.
- [Step 4: Set up single sign-on](4-set-up-single-sign-on.md) — add an identity provider connector, after testing the local recovery login that keeps you from being locked out.
- [Step 5: Review audit](5-review-audit.md) — read the events the earlier steps produced and confirm both the allow and the denial were recorded.

Migrating rather than starting fresh:

- [Migrate from Teleport](migrate-from-teleport.md) — inventory a cohort, configure a separate destination, prove its policy, cut over and reverse. This is not one of the five steps; it replaces steps 1 to 3 with a migration-shaped path.
