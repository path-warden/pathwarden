<!-- doc: guide -->
# Step 4: Set up single sign-on

Add an identity provider connector so people sign in with the directory your organization already uses, and map their groups to the role from the previous step.

This follows [Manage access](3-manage-access.md).

> [!IMPORTANT]
> Keep a local recovery login, and test that it works, before you make any connector the default. A connector that is the default and also broken locks every administrator out of the cluster, including you.

## How it works

A connector describes one identity provider. Authentication establishes who the person is; the connector's role mapping decides which role that establishes, and the role decides what they can reach. The two decisions stay separate.

Candidates are versioned, and every mutating command is revision-gated. `pathwardctl sso` drafts, tests, publishes and rolls back a candidate without touching connectors that are owned by a configuration file, so you can stage a change and reverse it without editing the running configuration in place.

The revision gates are not ceremony. Each command takes `--expected-revision`, the revision you believe is current, and refuses if the real one differs. That makes a concurrent change by another operator fail loudly instead of silently overwriting yours. Read the current revisions with `sso status` before each command rather than assuming them; the numbers below are illustrative.

Traits are released through an explicit allowlist. A role mapping does not release arbitrary claims, and a selector that depends on an unlisted claim will not match. If a role granted access in step 3 using a trait, that trait has to be allowlisted on this connector too.

Recovery is deliberately independent. The local connector does not depend on the identity provider, which is why it remains the way back in when the provider, the network between you and it, or the connector configuration itself is broken.

## Prerequisites

- A cluster with a working local administrator login from [Deploy a cluster](1-deploy-a-cluster.md), and the role from [Manage access](3-manage-access.md).
- An administrator credential, with `PATHWARDCTL_PROXY_ADDR`, `PATHWARDCTL_CERT`, `PATHWARDCTL_KEY` and `PATHWARDCTL_TRUST` set.
- Administrative access to the identity provider, enough to register an application and read its metadata.
- Two test accounts in the provider: one in the group you intend to grant, one in no granted group at all.

For SAML, Pathwarden requires pinned signed metadata and solicited HTTP-POST responses. Unsigned metadata is not accepted. [Okta SAML worksheet](../zero-trust-access/sso/okta-saml.md) collects the values you need before you start.

## Step 1 Test the local recovery login first

Before adding anything, confirm the way back in actually works. Use a separate profile directory so this test does not disturb your working credential:

```sh
HOME=./recovery-check pathward --proxy-addr access.example.test:443 --cluster pathwarden login --browser --auth local --ca native-ca.pem
```

Then confirm the recovered profile can perform a protected operation:

```sh
PATHWARDCTL_CERT=./recovery-check/.pathward/keys/pathwarden/tls-cert.pem pathwardctl role ls
```

A successful protected call is the only acceptable result. Do not continue on the assumption that local login works because it worked during installation; the point of this step is to check it now, with the password you have actually stored.

## Step 2 Draft the connector

Draft a candidate rather than editing a live connector. The connector is named `workforce` throughout; `--expected-revision 0` asserts that no revision exists yet:

```sh
pathwardctl sso draft --expected-revision 0 --file connector.json workforce
pathwardctl sso status workforce
```

`sso status` reports the current revision, the candidate revision and the default pointer revision. Every later command needs those numbers, so read them here rather than guessing. The revisions below are illustrative.

Put the provider's issuer, client registration and the pinned signed metadata in the draft. List every claim the roles need in the trait allowlist. A claim you do not list is not released, whatever the role mapping says.

Map the provider's groups to the role you created in step 3. A person in no mapped group maps to no role and reaches nothing, which is the behaviour you want for the second test account.

For a SAML connector, print the service-provider metadata for this exact candidate and register it with the provider:

```sh
pathwardctl sso metadata --expected-revision 1 --candidate-revision 1 workforce
```

## Step 3 Test the candidate before publishing

`sso test` prints a one-use browser handoff. Open it and sign in as the same operator, so the callback completes against the candidate while the current configuration keeps serving:

```sh
pathwardctl sso test --expected-revision 1 --candidate-revision 1 --web-url https://access.example.test workforce
```

Sign in with both test accounts. Check that the granted account receives the expected role and that its traits arrive, and that the ungranted account authenticates but receives no role.

The test must be completed by the operator who publishes. `publish` can require exactly that with `--tested-by`, which refuses a candidate whose browser test was not completed by the named operator.

## Step 4 Publish the candidate

Publish only after both test accounts behaved correctly:

```sh
pathwardctl sso publish --expected-revision 1 --candidate-revision 1 --tested-by admin workforce
```

Publishing activates the connector. It does **not** make it the default, because `--make-default` was not given. People can now sign in through it by naming it, while local login continues to work exactly as before.

## Step 5 Make it the default, last

Only after the connector has worked for real sign-ins, and after step 1 passed, promote it. Replacing an existing default also requires `--expected-pointer-revision`, which `sso status` reports:

```sh
pathwardctl sso publish --expected-revision 2 --candidate-revision 1 --make-default --expected-pointer-revision 1 workforce
```

The default is set in the same transaction as activation, so the promotion either takes effect completely or not at all.

Keep the local recovery password where you can reach it without the identity provider, and keep the recovery profile from step 1. Do not make a connector the default in the same change that creates it: publish, use it, then promote it.

## Verify

Both results must come from the identity provider path, with the same connector, so that only the group mapping differs.

### Allowed

Sign in as the test account in the granted group, then perform the operation the role permits:

```sh
pathwardctl role ls
```

The command succeeds and the account holds the expected role. Check the released traits as well: a role that matched by accident, through an empty selector rather than the intended trait, will also succeed.

### Denied

Sign in as the test account in no granted group and attempt the same operation:

```sh
pathwardctl role ls
```

Authentication succeeds and the operation is refused, because an unmatched claim maps to no role. The distinction matters: a failure to authenticate would mean the connector is misconfigured, whereas authenticating and then being refused is the access decision working.

## Roll back

Roll the candidate back to the previously published version:

```sh
pathwardctl sso rollback --expected-revision 3 --candidate-revision 1 workforce
```

If the connector is already the default and sign-in is broken, use the local recovery profile from step 1, then disable the connector:

```sh
pathwardctl sso disable --expected-revision 3 workforce
```

Rolling back does not revoke certificates already issued through the connector. Apply a lock to end those sessions immediately.

## Troubleshooting

**Every administrator is locked out.** Use the local recovery profile from step 1 and disable the connector. This is the situation step 1 exists to make survivable.

**Sign-in succeeds but the person has no access.** Their group is not mapped, or the claim the mapping reads is not in the trait allowlist. Check the allowlist first; it is the more common cause.

**A role that worked in step 3 denies through SSO.** Its selector depends on a trait that the connector is not releasing. Add the claim to the allowlist and test again.

**SAML metadata is rejected.** Pathwarden requires signed metadata, pinned. An unsigned document is refused by design. Confirm the signer and re-pin it rather than disabling validation.

**Responses are rejected after a provider-side change.** Key rotation at the provider invalidates the pinned metadata. Re-pin the signed metadata and republish the candidate.

## Next steps

- [Review audit](5-review-audit.md) confirms the allow and the denial above were recorded.
- [Single sign-on](../zero-trust-access/sso/index.md) covers each provider in detail.
- [Okta](../zero-trust-access/sso/okta.md) covers Okta operations, including workforce synchronization and key rotation.
