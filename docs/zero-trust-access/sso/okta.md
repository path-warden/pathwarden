<!-- doc: guide capability -->
# Okta operations

> **Status:** Qualified offline · [Evidence](../../reference/evidence/okta-offline-acceptance.md)

This is the operator runbook for an Okta workforce integration. Commands below are the
`pathwardctl okta` commands; substitute the current tenant (`T`), integration (`I`),
proxy URL, and revision (`N`) returned by `status`. Every mutating command is revision
fenced. Keep an independently tested local administrator login throughout.

For **inbound login only**, use the [Okta Custom SAML worksheet](okta-saml.md).
It uses `pathwardctl sso`; no Okta lifecycle integration or directory-write credential is required.

## How it works

An Okta integration is enrolled **disabled**, staged as a candidate, tested, published, and only then selected as the default. Every mutating command is revision fenced: it takes the revision you believe is current and refuses when the real one differs, so a concurrent change fails loudly rather than overwriting yours.

Publication rechecks role policy and provider material. If either changed since the test, it must be tested again — retrying with a newer revision number alone does not satisfy it.

Publication does **not** by itself select a default. Activation and default selection are separate decisions, and that separation is what makes the cutover reversible.

Every operation here is independently recoverable. Recovery does not require a management API, and it does not require a successful login through the connector that is unavailable.

For **inbound login only**, no Okta lifecycle integration or directory-write credential is needed; use the [Okta Custom SAML worksheet](okta-saml.md) instead.

## Prerequisites

- An administrator credential with the four `PATHWARDCTL_*` values set.
- An independently tested local administrator login, in a separate browser profile, available throughout. See [Logout and recovery](logout-and-recovery.md).
- The tenant and integration names, and the current revisions from `status`. Never assume revision numbers.
- The local roles you intend to map onto, already created.
- Two test identities: one assigned and mapped, one assigned but unmapped.

## Step 1 Enrol a disabled integration

Enrol the integration in its disabled state and stage a managed draft without changing login. Enrolling never activates anything and never takes over a configuration-owned connector name.

The detailed procedure is in [Safe enrollment, test, cutover, and rollback](#safe-enrollment-test-cutover-and-rollback) below.

## Step 2 Test the candidate

Test the exact candidate revision, completing the browser handoff as the operator who will publish. A passing diagnostic is not a login: it skips the callback, token exchange, token validation, username extraction and role mapping.

Sign in with both test identities during this step.

## Step 3 Publish and select the default

Publish the exact candidate revision that passed, then select it as the default as a separate operation. Keep the named-connector login working first, and verify the identity before changing the default.

## Cut over and recover

Before changing the default, sign in through `/web/login` with an independent local administrator in a separate browser profile, and keep that credential available throughout.

1. **Refresh status and publish the tested revision.** Publication rechecks role policy and provider material; if either changed, test again rather than retrying with a newer revision number. Publication does not select a default.
2. **Try the named connector first.** Log in with `pathward login --browser --auth <name>` and verify the identity with `pathward whoami` before selecting the default. Configuration-owned connectors keep their existing names; managed drafts do not take them over.
3. **Select the published connector as default.** If a default already exists, also pass its opaque expected pointer revision from `status`. Do not substitute the candidate or active revision for the pointer token.
4. **Recover with the operation that matches the failure.** A rollback restores an earlier published candidate. Clearing the default restores the chooser **without contacting the provider**. After either, check status and start a **new** login; do not reuse a browser or device transaction from before the recovery.

The `candidate` runner lane is a browser-only fixture check that includes live managed login and rollback. The `operator` lane also exercises native CLI publication, device selection and clearing the default, without a tenant:

```sh
cargo build --locked -p pathward -p pathwardctl
bash scripts/run-okta-integration.sh prestage "$server_image"
bash scripts/run-okta-integration.sh operator "$server_image" target/debug/pathward target/debug/pathwardctl
```

Run one offline lane per checkout, and let a previous run's cleanup finish before starting another. If an invocation reports an existing Compose project, check nobody is using the named fixture. To preserve a disposable PostgreSQL tmpfs, pause the project with its owner's approval, run the isolated lane, then unpause it; stopping the database loses tmpfs data. The runner never removes another project.

For the differences from Teleport's SAML preset, the pre-publication test and optional Okta governance integration, see [SSO provider parity](../../reference/teleport-compatibility/sso-provider-parity.md).

## Fixture versus Okta

The repository's integration checks use disposable loopback HTTPS providers, local
storage, and disposable registrations. They do not contact, qualify, or provide
production evidence for an Okta tenant. Run the relevant offline acceptance checks:

```bash
bash scripts/run-okta-integration.sh acceptance IMAGE PATHWARD PATHWARDCTL
```

The aggregate acceptance command runs the offline operator, issuer, SAML, workforce,
SCIM, scheduler, faults, governance, writes, and drain lanes. `IMAGE` and both CLI
arguments are local artifacts. See [run evidence and tested versions](../../reference/evidence/okta-offline-acceptance.md).

Individual lanes:
```bash
bash scripts/run-okta-integration.sh scim-profile
bash scripts/run-okta-integration.sh scheduled
bash scripts/run-okta-integration.sh faults
bash scripts/run-okta-integration.sh governance
bash scripts/run-okta-integration.sh writes
bash scripts/run-okta-integration.sh drain
```

The fixture's Keycloak/emulator and loopback provider model the repository's test
protocol and selected responses, not Okta itself. They do not establish Okta API
permission scopes, app/group assignment delivery, provider retry or rate-limit behavior,
or tenant policy. Confirm those separately in a dedicated, authorized non-production Okta organization.

`scim-profile` checks discovery, Users, Group Push, bearer rotation, and deactivation;
`faults` exercises synthetic suspension and write-fault handling; `governance` checks
catalog/rules; `writes` and `drain` use local fixtures. No fixture result is a tenant
qualification or a polling-SLA promise.

## Safe enrollment, test, cutover, and rollback

1. Enroll a **new disabled** integration with the immutable Okta organization ID,
   canonical HTTPS origin, and workforce app ID:

   ```bash
   pathwardctl okta enroll --tenant T --integration I \
     --org-id ORG_ID --org-origin https://OKTA_ORIGIN \
     --workforce-app-id APP_ID
   ```

   Enrollment creates the initial accepted revision. It is the one setup operation that
   does not take `--expected-revision`; all later edits, tests, publication, default
   changes, and lifecycle actions must use the revision returned by `status` (and the
   pointer revision where requested). Keep login and provisioning bound to the same org
   and workforce app. Use Okta's immutable user ID for SCIM `externalId` and the
   verified login `uid`; never use email, login alias, or an editable profile field.
   Candidate files must not contain bearer tokens or private keys. Credential
   references such as `env:SAML_SIGNING_CERT` are intentional and may remain in a
   candidate when the connector schema requires them; the referenced secret stays in
   deployment configuration.
2. Create an inactive candidate, then inspect `status` for its revision. Before first
   publication, enable workforce login; add `--pull` to also enable private pull:
   ```bash
   pathwardctl okta workforce --tenant T --integration I \
     --expected-revision <N>
   pathwardctl okta draft --tenant T --integration I \
     --expected-revision <N> --file candidate.json
   pathwardctl okta test --tenant T --integration I \
     --web-url https://PROXY --expected-revision <N> --candidate-revision <CANDIDATE>
   ```
   `test` returns a browser handoff for a real candidate test bound to the actor and
   revision. Complete that browser flow and retain its result; a draft is not proof.
   When publish step-up is configured, direct CLI publication is deliberately denied:
   publish through the tested browser handoff (or configure the required trusted
   step-up connector), rather than retrying the CLI as a bypass. Without step-up, the
   revision-fenced CLI command below is the publication path. Publish only a tested
   candidate.
   ```bash
   pathwardctl okta publish --tenant T --integration I \
     --expected-revision <N> --candidate-revision <CANDIDATE>
   ```
   Verify login, identity binding, denial behavior, and recovery before changing the
   cluster default. Existing login-only sessions use a different identity namespace;
   they cannot be converted in place by adding workforce pull.
3. Make the active revision the default only after verification. The pointer has its
   own fence; `--clear` also requires the current pointer revision:
   ```bash
   pathwardctl okta default --tenant T --integration I \
     --expected-revision <N> --expected-pointer-revision <P>
   pathwardctl okta default --tenant T --integration I --clear \
     --expected-revision <N> --expected-pointer-revision <P>
   ```
   To recover a bad active revision, select a previously tested active revision:
   ```bash
   pathwardctl okta rollback --tenant T --integration I \
     --expected-revision <N> --candidate-revision <TESTED_REVISION>
   ```
   Rollback changes the connector revision; it does not restore revoked identities or
   authorize old credentials. If a command response is lost, retry with the same
   operation identity where supported (`--operation-id`), not a new guessed operation.
4. The cluster default must be cleared or replaced with a tested recovery integration
   before pausing this integration. Do not leave a paused integration selected as the
   login default.

## Drain, disable, recovery, and re-enrollment

Keep administrator, reader, and writer access until the drain is independently confirmed.
Before pausing, clear this integration as the cluster default or replace it with a
tested recovery integration, using the current pointer revision:

```bash
pathwardctl okta default --tenant T --integration I --clear \
  --expected-revision <N> --expected-pointer-revision <P>
pathwardctl okta lifecycle --tenant T --integration I status \
  --expected-revision <N> --details
pathwardctl okta lifecycle --tenant T --integration I pause --expected-revision <N>
```

Pause fences ordinary work but does not cancel an already-delivered provider request.
Drain each exact delegated edge; drain is revoke-only and a DELETE/lost response is not
confirmation:

```bash
pathwardctl okta lifecycle --tenant T --integration I drain \
  --expected-revision <N> --kind app --id APP_ID --upstream-id USER_ID
```

Repeat with independent readback until `pending` is zero. Inherited or unrelated manual
membership is not ours to revoke; missing writer/readback leaves the obligation pending.
If `nested_references` remains, review it and, with both cleanup and rule authority, run
`resolve-references --expected-policy-version V`; then disable:

```bash
pathwardctl okta lifecycle --tenant T --integration I disable --expected-revision <N>
```

Disable removes the owned active binding, not upstream users/apps/groups or independent
lists. Keep the receipt-backed tombstone. A zero remote backlog is not proof that serving
processes acknowledged local cutoff. Restore the revocation monitor or physical fence if
needed before removing keys or revoking provider credentials.

If credentials disappear, leave the integration paused. Restore a registration for the
same org, app, and credential references, then retry the exact drain; never edit journals
or force success. To reuse the integration ID, use the original immutable org ID,
canonical origin, and workforce app ID:

```bash
pathwardctl okta lifecycle --tenant T --integration I reenroll \
  --expected-revision <N> --org-id ORG_ID \
  --org-origin https://OKTA_ORIGIN --workforce-app-id APP_ID
```

Re-enrollment creates an unpublished generation. Re-prove and test a new candidate,
explicitly configure workforce access, and publish/default it as above. Old previews,
decisions, and writer consents do not authorize the new generation.

## Connector key and pin rotation

The registry is the only live-provider writer. Rotate a signing key or metadata pin with
overlap: publish the new material, keep the old verification material valid until every replica
reports a successful verification, then remove the old material in a second revision. Use the
authenticated `GET /auth/v1/sso/health` response to confirm each connector's `available` state,
`last_success_unix`, `failed_stage`, and `material_drift`; stage counters and latencies contain
no user identifiers. A failed refresh never restores a stale provider.

Before expiry, alert on the reported `pin_expires_at_unix` or `key_expires_at_unix`. If a
rotation fails, disable the connector through its normal revision-fenced lifecycle operation,
preserve the audit receipt, and re-test the replacement candidate before re-enabling it.

## Governance and telemetry moved

Workforce synchronization, application and group assignments, assignment write-back and identity security telemetry are governance concerns rather than login concerns, and now live in their own section:

- [Workforce sync and SCIM](../../identity-governance-and-security/governance/workforce-sync-and-scim.md)
- [Apps and group assignments](../../identity-governance-and-security/governance/apps-and-groups.md)
- [Identity security telemetry](../../identity-governance-and-security/security/identity-security-telemetry.md)

This page keeps the login lanes, the cutover and recovery procedure, connector key and pin rotation, and drain, disable, recovery and re-enrolment.

## Verify

### Allowed

Sign in as the assigned and mapped identity through the named connector, then perform the operation its role permits:

```sh
pathwardctl role ls
```

It succeeds with exactly the reviewed role. Verify the principal was derived from connector, issuer and verified subject rather than from email equality, and confirm `pathward whoami` reports the expected identity before any default is changed.

### Denied

Two denials, and they are different failures that must both be seen:

1. An **unassigned** identity is rejected **by Okta**, before reaching Pathwarden.
2. An **assigned but unmapped** identity authenticates and is then rejected **by Pathwarden**, because an unmatched claim maps to no role.

A fixture or offline result is not live tenant qualification. Record tenant evidence separately against the [operator record](../../reference/evidence/fresh-install-saml.md#operator-record--blank-until-observed).

## Roll back

Use the operation that matches the failure rather than the most drastic one:

- **Rollback** restores an earlier published candidate, fenced on the current revision.
- **Clearing the default** restores the connector chooser without contacting the provider, and needs the opaque expected pointer revision from `status`.
- **Disable** withdraws the integration entirely.

After any of these, check status and start a **new** login. Do not reuse a browser or device transaction from before the recovery. None of them revokes certificates already issued; apply a [lock](../access-controls/locks.md) for that.

## Troubleshooting

**Publication is refused after a passing test.** Role policy or provider material changed since the test. Test again; a newer revision number alone does not satisfy the recheck.

**A pointer revision is rejected.** The expected pointer revision is an opaque token from `status`. The candidate and active revisions are not substitutes for it.

**Login fails through the new connector but the named login worked.** The default changed before the named connector was verified. Clear the default to restore the chooser, which does not contact the provider.

**Every administrator is locked out.** Use the independent local administrator in its separate browser profile. This is what step 1 of the cutover reserves it for.

**A diagnostic passes but logins fail.** Diagnostics check activation and redirect construction only, and skip the callback, token exchange, validation, username extraction and role mapping.

**A recovered login behaves oddly.** A browser or device transaction from before the recovery is stale. Start a new login.

## Next steps

- [Okta Custom SAML worksheet](okta-saml.md) — inbound login only, with no lifecycle integration.
- [Logout and recovery](logout-and-recovery.md) — propagation delay and client readiness.
- [SSO provider parity](../../reference/teleport-compatibility/sso-provider-parity.md) — provider coverage and qualification limits.
