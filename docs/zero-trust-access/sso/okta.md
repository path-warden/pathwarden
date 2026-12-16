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

## Workforce pull and inbound SCIM

`PATHWARD_OKTA_READERS` is a deployment secret containing the scoped org/app
registration, client ID, private key, public JWK, and optional CA; its interval defaults
to 300 seconds and stale threshold to 900 seconds (`0 < interval <= stale`). Deploy the
same registration to every replica. `--pull` needs no inbound SCIM and schedules a scan
on discovery/startup; an immediate scan is:

```bash
pathwardctl okta scan --tenant T --integration I --expected-revision <N>
```

A scan joins app assignments to individual user status. A missing user listing requires
an assignment lookup before denial. During partial scans or reader outages, last applied
observations and local denials remain; stale observations block new managed grants and
repairs, not revocation/readback. Restore permissions or wait for provider retry; never
clear checkpoints or edit subjects. A successful scan never automatically reactivates a
denied user.

For inbound provisioning, set the base URL to
`https://PROXY/scim/v2/okta/T/I` and use the scoped
`PATHWARD_SCIM_SCOPED_CREDENTIALS` bearer. Enable create, update, and deactivate. Send
`application/scim+json`; discovery uses the same credential. Results use one-based
`startIndex`/`count`, max 200 per page. A single `eq` filter is supported: Users
`userName`, `externalId`, or `id`; Groups `displayName`, `externalId`, or `id`.
Group members reference scoped Pathwarden User resource IDs. Bulk, sorting, password
changes, and ETags are not advertised. Duplicate create is `409`; look up the existing
resource. Omitting `active` does not reactivate a denied account.

SCIM-only detection is limited: Okta suspension is not assumed to emit SCIM. Push
`active:true` cannot undo a durable local denial; inspect `okta.subject.denied` for the
upstream ID and `denial_generation`, then use fresh provider evidence (pull status and
current assignment, or independent verification in push-only mode):

```bash
pathwardctl okta reactivate --tenant T --integration I \
  --expected-revision <N> --upstream-id USER --denial-generation <G>
```

Reactivation authorizes fresh access only; the user must sign in again.

## Reader, writer, and credential rotation

Rotate a reader by registering the replacement public JWK on the **same** Okta service
app, rolling replicas to the replacement key/`kid`, and running a cold scan that includes
an assigned user's status. Keep the old key until every replica succeeds; an empty app
cannot prove user-resource permissions. Removing the old JWK blocks new grants signed
by it but does not invalidate already-issued bearer tokens.

Rotate an inbound bearer with overlap on every replica: deploy `token=NEW` and
`previous_token=OLD`, verify discovery and a filtered Users request with NEW, then switch
the provisioning app. Remove `previous_token`, restart all replicas, and verify OLD gets
`401`; overlap has no automatic expiry.

`PATHWARD_OKTA_WRITERS` is separate from readers and must be present on every serving
replica. Restrict it to immutable allowed app/group IDs and grant only
`okta.apps.manage` or `okta.groups.manage`. Reader credentials perform preview and
independent readback; never put either private key in consent. A writer registration or
role alone does not delegate a mutation.

For a writer-key rollover, first register the replacement writer client/JWK in the same
scoped Okta app and retain the old writer registration. Deploy the replacement
`PATHWARD_OKTA_WRITERS` value to every replica, restart/roll them, and verify the
reader can independently read the exact target and that the writer is registered for
the intended immutable app/group IDs. There is no automatic writer-key promotion:
keep the old key until all replicas are confirmed, then revoke it at Okta and remove
it from deployment. Do not perform test writes during rollover unless there is a
current owner-approved request and an explicit `writes confirm` consent. If the writer
is lost during drain, fail closed: leave the integration paused, retain the obligation,
restore the same scoped writer, and repeat drain/readback; never substitute an
unscoped credential or force success.

## Apps, groups, governance, and permissions

For observe-only governance, give the reader `okta.apps.read`,
`okta.groups.read`, and `okta.users.read` when it must resolve existing workforce
users and their status. Restrict its Okta resource set to intended targets and run:
```bash
pathwardctl okta refresh --tenant T --integration I --expected-revision <N>
pathwardctl okta policy read --tenant T --integration I --expected-revision <N>
```

Use scoped `okta_scan` for refresh and `okta_manage_rules` for policy changes. Preview
before applying; apply the whole ruleset with the current `expected_version` and
`catalog_version`. Use immutable IDs, not display names. Higher numeric priority wins;
omitting a rule retires its list. New lists need a direct member and owner. Rules affect
local access, not Okta assignments. Incomplete catalog reads do not replace the last
complete catalog.

Users request at `/web/okta`; an owner with `okta_review` decides at `/web/review` (the
requester cannot approve their own request). Approval is a local decision, not an Okta
assignment. Launch additionally requires an active workforce identity, active in-scope
app, provider-confirmed direct/inherited assignment, and validated launch URL. Review
certification uses the membership version and sets the next review six calendar months
out; removal uses `removal_version` and a reason.

## Optional assignment write-back and consent

Create the worker-only `okta-assignment-reconciler` role with an allow rule for
`okta_integration`, actions `okta_enable_writes` and `okta_cleanup`, and exact cluster,
tenant, and integration labels. Do not assign it to people. Start with a current catalog
and an owner-approved, unexpired request. Preview one exact edge:

```bash
pathwardctl okta writes preview --tenant T --integration I \
  --expected-revision <N> --kind app --id APP_ID --upstream-id USER_ID
```

Use `--kind group` for groups. Inspect immutable target/user, scope, expiry, and direct
edge ownership. Confirm with the returned preview ID as the same operator:

```bash
pathwardctl okta writes confirm --tenant T --integration I \
  --expected-revision <N> --kind app --id APP_ID --upstream-id USER_ID \
  --preview-id PREVIEW_ID
```

Confirmation records consent; it does not send a mutation. First consent enters managed
mode only for the consented edge. The worker checks edges at startup and every 30 seconds
between completed passes. `pending_readback` is not confirmation; independent reader
readback is required. Changed decision, policy, catalog, enrollment, or assignment
invalidates the plan.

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

## Identity security telemetry (P22)

This collector is opt-in and independent of login, workforce sync and assignment writers. Use a durable backend. Register a **dedicated** Okta OAuth service app with its own RSA key, grant only `okta.logs.read`, `okta.apps.read`, `okta.roles.read` and `okta.apiTokens.read`, and constrain its Okta admin role and resource set. Do not give the app Super Admin. Confirm effective grants in the intended org; local fixture tests do not qualify them.

Set `PATHWARD_OKTA_TELEMETRY_FILE` on each server to a process-owner-only JSON file (mode `0600`) containing an array of registrations. For each registration supply:

| Fields | Meaning |
|---|---|
| `cluster`, `tenant`, `integration` | Exact local scope; use the same manifest on each replica. |
| `org_id`, `org_origin`, `app_ids` | Immutable org ID, canonical HTTPS origin without a trailing slash, and 1–32 distinct application IDs. |
| `client_id`, `public_jwk`, `private_key_env` | Dedicated client, public RSA JWK (`kid`, `kty`, `n`, `e`), and name of the environment variable containing its PEM private key. The variable name must begin with `PATHWARD_TELEMETRY_KEY_`. Never put the private key in the file. |
| `ca_cert_pem` | Optional additional TLS trust anchor, for example for a local fixture. |
| `retention_days`, `interval_secs`, `stale_after_secs` | Defaults: 7 days, 60 seconds and 900 seconds. Allowed: 1–30 days; 5–3600 seconds; polling interval through 86400 seconds, respectively. |

In **Admin → Identity security**, enter the exact tenant and integration. In addition to console access, grant `read` on `identity_security` with `cluster`, `tenant` and `integration` label selectors. Disable and purge each require read plus their own action (`telemetry_disable` or `telemetry_purge`). Reads and lifecycle actions do not grant roles or queue provider writes.

The System Log cursor is private. An empty poll is healthy; a failed poll retains the last checkpoint, and a detected coverage gap remains visible after recovery. Inventory is replaced only after a complete scan. Observed direct/group-derived app assignments and role assignments are not effective permissions. A path joined through an API-token owner is **inferred**. Token values, profiles, debug context and headers are not collected.

Per enrollment, the collector retains at most 256 events and 4096 inventory facts. A log page or snapshot has a 160 KiB storage budget. Overflow is a coverage limitation; a partial inventory is not a new baseline. The dashboard marks truncated inferred paths (4096 maximum). Do not use it as a complete Okta audit archive.

For offboarding or an unrecoverable cursor, disable the exact enrollment before removing its manifest or changing its binding. Purge clears the live events, facts and checkpoint; a disabled tombstone fences late responses and prevents silent re-enrollment. Use a new integration ID for a replacement binding, including key rotation. Revoke obsolete service-app grants separately. Removing a file alone is not a durable disable; a local purge does not erase Okta history, backups or backend journals.

See the [P22 permission and protocol review](../../../specs/cross-provider-sso-parity/p22-okta-telemetry-review.md) for the exact endpoints and qualification boundary.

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
