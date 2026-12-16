<!-- doc: guide capability -->
# Identity security telemetry

> **Status:** Qualified offline · [Evidence](../../reference/evidence/provider-qualification.md)

Read security signals from the identity provider into Pathwarden, scoped and read-only.

## How it works

Telemetry pulls the provider's security log and inventory through a scoped, read-only registration. It observes; it does not act.

The cursor is the part worth understanding. Polling is cursor-based, and the implementation distinguishes an **empty poll** from an **expired cursor** — two states that would otherwise look identical and lead to very different wrong conclusions. The cursor survives a store reopen and replay is deduplicated, so a restart does not reprocess history or silently skip it.

An interrupted inventory retains its **last complete snapshot** rather than a partial one, and it does not change roles or assignment state while interrupted. Telemetry is strictly an input.

Scoping is per tenant and enforced: a wrong-tenant request is denied, disabling fences pending work rather than abandoning it, and purging one tenant preserves a sibling.

## Prerequisites

- An administrator credential with the four `PATHWARDCTL_*` values set.
- A scoped, **read-only** provider registration with grants covering the security log and inventory.
- The tenant and integration names, and the current revision from `status`.
- Retention decisions made for the console fixture and for backups and journals separately.

## Step 1 Confirm the effective read-only grants

Verify the registration's effective grants and resource sets. A registration that cannot read the security log returns nothing rather than failing loudly, so confirm coverage before trusting an empty result.

## Step 2 Start polling

Polling is cursor-based. The first poll establishes the cursor; subsequent polls advance it.

## Step 3 Confirm the cursor survives a restart

Restart and confirm the cursor is preserved and replay is deduplicated. This is what distinguishes durable telemetry from a process-local tail.

## Step 4 Set retention deliberately

The console fixture retains for one day and is considered stale after sixty seconds. Backups and journals have their own retention, and a live-store purge does not erase either.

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

Polling returns events, the cursor advances, and a restart preserves it without reprocessing. Confirm the effective read grants cover what you expect rather than inferring coverage from a non-empty result.

### Denied

1. A **wrong-tenant** request is denied.
2. **Disable** fences pending work rather than discarding it.
3. **Purge** of one tenant preserves a sibling.
4. An **expired cursor** is reported as such rather than presented as an empty poll.

The fourth is the one that matters for correctness: treating an expired cursor as "no new events" would hide a gap indefinitely.

## Roll back

Disable the integration to stop polling. Pending work is fenced rather than lost.

Purging removes the live store only. Backups and journals persist, so a purge is not a retention decision and does not satisfy one.

## Troubleshooting

**Polling returns nothing.** Confirm the effective read-only grants and resource sets. A scoped registration without security-log coverage returns an empty result.

**Events appear to be missing after a restart.** The cursor is preserved and replay deduplicated. A genuine gap is more likely an expired cursor, which is reported distinctly.

**An inventory stopped partway.** It keeps its last complete snapshot and changes no roles or assignment state. That is intended.

**A purge did not remove everything.** It removes the live store only; backups and journals are separate.

**A local fixture passed but the tenant behaves differently.** Local HTTPS, SQLite and console fixtures do not qualify a real organization. Verify effective grants, real pagination, and scoped disable and purge against an authorized org, and record it separately.

## Next steps

- [Workforce sync and SCIM](../governance/workforce-sync-and-scim.md) — account and group state.
- [Threat model](threat-model.md) — trust boundaries and residual risks.
- [Provider qualification](../../reference/evidence/provider-qualification.md) — the recorded evidence.
