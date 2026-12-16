<!-- doc: reference -->
# Audit event reference

The event kinds Pathwarden writes to the durable audit stream, grouped by what they record.

Search with [`pathwardctl audit`](cli/pathwardctl.md). `--kind` matches a kind **exactly**, so run an unfiltered search first and copy a name from the results rather than guessing. The default limit is 50.

> [!NOTE]
> This list is maintained by hand and names the kinds that exist in the source. Unlike the [CLI](cli/index.md), [environment variable](config/environment-variables.md) and [API route](api/auth-routes.md) references, it is **not** generated, so treat it as a guide to what to look for rather than an exhaustive contract.

## Access decisions

The events that answer "was this allowed, and why".

| Kind | Records |
|---|---|
| `access.denied` | A request refused by the policy evaluator |
| `access.mfa_required` | A request refused for want of a fresh multi-factor marker |
| `auth.failure` | A failed authentication attempt |
| `cert.issued` | A credential issued to an identity |
| `mfa.verified` | A completed multi-factor step-up |

`access.denied` is the one that makes a refusal auditable. A system recording only `cert.issued` cannot answer who was turned away.

## Sessions and connections

| Kind | Records |
|---|---|
| `session.start`, `session.end` | A session's lifetime |
| `app.connect`, `app.session.start`, `app.session.end` | Application access |
| `kubernetes.connect`, `kube.exec`, `kube.exec.end`, `kube.portforward` | Kubernetes access, with exec and port-forward recorded separately |
| `ssh.launch.authorized` | An authorized SSH launch |
| `proxy.channel.admitted` | A channel admitted through the proxy |

`kube.exec` and `kube.portforward` being distinct kinds is deliberate: they are separate verbs upstream, and being denied one does not imply being denied the other.

## Revocation

| Kind | Records |
|---|---|
| `lock.created`, `lock.deleted` | A lock applied or removed |
| `credential.theft` | A credential-theft condition, such as one identity seen from two instances |
| `bot.generation_advanced` | A renewal generation advancing, which is how a cloned credential diverges |

## Roles and relays

| Kind | Records |
|---|---|
| `role.created`, `role.saved`, `role.upserted`, `role.deleted` | Role lifecycle |
| `relay.created`, `relay.token_reissued` | Relay provisioning and token reissue |
| `ca.rotation` | A certificate authority rotation |

## Joining and workloads

| Kind | Records |
|---|---|
| `join.delegated` | A secretless Kubernetes ServiceAccount join |
| `bot.join.failure` | A failed bot join |
| `workload.bot.claim` | A workload claiming a credential, the default kind for workload diagnostics |

## Single sign-on

Candidate lifecycle: `sso.plan`, `sso.draft`, `sso.save`, `sso.metadata`, `sso.publish`, `sso.rollback`, `sso.disable`, `sso.delete`, `sso.status`, `sso.schema`, `sso.connector_provisioned`, `sso.connector_removed`.

These are how you reconstruct who changed a connector and when. `sso.login_failure` and `sso.connector_tested` are the two to correlate against a connector diagnostic.

## Okta integration

Enrolment and publication: `okta.enroll`, `okta.draft`, `okta.publish`, `okta.rollback`, `okta.default`, `okta.integration.changed`, `okta.integration.default_changed`, `okta.integration.default_cleared`.

Workforce: `okta.workforce.enable`, `okta.workforce.reactivate`, `okta.subject.denied`.

Assignment write-back, including its failure modes: `okta.assignment.drained`, `okta.assignment.outcome_unknown`, `okta.assignment.ownership_review`, `okta.assignment.readback_unavailable`, `okta.assignment.stale_authority`, `okta.assignment.writer_unavailable`.

The write-back kinds distinguish "we do not know the outcome" from "we could not reach the writer" from "the authority was stale". Those are different operational problems and collapsing them would lose the distinction.

## Provisioning

`scim.read`, `scim.write`, `scim.user.put`, `scim.user.delete`, `scim.group.put`, `scim.group.delete`.

## Federation

`federation.token.created`, `federation.joined`, `federation.join.failure`, `federation.trusted.deleted`, `federation.remote.deleted`.

## Recording

| Kind | Records |
|---|---|
| `recording.started`, `recording.closed` | A recording's lifetime |
| `recording.truncated`, `recording.failed` | An incomplete recording |
| `recording.viewed`, `recording.access_denied` | Playback, and refused playback |
| `recording.deleted` | Removal |

`recording.truncated` is worth alerting on: it is how buffered, uncommitted output loss surfaces rather than being silent.

## Pathways

Lifecycle: `pathway.create`, `pathway.created`, `pathway.ready`, `pathway.accessed`, `pathway.read`, `pathway.read.approved`, `pathway.terminated`, `pathway.delete`, `pathway.failed`, `pathway.denied`, `pathway.egress.update`.

Host leases: `pathways.host.lease`, `pathways.host.renew`.

## Databases

`database.admission`, `database.connect`, `database.session.start`.

These exist because the admission sequence commits a session-start event before issuing a credential. Note that [database access is Not available](../zero-trust-access/enroll-resources/databases.md): the coordinator is not wired into dispatch, so these kinds are not produced in a running deployment.

## Audit of the audit system

`audit.buffer_overflow` records that events were lost. A gap in the stream with no overflow event is a different problem from a gap with one, so this is worth monitoring in its own right.

## Related

- [Audit events](../zero-trust-access/audit-and-recording/audit-events.md) — searching the stream and what it proves.
- [pathwardctl reference](cli/pathwardctl.md) — the generated command reference.
- [Session recording](../zero-trust-access/audit-and-recording/session-recording.md) — why recording is a weaker guarantee than audit.
