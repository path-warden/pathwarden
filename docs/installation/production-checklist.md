<!-- doc: reference -->
# Production checklist

What to settle before relying on a Pathwarden deployment. Each item here is something that is expensive or impossible to fix after the fact.

## Sealing key escrow

- [ ] The exact bytes of `PATHWARD_ENCRYPTION_KEY` are escrowed, **separately from the database backups**.
- [ ] The escrow location is reachable by someone other than the person who installed the cluster.
- [ ] A restore has been performed from the backup **and** the escrowed key together, not from the backup alone.

A database backup without the sealing key cannot be opened. Until a restore has actually been exercised with both artifacts, you have an untested backup rather than a tested one.

## Local recovery login

- [ ] A local administrator login exists and has been tested **after** any single sign-on connector was configured.
- [ ] The password is stored where it can be reached without the identity provider.
- [ ] A separate recovery browser profile exists, and a protected operation has succeeded through it.
- [ ] No connector was made the default in the same change that created it.

The local login is the way back in when the provider, the network to it, or a connector's configuration breaks. Testing it during installation and never again is the common failure: the thing you need it for is a change made later.

## Backups

- [ ] The backend is backed up on a schedule, with retention long enough to cover the time to notice a problem.
- [ ] Restore has been tested, not just backup.
- [ ] The audit history is covered by the same backup, since it lives in the same backend.

## Topology

- [ ] The deployment is the supported single-writer standalone profile.
- [ ] No one is treating a second pod, a PostgreSQL backend or a healthy TCP listener as failover.
- [ ] The documented [availability limits](operations/availability.md) have been read and accepted by whoever owns the service level.

The qualified two-instance profile covers new application traffic after the loss of a pod. It does not cover node loss, uninterrupted existing streams, or production high availability.

## Trust establishment

- [ ] The cluster authority fingerprint was verified through an administrative channel independent of the cluster.
- [ ] Both trust paths were checked separately: native clients with `pathward-auth` ALPN, and browser HTTPS.
- [ ] The load balancer does L4 passthrough with no termination, routing, inspection or PROXY protocol.
- [ ] Clients and server come from compatible revisions, supporting the private signature algorithm.

## Access policy

- [ ] Roles are deny-by-default and were authored for this deployment, not converted from another system without review.
- [ ] At least one allowed and one denied request have been verified with a non-administrator identity.
- [ ] Every trait a role selector reads is in the connector's trait allowlist.
- [ ] `session_ttl` is set deliberately, knowing the effective cap is the minimum across roles and the global cap.

## Revocation

- [ ] A lock has been applied and both halves verified: a live stream stopped, **and** a new request with the still-unexpired credential refused.
- [ ] Operators know that removing a role, withdrawing an assignment or disabling a connector does not revoke issued credentials.

Testing only the first half can pass while the credential remains usable for new connections. Testing only the second can pass because the credential simply expired.

## Agents

- [ ] Relays hold no administrator role and do not mount the server's authority Secret.
- [ ] Each relay and connector enrolled with the exact configuration it runs.
- [ ] Each instance has its own private durable identity directory.
- [ ] Connector forwards bind loopback unless a wider bind was a deliberate decision.
- [ ] Credential renewal has been observed, not assumed.

## Audit

- [ ] Audit events are durable, confirmed by searching across a control-plane restart.
- [ ] A refused request appears in the log, not only successful logins.

## Known gaps

- [ ] The team knows there has been no external security audit, and has read the [threat model](../identity-governance-and-security/security/threat-model.md).
- [ ] Capabilities labelled Preview or Not available on [Capability status](../introduction/capability-status.md) are not load-bearing in this deployment.

## Related

- [Backup and restore](operations/backup-and-restore.md)
- [Availability](operations/availability.md)
- [Networking and TLS](networking-and-tls.md)
- [Storage backends](storage-backends.md)
