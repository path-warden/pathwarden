<!-- doc: reference -->
# Troubleshooting

Symptoms, their usual causes, and what to check. Organized by where the problem shows up.

## Before you start: what to never record

Never paste provider response bodies, authorization codes, client secrets, SAML assertions, private keys, login state or tokens into tickets, logs or chat. Record the subject, target, time, denial and audit reference instead.

This matters more than it sounds. A pasted assertion or code is a live credential for as long as it is valid, and a ticket system is not a secret store.

## Results that look like success but are not

Four of these account for most wasted debugging time.

| Looks like success | Actually proves |
|---|---|
| `whoami` returns an identity | Local files were written. It does not contact the server. |
| `GET /web/login` returns 200 | That page is public. It says nothing about your session. |
| An application credential was issued | The server authorized issuance. Not that the path to the upstream works. |
| A relay pod is Ready and registered | The relay enrolled. Not that any caller is authorized. |

The corresponding real evidence is: a protected operation succeeding, an authenticated JSON payload, a response body carrying the upstream's marker, and a matching allow and denial for the same identity.

## Connection and TLS

**Browsers work but every native client fails.** The load balancer is terminating or inspecting TLS. Pathwarden routes by the ALPN value in the ClientHello, and termination destroys it. The endpoint must do L4 passthrough to port 443 with no HTTP routing, inspection or PROXY protocol. Confirm a native connection reports both a verified certificate **and** `ALPN protocol: pathward-auth`.

**A client rejects the server's certificate at the handshake.** The client does not support ML-DSA-87. TLS 1.3 support alone is not enough for the private PKI. Reinstall the client from the same revision as the cluster.

**The authority fingerprint does not match.** Stop. Re-obtain the material through a different channel and confirm with the operator. Do not proceed past a mismatch.

## Login and single sign-on

**Login succeeds but nothing is accessible.** Authentication and authorization are separate. Either the group is not mapped to a role, or the claim the role's selector reads is not in the connector's trait allowlist. **Check the allowlist first** — it is the more common cause, and an unreleased claim is a missing claim, which never matches a non-literal selector.

**Authentication itself fails.** That is a connector problem rather than an access decision. Authenticating and then being refused is the policy working; failing to authenticate is configuration.

**A role that worked for one person denies another.** Compare the traits actually released for each. A selector reading `{{external.scope}}` grants nothing to someone whose `scope` was never released.

**SAML metadata is rejected.** Signed, pinned metadata is required. An unsigned document is refused by design. Re-pin the signed document rather than relaxing validation.

**Responses are rejected after a provider-side change.** Key rotation at the provider invalidates the pinned metadata. Re-pin and republish the candidate.

**Diagnosing a connector.** Run the authenticated diagnostic endpoint against an **active** connector. Note that it skips assignment and role mapping, so checking those requires completing a real login. Compare its reported stage and category against the `sso.login_failure` and `sso.connector_tested` audit events and the result counters.

**Every administrator is locked out.** Use the local recovery profile and disable the connector. This is why the recovery login is tested before a connector is made the default.

## Access decisions

**Allowed where you expected a denial.** Check whether the selector is broader than intended. An empty selector matches every target of that kind, and so does `{"*": "*"}`, including unlabelled targets.

**Denied where the role looks correct.** Three checks, in order: does any role grant this action on this resource kind; does any role **deny** it; does every trait the matching selector reads actually arrive. Deny precedence is across roles, so a deny anywhere wins.

**A role requiring multi-factor always denies.** The marker is bound to the certificate by a fresh step-up at issuance. A certificate issued earlier does not acquire it. Re-authenticate rather than editing the role.

**Sessions are shorter than a role's `session_ttl`.** The effective cap is the minimum across all the identity's roles and the global cap. Another role or the global setting is lower.

**An empty list instead of Forbidden.** An empty result means you were allowed to look. Confirm with an operation you should not hold.

## Relays and applications

**A relay pod runs but never appears in the listing.** The tunnel is not establishing. Check the proxy address and SNI against the cluster's advertised address and DNS name, and that the authority ConfigMap holds the authority the cluster currently uses.

**Enrolment fails with an invalid token.** Join tokens are single-use. After a successful join the identity volume already holds the credential; a retry needs a new token.

**An application is registered but connections fail.** The upstream URI must be reachable **from the relay's network**, not from your workstation. Check from inside the relay's namespace.

**The relay registers more applications than expected.** The enrolled configuration is the one in its source of truth, not the copy in your working directory. Read it back and compare.

**A forwarded port is reachable from other machines.** A `forwards:` entry in connector YAML binds `0.0.0.0`. Use `--forward app=127.0.0.1:port`.

**A connector gets 403 for its application.** The bot record does not authorize the requested role. The subset check is server-side; widening it is an operator action on the bot record.

## SSH and Kubernetes

**The certificate request succeeds but OpenSSH is refused.** The first command grants principals; the host decides. Check which OS logins your role permits.

**Host key verification fails.** The `known_hosts` entry does not match, or is bound to a different port. Re-obtain the host key out of band; do not disable checking.

**You land as the wrong OS user.** Your agent offered another key. Use `IdentitiesOnly=yes` with an explicit `-i` and `CertificateFile`.

**`sftp` or `scp` fails though a shell works.** The SSH service rejects the `sftp` subsystem. A working shell does not qualify file transfer.

**`kubectl` shows unexpected groups.** Groups come from the server's role-to-group map, not from your request, and impersonation headers cannot replace them.

**Kubernetes requests stop working.** The bridge process is not running, or its finite credentials expired. The kubeconfig only works while the bridge is up.

**The agent chart is installed but there is no API access.** That chart enrols an application relay. Kubernetes access is a separate capability with its own listener.

## Revocation

**A credential still works after you removed a role.** Removing a role, withdrawing an assignment, disabling a connector and rolling back a release all change what is issued **next**. None revokes an existing credential. Apply a lock.

**A lock returned an administrative error.** A covered connection could not be confirmed stopped. The lock is still in place. Investigate the connection; do not reapply the lock expecting a different result.

**Deleting local credential files did not revoke anything.** `logout` and `profile cleanup` are local deletion. They remove one copy.

## Backend and audit

**Events stop at the last restart.** The backend is in memory, so the server is in development mode. Durable audit needs a configured backend.

**A spike in denials during an outage.** Expected. If the authority watch loses continuity, dependent admissions become unavailable immediately rather than serving cached decisions. An outage shows up as refusal, not as stale permissiveness, so this is not necessarily an attack.

**A denial is missing but the matching allow is present.** Find where the request actually failed. A request refused by the policy evaluator is recorded; one that never reached the cluster, because of DNS or a relay tunnel, is not.

## Related

- [Log in](log-in.md), [Access applications](access-applications.md), [Access SSH](access-ssh.md), [Access Kubernetes](access-kubernetes.md).
- [Roles and labels](../core-concepts/roles-and-labels.md) and [Sessions and revocation](../core-concepts/sessions-and-revocation.md).
- [Monitoring](../installation/operations/monitoring.md) — health, readiness and metrics endpoints.
