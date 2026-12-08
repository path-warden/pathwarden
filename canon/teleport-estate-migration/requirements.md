---
schema_version: 1
id: OKF-1Y83CWJ57YDJ
type: requirement
---

# Teleport estate migration requirements

## Problem

A Teleport operator should recognize which files to create, the keys to edit and the order to apply them when installing Pathwarden from scratch. Similar spelling is useful only where it results in comparable behavior; an unsupported policy must never look enabled.

## Requirements

- [REQ-001] **Use familiar directly authored files.** Publish a versioned, strictly validated fresh-install configuration layout for daemon, agent and separately applied resources, using Teleport vocabulary and nesting where semantics agree. Document the supported subset and differences with paired examples. Operators MUST NOT need a conversion tool, source cluster export or migration service.
- [REQ-002] **Configure inbound SAML directly.** An operator SHALL be able to write a Teleport-shaped SAML connector resource by hand and use it through Pathwarden’s candidate lifecycle. Document exact IdP registration, correlation, independent key trust, NameID and role/trait policy. Reject unsupported semantics. No unsolicited assertions, new ACS alias or trust-on-first-use exception is authorized.
- [REQ-003] **Preserve effective access.** Test named login before any change to the default. Compare web/CLI access for allowed and denied subjects, signed traits, lock/TTL/step-up behavior, and representative resources. Never auto-map accounts by email, auto-apply partial denies, or use SSO import to transfer old sessions. Preserve separation of SCIM, upstream management consent, inbound login and downstream issuance.
- [REQ-004] **Support familiar, separate Helm releases.** Make control-plane and workload-cluster charts separately installable with directly authored, Teleport-shaped values for comparable behavior and a strict published schema. Keep the local integration harness separate. Expose actual capabilities only. Preserve externally owned relay YAML; no chart may regenerate it from a second app list.
- [REQ-005] **Make the deployment trust and durability model explicit.** Support a reviewed public ingress/TLS design, independent public CA distribution, Secret references, durable agent identity and standalone storage. Qualify HA only with a supported shared backend. No workload receives an admin private key; no default shared credentials, fallback to weaker joins, or shared writable single-agent identity. Exercise rotation, loss of one replica and restore.
- [REQ-006] **Document and address non-SSO differences.** For RBAC and labels, clients, joins, resource protocols, federation, audit/recording, governance, controllers and backends, provide a fresh configuration example with an observable acceptance test or identify the missing behavior and prerequisite work. Neither a one-time inventory nor an automated import is a deliverable.
- [REQ-007] **Make rollout reversible and claims verifiable.** Produce a parallel-install, pilot, rollback and retirement procedure with distinct credentials and state; preserve a tested local recovery administrator and the source as authority until sign-off. Record fixture vs real IdP, versioned acceptance observations, residual access and explicitly unsupported cases. Live provider/cloud testing, production cutover or a change of trust policy requires separate authorization.

## Success Metrics

A Teleport-experienced operator starts with an empty namespace, an IdP application and the paired examples; without exporting any source resources or invoking a translator, configures a named login and a protected app. One allowed and one denied request match the documented behavior. Unsupported fields fail before activation.

## Risks

Names that imply unsupported protocol, listener, trust or authorization behavior can broaden access. Use strict schemas, targeted diagnostics, actual client checks and an explicit list of intentional differences.

## Assumptions

New credentials, registrable endpoints and an operator-owned relay document are available. Live Okta or cloud acceptance requires separate authorization.

## Related Requirements

- OKF-765QEJJMF2T2
- OKF-7WFE4W4DQX47
- OKF-7WG4WXYFMBFN
- OKF-JS464GKZ8ZF9
- OKF-Q0G2YJMGWPPW

## Related Designs

- OKF-3QY5N5RBE80Z
- OKF-EW26SKVTQ9SD

