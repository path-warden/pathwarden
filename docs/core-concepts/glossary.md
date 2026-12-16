<!-- doc: concept -->
# Glossary

Definitions for the terms used as section and page titles throughout this documentation. Terms are grouped by what they describe.

## Documentation sections

**Introduction** — What Pathwarden is, who it is for, its use cases, capability status and license.

**Get Started** — The five numbered steps from nothing to a working, access-controlled deployment, plus local evaluation and the migration guide.

**Core Concepts** — The ideas the guides rely on, explained without procedures.

**Installation and Configuration** — Install methods, the configuration model and day-two operations.

**User Guides** — Everyday tasks for the clients people and operators actually use.

**Zero Trust Access** — Enrolling resources, access controls, single sign-on, and audit and recording.

**Workload Identity** — Identities for workloads and machines, and the credentials issued to them.

**Identity Governance and Security** — Workforce governance, security practices and the threat model.

**Reference** — Generated command, configuration and API reference, versioning policy, compatibility material and qualification evidence.

## Components

**Auth** — The control-plane service holding the certificate authority, joining, credential issuance, role evaluation and audit.

**Proxy** — The control-plane service presenting the single TLS ingress, routing each connection by its negotiated ALPN protocol.

**Debug** — The control-plane service exposing health, metrics and log level on localhost only.

**`pathward`** — The end-user client. Logs a person in and requests credentials for an application, SSH host or Kubernetes target.

**`pathward-server`** — The control-plane binary, running Auth, Proxy and Debug under a supervisor.

**`pathwardctl`** — The operator client. Provisions relays, manages roles and locks, rotates authorities and searches audit events.

**Relay** — An agent beside a protected resource. It dials out to the proxy, **serves** registered applications, and bridges authorized traffic to the upstream.

**Connector (agent)** — An agent beside a calling workload. It holds a bot identity and **consumes** applications, optionally forwarding a local TCP port.

**Connector (SSO)** — A configured identity provider. The same word is used for both; context distinguishes them, and this documentation says "single sign-on connector" where ambiguity would matter.

**Pathways host** — The protected component that runs Pathways, with a signed catalogue, an ownership journal and pinned executable and configuration fingerprints.

## Identity and credentials

**ALPN** — Application-Layer Protocol Negotiation, the TLS field naming the protocol a client wants. Pathwarden routes every connection on its single port by this value.

**Bot identity** — A machine identity whose certificate carries only the `bot` role, and whose assumable roles are recorded server-side at join time.

**Certificate authority** — The cluster component that signs every credential. Its private keys are sealed at rest.

**Impersonation** — The middle hop of the machine chain, exchanging a bot certificate for one carrying real roles. The result is non-renewable and carries no bot name.

**Join token** — Single-use, expiring bearer material that lets one actor obtain its first certificate.

**Delegated join** — The secretless join path, where a pod presents its projected Kubernetes ServiceAccount token and the cluster verifies it offline. No shared secret and no API-server call.

**Theft-lock** — The per-join instance marker and renewal counter that make a copied machine credential detectable.

**Trait** — An identity attribute carried in the certificate and read by role selectors. Traits reach a selector only through the connector's explicit allowlist.

**Trust domain** — The SPIFFE naming scope for workload identities, chosen by the operator and independent of the public address.

**Workload API** — The local socket interface through which a sidecar delivers credentials to an application.

## Policy

**Role** — A grant of named actions on named resource kinds, narrowed by a label selector.

**Label** — A fact about a resource, such as its operating system or scope.

**Selector** — The part of a role that states which labels it accepts. Matched after trait expansion.

**Deny precedence** — The rule that a deny in any role the identity holds beats an allow in any other role.

**RBAC** — Role-based access control, the deny-by-default evaluator that decides every access.

**`require_mfa`** — The role setting that denies access until the certificate carries a fresh multi-factor marker.

**`session_ttl`** — The per-role cap, in seconds, on an issued certificate's lifetime. The effective cap is the minimum across the identity's roles and the global cap.

**Lock** — An administrative action that ends access immediately, tearing down live sessions rather than waiting for expiry.

**Physical-stop proof** — The explicit acknowledgement that a locked connection actually stopped. End of file is not proof, and missing proof does not undo the lock.

## Access and sessions

**Session** — For native clients, a short-lived certificate. For browsers, a signed token paired with a server-side record, so revocation takes effect on the next request.

**Revocation** — Ending access now. Distinct from expiry, which is access ending on its own.

**Per-session multi-factor** — A fresh, single-use WebAuthn step-up whose result is stamped into the issued certificate.

**WebAuthn** — The assertion-only second factor, with strict replay protection on the signature counter.

**Session recording** — Durable capture of a session for later playback.

**Audit event** — A persisted record of something that happened, including access decisions that were refused.

## Single sign-on

**Single sign-on (SSO)** — Authentication through an external identity provider.

**OIDC** — OpenID Connect, the authorization-code flow Pathwarden uses for connector-based login.

**SAML** — The assertion-based protocol Pathwarden supports with pinned signed metadata and solicited HTTP-POST responses only.

**Candidate** — A drafted, inactive connector version. Candidates are tested and published as explicit revisions.

**Revision gate** — The `--expected-revision` style argument that makes a mutating command refuse when the real revision differs, so concurrent changes fail loudly.

**Default connector** — The connector used when a person does not name one. Promoted only after a connector has served real sign-ins.

**Local recovery login** — The administrator login that does not depend on any identity provider. The way back in when single sign-on is broken.

**SCIM** — The protocol for synchronizing workforce accounts and groups from a provider.

## Deployment and operations

**Standalone** — The supported single-server deployment profile.

**Control plane** — `pathward-server` and the decisions it makes.

**Data plane** — The relays, connectors and clients that move bytes.

**Sealing key** — The secret from which the at-rest encryption key is derived. Without its exact bytes, a database backup cannot be opened.

**Federation** — A root cluster administering one or more leaf clusters, forwarding authorized application traffic. Leaves keep their own identities and their own single sign-on.

**Root cluster** / **leaf cluster** — The administering cluster and the administered cluster in a federation relationship.

**Pathway** — An ephemeral virtualized target created on demand and destroyed after use.

**Skew** — The supported version difference between components during an upgrade.

## Documentation conventions

**Capability status** — The page listing every capability with its label, evidence and documentation link.

**Status label** — One of Available, Qualified offline, Preview or Not available.

**Qualified offline** — Verified against recorded fixtures or an offline acceptance run, not against a live third-party service.

**Preview** — Usable, with a documented limitation that stops it being production-ready for every case.

**Evidence** — A test, source file or qualification record cited to support a status claim.

**Drift check** — A test that fails when the documentation and the code disagree, such as a renamed flag or a stale generated page.

## Where to go next

- [Architecture](architecture.md) for how the components fit together.
- [Capability status](../introduction/capability-status.md) for what each label currently applies to.
- [Reference](../reference/index.md) for the generated command, configuration and API material.
