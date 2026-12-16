# Summary

[Pathwarden documentation](index.md)

# Introduction

- [Introduction](introduction/index.md)
  - [What is Pathwarden](introduction/what-is-pathwarden.md)
  - [How it works](introduction/how-it-works.md)
  - [Use cases](introduction/use-cases.md)
  - [Capability status](introduction/capability-status.md)
  - [Licensing](introduction/licensing.md)

# Get Started

- [Get Started](get-started/index.md)
  - [Local evaluation](get-started/local-evaluation.md)
  - [Deploy a cluster](get-started/1-deploy-a-cluster.md)
  - [Connect a resource](get-started/2-connect-a-resource.md)
  - [Manage access](get-started/3-manage-access.md)
  - [Set up single sign-on](get-started/4-set-up-single-sign-on.md)
  - [Review audit](get-started/5-review-audit.md)
  - [Migrate from Teleport](get-started/migrate-from-teleport.md)

# Core Concepts

- [Core Concepts](core-concepts/index.md)
  - [Architecture](core-concepts/architecture.md)
  - [Identities](core-concepts/identities.md)
  - [Certificates and trust](core-concepts/certificates-and-trust.md)
  - [Roles and labels](core-concepts/roles-and-labels.md)
  - [Joining](core-concepts/joining.md)
  - [Sessions and revocation](core-concepts/sessions-and-revocation.md)
  - [Pathways](core-concepts/pathways.md)
  - [Federation](core-concepts/federation.md)
  - [Glossary](core-concepts/glossary.md)

# Installation and Configuration

- [Installation and Configuration](installation/index.md)
  - [Install binaries](installation/install-binaries.md)
  - [Helm charts](installation/helm/index.md)
    - [Cluster chart](installation/helm/cluster.md)
    - [Kube agent chart](installation/helm/kube-agent.md)
    - [Connector chart](installation/helm/connector.md)
  - [Storage backends](installation/storage-backends.md)
  - [Networking and TLS](installation/networking-and-tls.md)
  - [Configuration](installation/configuration/index.md)
    - [Server configuration](installation/configuration/server.md)
    - [Relay configuration](installation/configuration/relay.md)
    - [Connector configuration](installation/configuration/connector.md)
  - [Operations](installation/operations/index.md)
    - [Upgrades](installation/operations/upgrades.md)
    - [Backup and restore](installation/operations/backup-and-restore.md)
    - [Availability](installation/operations/availability.md)
    - [Certificate authority rotation](installation/operations/ca-rotation.md)
    - [Monitoring](installation/operations/monitoring.md)
    - [Load testing](installation/operations/load-testing.md)
  - [Production checklist](installation/production-checklist.md)

# User Guides

- [User Guides](user-guides/index.md)
  - [Install clients](user-guides/install-clients.md)
  - [Log in](user-guides/log-in.md)
  - [Access applications](user-guides/access-applications.md)
  - [Access SSH hosts](user-guides/access-ssh.md)
  - [Access Kubernetes](user-guides/access-kubernetes.md)
  - [Use the admin console](user-guides/admin-console.md)
  - [pathwardctl for operators](user-guides/pathwardctl-for-operators.md)
  - [Troubleshooting](user-guides/troubleshooting.md)

# Zero Trust Access

- [Zero Trust Access](zero-trust-access/index.md)
  - [Enrol resources](zero-trust-access/enroll-resources/index.md)
    - [HTTP applications](zero-trust-access/enroll-resources/applications.md)
    - [TCP services](zero-trust-access/enroll-resources/tcp-services.md)
    - [SSH servers](zero-trust-access/enroll-resources/ssh-servers.md)
    - [Kubernetes clusters](zero-trust-access/enroll-resources/kubernetes-clusters.md)
    - [Pathways](zero-trust-access/enroll-resources/pathways.md)
    - [Databases](zero-trust-access/enroll-resources/databases.md)
  - [Access controls](zero-trust-access/access-controls/index.md)
    - [Roles](zero-trust-access/access-controls/rbac.md)
    - [Multi-factor and WebAuthn](zero-trust-access/access-controls/mfa-and-webauthn.md)
    - [Session lifetime](zero-trust-access/access-controls/session-ttl.md)
    - [Locks](zero-trust-access/access-controls/locks.md)
  - [Single sign-on](zero-trust-access/sso/index.md)
    - [Generic OIDC](zero-trust-access/sso/oidc.md)
    - [Okta](zero-trust-access/sso/okta.md)
    - [Okta SAML worksheet](zero-trust-access/sso/okta-saml.md)
    - [SAML 2.0](zero-trust-access/sso/saml.md)
    - [GitHub OAuth](zero-trust-access/sso/github.md)
    - [Logout and recovery](zero-trust-access/sso/logout-and-recovery.md)
  - [Audit and recording](zero-trust-access/audit-and-recording/index.md)
    - [Audit events](zero-trust-access/audit-and-recording/audit-events.md)
    - [Session recording](zero-trust-access/audit-and-recording/session-recording.md)
  - [Federation](zero-trust-access/federation.md)

# Workload Identity

- [Workload Identity](workload-identity/index.md)
  - [Get started](workload-identity/getting-started.md)
  - [Bot identities](workload-identity/bot-identities.md)
  - [Kubernetes ServiceAccount join](workload-identity/kubernetes-serviceaccount-join.md)
  - [Native workload issuer](workload-identity/native-workload-issuer.md)
  - [X.509 and JWT credentials](workload-identity/x509-and-jwt-credentials.md)
  - [Workload API sidecar](workload-identity/workload-api-sidecar.md)
  - [CI/CD pipelines](workload-identity/ci-cd.md)
  - [Signer rotation and restore](workload-identity/signer-rotation-and-restore.md)

# Identity Governance and Security

- [Identity Governance and Security](identity-governance-and-security/index.md)
  - [Security](identity-governance-and-security/security/index.md)
    - [Threat model](identity-governance-and-security/security/threat-model.md)

# Reference

- [Reference](reference/index.md)
  - [CLI reference](reference/cli/index.md)
    - [connector](reference/cli/connector.md)
    - [pathward](reference/cli/pathward.md)
    - [pathward-server](reference/cli/pathward-server.md)
    - [pathwardctl](reference/cli/pathwardctl.md)
    - [relay](reference/cli/relay.md)
  - [Configuration reference](reference/config/index.md)
    - [Environment variables](reference/config/environment-variables.md)
  - [API reference](reference/api/index.md)
    - [Auth API routes](reference/api/auth-routes.md)
  - [Versioning and skew](reference/versioning-and-skew.md)
  - [Teleport compatibility](reference/teleport-compatibility/index.md)
    - [Capability comparison](reference/teleport-compatibility/capability-comparison.md)
    - [Client workflow mapping](reference/teleport-compatibility/client-mapping.md)
    - [Configuration mapping](reference/teleport-compatibility/configuration-mapping.md)
    - [Migration release boundaries](reference/teleport-compatibility/migration-release-boundaries.md)
    - [Platform boundaries](reference/teleport-compatibility/platform-boundaries.md)
    - [Recording history](reference/teleport-compatibility/recording-history.md)
    - [SSO provider parity](reference/teleport-compatibility/sso-provider-parity.md)
  - [Evidence](reference/evidence/index.md)
    - [Fresh install with SAML](reference/evidence/fresh-install-saml.md)
    - [Okta offline acceptance](reference/evidence/okta-offline-acceptance.md)
    - [Okta SAML qualification](reference/evidence/okta-saml-qualification.md)
    - [Provider qualification](reference/evidence/provider-qualification.md)
