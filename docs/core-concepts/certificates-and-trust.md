<!-- doc: concept -->
# Certificates and trust

The certificate is the trust root. Every verifier in Pathwarden reads identity, roles and routing from certificate material the cluster authority signed. Request bodies never carry identity, so no party can assert its own privileges.

## Three credential classes

The certificate authority mints three kinds of credential, all short-lived.

**TLS leaf certificates** are the universal identity. Identity travels in custom X.509 extensions, on Pathwarden's registered IANA Private Enterprise arc, so a verifier reads it from the certificate rather than from the request:

| Extension | Meaning |
|---|---|
| Traits | Identity traits, as a JSON map |
| Pinned IP | The source address the certificate is bound to |
| Bot name | The machine identity, on machine certificates |
| Renewable | Whether this certificate may renew itself |
| Route to app | The target application, on application certificates |
| Roles | The **authoritative** roles, which override the best-effort subject organization field |
| Route to cluster | The target leaf cluster, for federation |
| Bot instance | The per-join instance, used for theft-lock |
| Generation | A renewal counter |
| MFA verified | Present when a fresh WebAuthn step-up was bound to this certificate |

**SSH certificates** are user and host certificates carrying principals and a validity window, validated on the host side.

**Application JWTs** are ES256 tokens the application relay injects into HTTP upstream requests, so an upstream that speaks HTTP can learn who the caller is without speaking any Pathwarden protocol.

## Why identity lives in the certificate

Putting roles in an extension rather than in a lookup has a specific consequence: a verifier can make an authorization decision from the certificate alone, without consulting the control plane on every request. The relay re-verifying an application certificate does not need to call Auth.

It also closes a class of escalation. Because the authoritative roles are a signed extension, a caller cannot claim a role by editing a field, and the proxy does not accept a role named anywhere else in the request.

## Per-session multi-factor

A role may set `require_mfa`. A client then performs a fresh, single-use WebAuthn step-up and requests issuance through the gated path, which stamps the MFA-verified extension into the short-lived certificate. Access to a resource requiring multi-factor is denied without that marker.

The factor is therefore bound to the certificate, not to a session cookie or a server-side flag. A certificate issued before the step-up does not acquire the marker retroactively.

Per-role `session_ttl` independently caps the issued certificate's lifetime, and the effective cap is the minimum across the caller's roles. Adding a role can shorten a session; it can never extend one.

## Key protection

Certificate authority private keys are sealed at rest with AES-256-GCM, using a key derived from the configured encryption key through HKDF-SHA-384. A missing encryption key fails startup, unless the operator has explicitly enabled ephemeral development mode.

Two operational facts follow:

- The sealing material is not recoverable from a database backup. Escrow the exact bytes of `PATHWARD_ENCRYPTION_KEY` separately from the backups themselves, or the backup cannot be opened.
- The seal format is for fresh clusters. A release cannot open keys sealed by an older development build, which is why installation starts from a new database and volume.

Rotation retains the active public keys through a grace period, so credentials issued under the previous key keep verifying until they expire.

## Establishing trust in the first place

Everything above assumes the client knows which authority to trust. Establishing that is a human step, and it is the one most often done wrong.

Export the public authority and compare its fingerprint against one obtained through an administrative channel you already trust. Reading the fingerprint from the connection you are about to establish proves nothing: an interposed party would simply present its own.

Two trust paths exist and they are independent. Native clients verify the cluster's own authority and negotiate the `pathward-auth` protocol. Browsers verify an ordinary web certificate for the advertised DNS name. Verifying one says nothing about the other, which is why both are checked separately during installation.

An administrator profile is not a source of authority trust. The profile contains a certificate issued *by* the authority; it is not a statement about which authority is correct.

New clusters use ML-DSA-87 for the private TLS and recovery certificates. A client that supports TLS 1.3 but not that algorithm will fail against the private PKI, so client and server need to come from compatible revisions.

## Where to go next

- [Identities](identities.md) covers the actors these certificates are issued to.
- [Joining](joining.md) covers how an actor gets its first certificate.
- [Roles and labels](roles-and-labels.md) covers what the roles in a certificate actually grant.
- [Threat model](../identity-governance-and-security/security/threat-model.md) records the trust boundaries and residual risks.
