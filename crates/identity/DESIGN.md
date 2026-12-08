# pw-identity — Design

## Purpose

Canonical identity/certificate encoding and possession-derived authentication contexts. Decoding certificate facts is not authentication. Services authorize an immutable `AuthContext` established through a trusted transport or accepted authentication flow, never a caller-provided identity or certificate header.

## Data and provenance

`Identity` carries the subject, roles, traits, and MFA state. `CertIdentity` adds certificate-level scope, routing, validity, and renewal metadata. `parse_cert_der` decodes these public certificate facts; it does not establish key possession or grant service access.

Custom X.509 facts use the `1.3.6.1.4.1.66208.1.x` arc. `OID_ROLES` is the authoritative JSON role list, with subject organization values serving as the fallback when absent. Issuance and decoding share constants. Existing predecessor-arc decoding is a certificate migration concern, not an alternative authentication path.

`AuthContext` retains identity, effective expiry, source identity/expiry, source binding, source address, authentication methods, connector/flow identity, and optional certificate or grant provenance. Its fields and minting constructors are not public. `attenuate_session` can narrow a session context but cannot change subject, extend expiry, add roles or trait values, or escalate MFA; certificate/grant contexts cannot use that session-only operation.

`TransportContext::from_tls` accepts a completed server TLS connection and the observed peer address. TLS verification is configured by the serving transport. The context rejects an incomplete handshake, expired identity, or mismatched source-address pin. `browser_binding` combines transport provenance with a validated opaque browser nonce. Legacy verified-certificate/client-IP headers are reserved ingress-stripped names, not identity sources.

## SSH transport

`ssh::run_ssh` owns the real russh exchange and derives context only after certificate authentication and key-possession proof. `AuthenticatedSshHandler` receives the context before permitting service work. A parent context preserves its original subject and source binding while narrowing expiry to the inner certificate. SSH service admission consumes the CA-signed `authority@pathwarden` conditions separately; certificate parsing alone does not enroll live authority.

## Authenticated forwarding

`forwarded::establish` consumes a TLS client stream whose verified peer has the proxy role, requires cluster CA roots, and establishes the inner SSH relay connection. Per-channel certificate headers are accepted only on this authenticated proxy path and are verified against those roots before exposing identity or application bytes.

`ForwardedHandler` receives an opaque `ForwardedChannel` carrying its authenticated context and byte stream. Services cannot mint one from arbitrary DER plus an unrelated stream. Channel tasks and the relay connection have explicit ownership and shutdown; auxiliary channels are separate from user identity-bearing channels.

This boundary authenticates delegated identity. Live revocation, bounded source continuity, and remote stopped acknowledgements are implemented by `pw_session::forwarded` on top of it.

## TTL helper

`cap_ttl` treats a zero request as the default and a zero maximum as uncapped; otherwise it returns the minimum of the effective request and maximum. Service-specific attenuation must additionally honor the authenticated source's expiry and authority.

## Verification

Tests use completed mutual-TLS and russh exchanges rather than hand-built privileged contexts. Forwarding tests reject a TLS peer without the proxy role and reject missing cluster roots. A foreign-CA user channel is closed before the handler receives identity or payload; a trusted channel on that same authenticated connection exchanges data successfully.
