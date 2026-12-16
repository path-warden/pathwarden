<!-- doc: concept -->
# Threat Model

A v1.0 self-assessment of what PathWarden protects, from whom, and how — and, just as important, what
it does **not** yet protect against. It complements the trust-boundary discussion in
[`ARCHITECTURE.md`](../../../ARCHITECTURE.md) §6 (Trust boundaries & security model); where they overlap,
that section is authoritative on the architecture and this document on the risk analysis.

> Status: PathWarden has **not** undergone an external security audit at v1.0. This is a maintainer
> self-assessment. An independent audit is a v1.x trust milestone (see §6).

## 1. Assets

What an attacker wants, ordered roughly by blast radius:

1. **CA signing keys** — compromise mints arbitrary identities. Highest-value asset.
2. **The cluster backend state** — roles, locks, relay/bot records, trust relationships.
3. **Issued certificates and keys** — a stolen live cert grants that identity's access until expiry
   or lock.
4. **The audit log** — integrity matters for compliance; tampering hides activity.
5. **Session recordings** — may contain sensitive command output; confidentiality matters.
6. **In-flight session data** — the traffic flowing through the proxy to protected resources.

## 2. Trust boundaries

- **Client ↔ proxy**: the single TLS port. Clients are untrusted until their certificate is
  CA-verified; identity is taken from the verified cert, never from a request body.
- **Proxy ↔ relay**: relays dial **outbound** and are authenticated by certificate; the proxy never
  initiates connections into the protected network.
- **Server ↔ backend**: the backend holds sealed CA material and cluster state; the encryption key is
  a separate secret from the backend credentials.
- **Root ↔ leaf** (federation): a root administers leaves over an authenticated transport; a leaf
  trusts a root only after an explicit join handshake.

## 3. Adversaries considered

- An external attacker on the network path (no valid certificate).
- A holder of a low-privilege identity attempting to escalate or reach resources outside their roles.
- A compromised relay or bot attempting to widen its own access.
- A stolen-but-not-yet-detected credential (theft between issuance and lock).
- A malicious insider with backend read access (but not the encryption key).

Explicitly **out of scope** as adversaries for v1.0: an attacker with the CA encryption key or root
backend write access (game over by construction); supply-chain compromise of the build (addressed
separately in Phase 3 release engineering); physical/host compromise of the server node.

## 4. Threats and mitigations

| Threat | Mitigation in PathWarden |
|---|---|
| Forged or replayed identity | Certificates are identity; every hop re-verifies the cert against the CA. No bearer secrets in request bodies. |
| Privilege escalation via RBAC gaps | Deny-by-default: no access unless an allow rule grants it, and any matching deny rule wins. Roles are validated on creation. |
| Stolen live credential | Short-lived certs with capped TTLs; a `lock` blocks new access **and tears down live sessions** immediately, not at expiry. Per-role TTL can shorten sensitive sessions further. |
| Coerced/absent second factor on sensitive access | Per-session MFA: a role can require a fresh WebAuthn step-up whose verified factor is stamped into the cert; access is denied without it. |
| Inbound exposure of protected network | Relays make outbound-only connections; the server never dials into your network. One open port, ALPN-demultiplexed. |
| CA key exposure at rest | CA signing material is sealed with a separate encryption key; the backend alone does not yield usable keys. |
| Capture now, decrypt later | PathWarden TLS 1.3 clients offer ML-KEM-1024 first, then X25519MLKEM768 and classical groups. Listeners respect the client's group order. A classical exchange gives no post-quantum confidentiality. SSH prefers `mlkem768x25519-sha256`. |
| Algorithm-confusion / token forgery on delegated join | The Kubernetes ServiceAccount join pins the accepted signature algorithm to the JWK key **type** (structural), never the token header, and verifies offline against a static JWKS; the subject allowlist is fail-closed (empty denies all). |
| Join abuse / brute force | Per-IP join rate limiting; single-use tokens for relay provisioning and federation joins. |
| Memory-safety / panic-based DoS in the proxy | Written in Rust with `#![forbid(unsafe_code)]`; no `unwrap`/`expect`/`panic!` in production paths, enforced by a clippy deny-set and a CI no-panic gate. |
| Audit gaps | Security-relevant events (issuance, joins, failures) are written to a durable, backend-persisted audit stream. |

## 5. Residual risks (v1.0)

- **No external audit yet.** The security posture is self-assessed; treat accordingly for
  high-assurance environments.
- **Private PKI versus external protocols.** Fresh cluster and recovery CAs use ML-DSA-87. Cluster-generated TLS credentials require an ML-DSA-capable TLS 1.3 peer; a caller-supplied CSR retains its subject key. JWTs and release JWS use ES256, SSH certificates use Ed25519, and operator-mounted external credentials follow their own PKI. TLS prefers AES-256-GCM/SHA-384 but permits compatible alternatives. These defaults are not a strict CNSA profile or a FIPS validation claim.
- **Fresh deployments only.** CA seals use HKDF-SHA-384 and AES-256-GCM. A key from the old HKDF-SHA-256 format cannot open old state using the new derivation. Do not upgrade an existing cluster in place without a separate migration.
- **Delegated join is one method.** Only the Kubernetes ServiceAccount join is offered; environments
  needing IAM/TPM/CI-OIDC joins still rely on shared-secret tokens, whose handling is the operator's
  responsibility.
- **Federation admin transport and agent auto-upgrade apply-loop** are still being completed; operate
  federation and auto-upgrade with that in mind.
- **Session recording confidentiality** depends on backend access controls; recordings are persisted
  where the backend lives.
- **Lock-driven live teardown** depends on the enforcement path being wired for each protocol; verify
  teardown behavior for your access types.

## 6. Non-goals for v1.0

Database protocol proxying, desktop access, credential vaulting/rotation, data masking, and HSM/KMS
CA-key custody are explicitly out of scope (see [PathWarden vs Teleport](../../reference/teleport-compatibility/capability-comparison.md)).
A formal external penetration test / audit is planned as a v1.x milestone once revenue supports it;
this document and the architecture's security section are the interim self-assessment.

## See also

- [`ARCHITECTURE.md`](../../../ARCHITECTURE.md) §6 — trust boundaries & security model.
- [Admin guide](../../installation/configuration/server.md) — how to configure the controls named above.
