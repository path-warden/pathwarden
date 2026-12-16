<!-- doc: reference -->
# Security practices

The properties Pathwarden's codebase is built to hold, and how each is enforced rather than merely intended.

## Enforced in the build

These are checked by CI, not by review habit:

| Property | Enforcement |
|---|---|
| No unsafe code | The workspace is `forbid(unsafe_code)`. |
| No panics in production paths | `.unwrap()`, `.expect()` and `panic!` are denied outside tests, by per-crate lints and `scripts/check-no-panic.sh`. |
| No warnings | `cargo clippy --workspace --all-targets -- -D warnings`. |
| Reproducible dependencies | `--locked` builds; the lockfile is the tested dependency set. |
| Documentation matches the code | Generated reference pages and drift checks fail the build when a flag, variable or route is renamed. |

The no-panic rule matters more than it sounds for an access proxy: a panic in a request path is an availability failure, and in a fail-closed system an availability failure is a denial of access to everyone.

## Fail closed, everywhere

The system refuses rather than guesses:

- Dependency failures map to 5xx or 403 responses, never to success.
- A backend error during a lock check is treated as a **denial**.
- An unknown ALPN protocol is dropped rather than routed by guess.
- Role evaluation is deny-by-default with deny precedence.
- Join tokens are single-use and rate-limited, with constant-time comparison and no early exit.
- Loss of authority-watch continuity makes dependent admissions unavailable **immediately** rather than serving cached decisions.

The last one has a visible consequence: an outage shows up as a spike in denials, not as stale permissiveness. That is the correct trade for an access system, and it is worth knowing before reading a denial spike as an attack.

## Identity cannot be self-asserted

Verifiers read identity and roles from CA-signed certificate material only. Request bodies never carry identity.

Authoritative roles live in a signed certificate extension that overrides the best-effort subject field, so a caller cannot claim a role by editing anything in the request. Impersonated certificates are non-renewable and carry no bot name, and a bot's assumable roles are bounded by a server-side record rather than by its own configuration.

## Defence in depth on the tunnel

The relay re-verifies the application certificate inside each channel, independently of the proxy's own check. The inner SSH authentication is deliberately `none` because the outer require-and-verify client certificate is what authenticates the relay — and the inner re-verification is the second, independent check rather than the first.

## Secrets

Connector resources store only a **secret reference**. The referenced value is resolved at activation and redacted from summaries, diagnostics, audit records and errors.

Certificate authority private keys are sealed at rest with AES-256-GCM under a key derived through HKDF-SHA-384. A missing encryption key fails startup unless ephemeral development mode is explicitly enabled.

Join tokens are passed as process arguments by the CLI, which is why the documentation says to use a protected administrator machine with shell tracing disabled, and never to retain token output in evidence.

## Post-quantum signatures

New clusters use ML-DSA-87 for the private TLS and recovery certificates. A client supporting TLS 1.3 but not that algorithm fails at the handshake rather than negotiating something weaker.

## What is not claimed

**There has been no external security audit.** The [threat model](threat-model.md) is a self-assessment, and it records the trust boundaries and residual risks. Read it before deciding what to rely on.

Capabilities labelled Preview or Not available on [Capability status](../../introduction/capability-status.md) should not be load-bearing in a production deployment.

A local fixture, a passing diagnostic or an offline acceptance run is not qualification against a live third-party service. The documentation labels those separately for exactly this reason.

## Related

- [Threat model](threat-model.md) — boundaries and residual risks.
- [Supply chain](supply-chain.md) — artifact verification.
- [Vulnerability reporting](vulnerability-reporting.md) — how to report a finding.
- [Architecture](../../core-concepts/architecture.md) — where these properties sit in the system.
