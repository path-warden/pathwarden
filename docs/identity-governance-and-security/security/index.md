<!-- doc: landing -->
# Security

The security posture, what is enforced, and how to report a finding.

- [Threat model](threat-model.md) — assets, trust boundaries, mitigations and residual risks, as a self-assessment.
- [Security practices](security-practices.md) — the properties enforced in the build, and the fail-closed behaviour that follows from them.
- [Identity security telemetry](identity-security-telemetry.md) — reading provider security signals, scoped and read-only.
- [Supply chain](supply-chain.md) — how artifacts are built, signed and pinned, and what to verify.
- [Vulnerability reporting](vulnerability-reporting.md) — reporting privately, and what never to include.

## No external audit

Pathwarden has not had an external security audit. The threat model is a self-assessment and names its own residual risks, and the practices page describes controls rather than an assessment of them.

That is the single most important thing to weigh when deciding what to rely on, which is why it appears on the capability status page, the README and the threat model rather than only here.

## Failures look like denials

The system is built to refuse rather than guess. A backend error during a lock check is treated as a denial, an unknown protocol is dropped, and loss of authority-watch continuity makes dependent admissions unavailable immediately rather than serving cached decisions.

A spike in refusals during an outage is therefore the expected behaviour, not necessarily an attack.
