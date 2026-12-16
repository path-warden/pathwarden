<!-- doc: landing -->
# Evidence

The qualification records behind the status labels, and how to read what each one actually establishes.

- [Fresh install with SAML](fresh-install-saml.md) — qualifying one named SAML login and two application decisions on a fresh install.
- [Okta offline acceptance](okta-offline-acceptance.md) — the offline run evidence and the tested versions.
- [Okta SAML qualification](okta-saml-qualification.md) — the Okta SAML qualification record.
- [Provider qualification](provider-qualification.md) — provider profiles, the offline lane and the release qualification record, with their sources.

## How to read an evidence grade

Not all evidence establishes the same thing. The grade tells you how far a result generalizes, and the difference decides whether you can rely on it in your environment.

| Grade | What was exercised | What it does **not** establish |
|---|---|---|
| **Unit or fixture** | Code against a fixture or in-process harness | Any live integration. A passing evaluator check says the rule is implemented, not that a login works |
| **Local integration** | Real binaries against disposable local services, often in containers | Behaviour against a real third-party provider, a real API server or production networking |
| **Offline acceptance** | Recorded provider fixtures and protocol-level checks | Live tenant behaviour. An offline SAML result is not tenant qualification |
| **Live tenant** | An authorized run against a real provider organization | Behaviour of any other tenant, or any configuration not exercised in that run |

These map onto the status labels directly: **Qualified offline** means the top of the evidence stops at offline acceptance, and **Available** means a live or integration result backs it.

## Three rules for reading any record here

**A diagnostic is not a login.** Connector diagnostics check activation and redirect construction. They skip the callback, token exchange, token validation, username extraction and role mapping. Those stages run only in a real login.

**A measurement is not an objective.** Recorded recovery times and latencies are observations from specific drills on specific hardware. None is a service-level objective or a promise, and the records say so individually.

**An allow without a matching denial proves little.** An identity with no applicable role is denied anyway, so a denial on its own is weak evidence. Every record here pairs an allowed result with a denied one, differing only by the access decision.

## What is deliberately blank

Some records contain sections left blank until an authorized run fills them, such as the licensed-tenant records. A blank section means **not observed**, not "observed and fine".

Do not infer a result from an absent one, and do not fill a tenant record from a fixture run.

## Related

- [Capability status](../../introduction/capability-status.md) — every capability with its label and evidence.
- [Security practices](../../identity-governance-and-security/security/security-practices.md) — what the build enforces.
- [Teleport compatibility](../teleport-compatibility/index.md) — the comparison material and its own boundaries.
