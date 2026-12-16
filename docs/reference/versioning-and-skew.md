<!-- doc: reference -->
# Versioning & upgrade policy

PathWarden follows [Semantic Versioning 2.0.0](https://semver.org/). Every release is a
`MAJOR.MINOR.PATCH` number, and that number is a **contract**: it tells an operator, before they
upgrade, how much could have changed and whether the auto-upgrade path will carry them there.

For a product whose wedge is transparency and auditability, this contract is not decoration — it is
what lets you reason about upgrade safety instead of hoping. The policy described here is enforced in
code (see [Enforcement](#enforcement)), not merely documented.

> **Scope for v1.0.** A PathWarden version is exactly three dot-separated non-negative integers.
> Pre-release identifiers (`-rc.1`) and build metadata (`+build.5`) are **not** used in v1.0 and are
> rejected as malformed rather than silently dropped. If they are introduced later it will be under a
> documented policy of its own.

## What MAJOR, MINOR, and PATCH mean

A change forces a version bump according to the **most impactful** surface it touches. The table
below defines, per versioned surface, what forces each level.

| Surface | MAJOR (breaking) | MINOR (backward-compatible feature) | PATCH (fix) |
|---|---|---|---|
| **SSH / tunnel wire protocol** | A frame or handshake change that an older peer cannot negotiate | A new optional message or capability older peers ignore | A bug fix with no wire-format change |
| **Certificate identity** (OID arc `1.3.6.1.4.1.66208.1.*`) | Removing or repurposing an existing identity OID | Adding a new OID that older verifiers may ignore | Fixing how an existing OID is populated |
| **Configuration schema** | Removing/renaming a key, or changing a default in a way that breaks existing configs | Adding an optional key with a safe default | Correcting validation or documentation of an existing key |
| **Persisted cluster state** | A backend layout change that an older binary cannot read | An additive field older binaries tolerate | A fix that does not change the stored layout |
| **CLI / admin API** | Removing/renaming a command, flag, or route, or changing its meaning | Adding a command, flag, or route | Fixing behavior without changing the interface |

If a single release touches several surfaces, the highest level wins: one breaking change anywhere
makes the whole release a MAJOR.

## Version skew

An agent (relay or connector) may **trail** the cluster's advertised target version within the same
MAJOR by up to one MINOR release and still interoperate. Beyond that window, upgrade the agent before
relying on it. Because MINOR changes are backward-compatible by definition, a cluster on `1.4.x` keeps
serving an agent on `1.3.x`; an agent on `1.2.x` is outside the window and should upgrade first.

Skew **across a MAJOR** is not supported: a `2.x` cluster and a `1.x` agent are not expected to
interoperate, which is exactly why crossing a MAJOR is gated to a manual migration rather than an
automatic in-band swap.

## Client-key custody migration schedule

The browser/CLI device-login protocol is versioned independently from certificate lifetimes.
Starting with **1.6**, clients send a PKCS#10 CSR for a key generated locally and servers return
only the signed certificate and trust enrollment. A client must reject a fulfilled response that
contains `key_pem`; it must not silently adopt a server-generated key.

The compatibility window is explicit:

1. **1.6 (introduce):** servers accept legacy requests without a CSR for existing automation, but
   new CLI releases always send a CSR and reject legacy responses.
2. **1.7 (migration):** operators upgrade all CLI/device clients and monitor server audit records for
   legacy device-login requests. Any remaining legacy caller is a migration blocker; do not rotate
   or copy its profile as a substitute for upgrading it.
3. **2.0 (retire):** servers reject device-login creation without a CSR and remove private-key
   delivery from the API. Existing certificates remain valid only until their normal expiry or
   explicit revocation; logout remains local cleanup and is not central revocation.

During the window, a CSR-bound response is the authoritative custody mode. The client verifies that
the returned certificate public key matches its generated private key before replacing its profile.
To check a staged build without a tenant, run `bash scripts/run-okta-integration.sh device IMAGE PATHWARD`.
The fixture compares the public key in the pending CSR (before browser approval) with the delivered
certificate, then loads the certificate with the private key inside the isolated CLI home.

## Downgrades

**Downgrades are not supported by the auto-upgrade path.** The decision logic never moves an agent to
a version older than the one it is running; an advertised target that is strictly lower than an
agent's current version is refused, not applied. Rolling back is an operator action (redeploy the
prior signed artifact deliberately), never something the upgrade check does on its own.

## Enforcement

The versioning policy is not advisory — the signed auto-upgrade subsystem enforces it in code, so a
fat-fingered target or an incompatible boundary cannot silently move an agent to the wrong version.

- **One policy function.** `pw_upgrade::assess_upgrade(current, target)` is the single authority. It
  classifies every move as *up-to-date*, *forward upgrade* (same MAJOR, higher MINOR/PATCH),
  *downgrade*, or *major boundary*, and errors on any version string that is not
  `MAJOR.MINOR.PATCH`. Both the agent's yes/no upgrade gate and the operator-facing
  `pathwardctl upgrade check` report derive from it, so they can never disagree.
- **Forward-only within a MAJOR.** Auto-upgrade proceeds only for a same-MAJOR forward move.
  A downgrade or an equal version is a no-op; a malformed version fails closed (no upgrade).
- **MAJOR crossings are gated, not automatic.** When the advertised target is a different MAJOR,
  `pathwardctl upgrade check` reports that the move requires manual migration and does **not** fetch
  or apply an artifact. Crossing a MAJOR is a deliberate human decision, not a silent binary swap.
- **The admin door validates on write.** Advertising a target version
  (`pathwardctl upgrade set-version --kind <kind> --version <version>`, or the equivalent admin API
  route) rejects a version that is not valid semver with a bad-parameter error **before** persisting
  anything, so a typo cannot poison every agent's upgrade check.
- **Artifacts are signed and verified.** Before any upgrade is applied, the agent verifies the
  cluster's detached signature over the artifact against a CA key it already pins, and fails closed on
  any tampered, unsigned, or unverifiable artifact.

The release process that produces those signed artifacts — the reproducible build, the bill of
materials, and the signature over every published binary — is documented in
[`../RELEASING.md`](../../RELEASING.md).
