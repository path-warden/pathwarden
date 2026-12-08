# Releasing PathWarden

PathWarden's release process is built for **trust**: a reproducible build, a bill of materials, and a
tamper-evident signature over every published binary. This is Phase 3 #14 of the v1.0 gameplan
(supply-chain hardening).

### 0.1.0 installation boundary

Use fresh cluster storage. There is no in-place migration for CA keys sealed by older development builds. See the [quickstart](docs/quickstart.md) and [threat model](docs/threat-model.md#5-residual-risks-v10) before deployment.

### Unreleased: inbound SSO profiles and declarative management

- [Provider recipes and evidence](docs/provider-qualification.md) distinguish a rendered preset, a tested local Keycloak flow and a live vendor tenant. Publishing a recipe does not qualify a vendor.
- Use `pathwardctl sso schema` offline or `sso plan NAME --file FILE` against the cluster before staging a revision. [Terraform](deploy/terraform/README.md) and [Kubernetes](deploy/sso-controller/README.md) cannot activate new intent without a successful, revision-bound human callback. Protect the default and maintain an independent tested recovery route.
- [Local declarative acceptance record](test/cross-provider/declarative-results.json): fixture versions, cases exercised, and cleanup. This is management lifecycle evidence, not vendor certification.
- [Teleport import](docs/migrating-from-teleport.md) reports connector/rule compatibility offline. No credential is transferred. `--apply` refuses exports containing SSO, routing, or untranslated role predicates before creating any roles; the legacy role-only mapping of supported verbs/resources remains available.

## Prerequisites

Install the supply-chain tools once:

```bash
cargo install cargo-deny cargo-audit cargo-cyclonedx
```

The toolchain is pinned by [`rust-toolchain.toml`](rust-toolchain.toml), so CI, developers, and the
release build all use the same `rustc`.

## The single command: `scripts/release.sh`

`scripts/release.sh` runs the whole signed-release path — reproducible build → SBOM → sign every
binary → **verify every signature** — and emits one publishable manifest, `target/release/MANIFEST.txt`,
tying each binary to its SHA-256, its detached ES256 signature, the source commit, the release public
key fingerprint, and the SBOM files. It is **fail-closed**: any step failing (or any signature failing
to verify) aborts before the manifest is written, so the manifest's existence means the release path
succeeded. This is the command a CI release stage runs as one step.

**Real release** — mount the release keypair on the signing host outside the checkout and Docker build context. Set `RELEASE_KEY` and `RELEASE_PUBKEY` to those absolute paths; only the public key is distributed.

```bash
: "${RELEASE_KEY:?set the external private PEM path}" "${RELEASE_PUBKEY:?set the public PEM path}"
export RELEASE_KEY RELEASE_PUBKEY
scripts/release.sh
```

**Rehearsal** — exercise the entire path with an ephemeral, auto-discarded keypair and no production
key (the manifest is tagged `mode: REHEARSAL` so it can never be mistaken for a real release):

```bash
RELEASE_REHEARSAL=1 scripts/release.sh
```

Publish `release-pub.pem`, `target/release/MANIFEST.txt`, the binaries, and `target/sbom/` together so
downstream operators can verify what they download (see step 4 for the per-binary `release verify`).

Sections 1–4 below document what `release.sh` does under the hood, and remain the reference for running
any step on its own.

## 1. Pass the supply-chain gate

```bash
scripts/ci.sh
```

This runs the full gate: frontend build, clippy (`-D warnings`), the no-panic check, the test suite,
then `cargo deny check` and `cargo audit`. The dependency policy lives in
[`deny.toml`](deny.toml); the only tolerated advisories are the documented, reasoned exceptions there
(and mirrored for cargo-audit in [`.cargo/audit.toml`](.cargo/audit.toml)). A new advisory fails the
gate until it is fixed or consciously accepted with a rationale.

## 2. Reproducible build

```bash
scripts/release-build.sh
```

Determinism controls: a pinned toolchain, `--locked` dependencies, `SOURCE_DATE_EPOCH` taken from the
release commit (never the wall clock), `--remap-path-prefix` to strip absolute build paths, and
`CARGO_INCREMENTAL=0`. Binaries land in `target/release/`; their SHA-256 hashes are written to
`target/release-sha256.txt`. A third party can run the same script on the same source + toolchain and
compare hashes.

**Known residual non-determinism.** Byte-for-byte reproducibility also requires the same target triple
and the same versions of the system linker and C toolchain used for any `-sys` crates. Across different
OS/linker versions the hashes may differ even though the source is identical; pin the build
environment (container image) for hash-level reproducibility. Within the same environment the build is
deterministic.

## 3. Software Bill of Materials

```bash
scripts/sbom.sh
```

Generates a CycloneDX SBOM (JSON + XML) for every workspace crate under `target/sbom/`, enumerating the
full resolved dependency tree. Publish these alongside the release.

## 4. Sign the release artifacts

PathWarden signs releases with a **detached ES256 signature** — the same format the cluster uses for
signed agent-upgrade artifacts — verifiable offline against a published release public key.

Generate the dedicated keypair **once on the offline signer**, not in the repository. Use new paths in a private directory on protected storage, distinct from any cluster CA or previous release key:

```bash
umask 077
: "${RELEASE_KEY:?set the external private PEM path}" "${RELEASE_PUBKEY:?set the public PEM path}"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$RELEASE_KEY"
openssl pkey -in "$RELEASE_KEY" -pubout -out "$RELEASE_PUBKEY"
```

Sign each binary and record the signature; verify to confirm before publishing:

```bash
sig=$(pathwardctl release sign --artifact target/release/pathward-server --key "$RELEASE_KEY")
pathwardctl release verify --artifact target/release/pathward-server \
  --signature "$sig" --pubkey "$RELEASE_PUBKEY"
```

`release sign` prints **only** the signature to stdout (the status note goes to stderr), so it captures
cleanly. `release verify` fails closed: an unsigned, tampered, or wrong-key artifact is rejected with a
non-zero exit. Publish `release-pub.pem` and each artifact's signature so downstream operators can
verify what they download.

## Checklist

- [ ] `scripts/ci.sh` green (incl. `cargo deny` + `cargo audit`)
- [ ] `RELEASE_KEY=… RELEASE_PUBKEY=… scripts/release.sh` → `target/release/MANIFEST.txt` written, every
      binary signed **and verified** (the script aborts otherwise), SBOM under `target/sbom/`
- [ ] publish `release-pub.pem`, `target/release/MANIFEST.txt`, the binaries, and `target/sbom/` together

Under the hood, `release.sh` runs steps 2–4 (build, SBOM, sign+verify); run them individually only when
debugging a single step.

## Rehearsal record

The signed-release path was rehearsed end-to-end on 2026-07-12 with:

```bash
RELEASE_REHEARSAL=1 scripts/release.sh
```

Outcome: reproducible build and SBOM generation succeeded; all **7** shipped binaries
(`pathward-server`, `pathwardctl`, `pathward`, `relay`, `connector`, `pathway-agent`, `pathways-host`)
were signed with an ephemeral ES256 key and **verified**; `target/release/MANIFEST.txt` was written with
`mode: REHEARSAL`, one signed line per binary and the full SBOM file list; exit 0. A negative check
(signing with one key, verifying against a mismatched public key) aborted with a non-zero exit and wrote
**no** manifest, confirming the path is fail-closed.
