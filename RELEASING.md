# Releasing PathWarden

PathWarden's release process is built for **trust**: a reproducible build, a bill of materials, and a
tamper-evident signature over every published binary. This is Phase 3 #14 of the v1.0 gameplan
(supply-chain hardening).

### 0.1.0 installation boundary

Use fresh cluster storage. There is no in-place migration for CA keys sealed by older development builds. See the [quickstart](docs/get-started/1-deploy-a-cluster.md) and [threat model](docs/identity-governance-and-security/security/threat-model.md#5-residual-risks-v10) before deployment.

### Unreleased: inbound SSO profiles and declarative management

- [Provider recipes and evidence](docs/reference/evidence/provider-qualification.md) distinguish a rendered preset, a tested local Keycloak flow and a live vendor tenant. Publishing a recipe does not qualify a vendor.
- Use `pathwardctl sso schema` offline or `sso plan NAME --file FILE` against the cluster before staging a revision. [Terraform](deploy/terraform/README.md) and [Kubernetes](deploy/sso-controller/README.md) cannot activate new intent without a successful, revision-bound human callback. Protect the default and maintain an independent tested recovery route.
- [Local declarative acceptance record](test/cross-provider/declarative-results.json): fixture versions, cases exercised, and cleanup. This is management lifecycle evidence, not vendor certification.
- [Teleport import](docs/get-started/migrate-from-teleport.md) reports connector/rule compatibility offline. No credential is transferred. `--apply` refuses exports containing SSO, routing, or untranslated role predicates before creating any roles; the legacy role-only mapping of supported verbs/resources remains available.

## GitHub release pipeline

Pushing a release tag to `path-warden/pathwarden` selects the version. `0.1.0` is an example, not a special case. Use `MAJOR.MINOR.PATCH`, optionally prefixed with `v` or followed by a prerelease suffix such as `-rc.1`. Use only one spelling for a version. Build metadata (`+...`) is not an OCI tag and is rejected. Branch pushes do not publish.

**Before tagging:**

1. On the public release commit, set `[workspace.package].version` and all three published operator charts' `appVersion` to the normalized version. Update versioned dependencies/`Cargo.lock` as needed. Bump **each chart's `version` field** for a new app release: the image digests embedded in those packages change. Keep chart versions independent of each other. `python3 scripts/release-version.py "$TAG"` checks the application version against the tag.
2. Protect release tags with a GitHub ruleset restricting creation, update and deletion to release maintainers. The tag selects executable workflow code; review it and its scripts before pushing. Configure a GitHub environment named `release-signing` with required reviewers, prevent self-review where supported, and restrict its deployment tags. These protections are repository settings, not created by YAML.
3. Generate a dedicated P-256 keypair outside Git (see [step 4](#4-sign-the-release-artifacts)); store the private PEM as the environment secret `RELEASE_SIGNING_KEY_PEM` and the matching public PEM as the environment variable `RELEASE_PUBLIC_KEY_PEM`. Distribute the **public key's SHA-256 fingerprint** through a separate trusted channel. Do not use a cluster CA or pass a release key as a build argument.
4. Enable GitHub Actions, hosted Ubuntu x64 and ARM64 runners, and package creation for the organization. Allow the workflow token to write releases and the six GHCR packages. If the packages already exist, grant this repository Actions access. For anonymous installs, make the three images and three chart packages public in GitHub Packages; a public source repo alone does not establish their visibility.
5. Push the reviewed version tag to **the public repository** once. Do not retag an older commit or push private development history. Approve signing for that tag and SHA. A workflow added after an existing tag was pushed does not run retroactively.

**Publication order:** the CI gate and native builds precede signing. GitHub Releases distributes two archives, each containing the seven native binaries, `MANIFEST.txt`, `release-pub.pem` and `sbom/`. Package jobs download and verify those exact archives, use one resolved `cgr.dev/chainguard/wolfi-base:latest` digest, and publish two Linux architectures for each versioned image (`pathward-server`, `relay`, `connector`). The final job publishes the three operator charts (`pathwarden-cluster`, `pathwarden-kube-agent`, `pathwarden-connector`) with image **index digests** as defaults and examples. The integration chart and a moving `:latest` Pathwarden tag are not release outputs.

Treat a failed packaging job as a partial release, not a successful installation target. Inspect the failed run, existing Release assets, image indexes and chart versions. Re-run **failed jobs** on the same trusted run when it is safe; never delete or overwrite conflicting published content to make a retry pass. If published bytes are wrong, issue a corrected version and fresh chart versions.

### Install a published version

Get `pathwarden-VERSION-linux-amd64.tar.gz` or `pathwarden-VERSION-linux-arm64.tar.gz` from the [release for the exact tag](https://github.com/path-warden/pathwarden/releases). Verify the archive against its release checksum. Before executing any downloaded binary, compare `sha256sum release-pub.pem` with the independently trusted fingerprint; use a **previously trusted** `pathwardctl release verify` to check the selected binary with the detached signature in its manifest row (see [step 4](#4-sign-the-release-artifacts)). Neither the downloaded verifier nor a key from the same archive is a trust anchor by itself.

Read the **chart versions** from the tagged source for the release you are installing. The `0.1.2` tag predates the connector chart: do not look for it as part of that release. For a subsequent release that publishes all three:

```bash
charts=oci://ghcr.io/path-warden/charts
helm pull "$charts/pathwarden-cluster" --version "${CLUSTER_CHART_VERSION:?}" --untar
helm pull "$charts/pathwarden-kube-agent" --version "${RELAY_CHART_VERSION:?}" --untar
helm pull "$charts/pathwarden-connector" --version "${CONNECTOR_CHART_VERSION:?}" --untar
for chart in pathwarden-cluster pathwarden-kube-agent pathwarden-connector; do
  helm show chart "./$chart"
  helm show values "./$chart"
done
```

Check all three `appVersion` fields against the release. The packaged `values.yaml` defaults **and the published examples** must retain digest-bound `image.ref` values (`ghcr.io/path-warden/…@sha256:…`); `helm show values` is the authoritative check. For later releases, select each chart's own version from the tagged source or GHCR, not the Git tag. Continue with [namespace, Secrets, enrollment and verification](docs/get-started/1-deploy-a-cluster.md#step-2-create-a-namespace-and-secure-inputs) using the pulled directories. The connector is the chart-backed connector deployment; the standalone image is also available for consumer-owned sidecars.

## Prerequisites

Install the supply-chain tools once:

```bash
cargo install cargo-deny cargo-audit cargo-cyclonedx
```

The [GitHub worker](.github/workflows/release.yml) pins `RUSTUP_TOOLCHAIN=1.96.0`. The [developer override](rust-toolchain.toml) selects the rolling `stable` channel; set `RUSTUP_TOOLCHAIN` to the worker's version when reproducing a release. Matching Rust alone does not pin the hosted runner's linker or OS image.

## The single command: `scripts/release.sh`

`scripts/release.sh` runs the whole signed-release path — reproducible build → SBOM → sign every
binary → **verify every signature** — and emits one publishable manifest, `target/release/MANIFEST.txt`,
tying each binary to its SHA-256, its detached ES256 signature, the source commit, the release public
key fingerprint, and the SBOM files. It is **fail-closed**: any step failing (or any signature failing
to verify) aborts before the manifest is written, so the manifest's existence means the release path
succeeded. Use the command below for a local release or rehearsal; GitHub separates compilation from access to the production signer.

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
